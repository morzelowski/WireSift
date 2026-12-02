//! Connect desktop browser requests to approved public HTTP and HTTPS endpoints.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional, join};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::{IDLE_TIMEOUT, http};

const DNS_WORKERS: usize = 8;
const ADDRESS_LIMIT: usize = 32;
const CONNECT_ATTEMPT: Duration = Duration::from_secs(2);
static DNS_PERMITS: OnceLock<Arc<Semaphore>> = OnceLock::new();

#[derive(Clone)]
pub(crate) struct Resolver(Arc<Semaphore>);

impl Resolver {
    pub(crate) fn new() -> Self {
        Self(
            DNS_PERMITS
                .get_or_init(|| Arc::new(Semaphore::new(DNS_WORKERS)))
                .clone(),
        )
    }

    pub(crate) async fn connect(
        &self,
        endpoint: &Endpoint,
        listener: SocketAddr,
    ) -> Result<TcpStream, u16> {
        timeout(IDLE_TIMEOUT, async {
            let addresses = self.resolve(endpoint).await?;
            if addresses
                .iter()
                .any(|address| is_listener(*address, listener))
            {
                return Err(403);
            }
            let mut timed_out = false;
            for address in addresses {
                match timeout(CONNECT_ATTEMPT, TcpStream::connect(address)).await {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(_)) => continue,
                    Err(_) => timed_out = true,
                }
            }
            Err(if timed_out { 504 } else { 502 })
        })
        .await
        .map_err(|_| 504u16)?
    }

    async fn resolve(&self, endpoint: &Endpoint) -> Result<Vec<SocketAddr>, u16> {
        match &endpoint.host {
            Host::Ip(address) => checked_addresses([SocketAddr::new(*address, endpoint.port)]),
            Host::Dns(host) => {
                let permit = self.0.clone().acquire_owned().await.map_err(|_| 502u16)?;
                let absolute_name = format!("{host}.");
                let port = endpoint.port;
                // A cancelled async request cannot interrupt the system resolver. Keep the
                // permit in the blocking task until it finishes to bound outstanding work.
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    let addresses = (absolute_name.as_str(), port)
                        .to_socket_addrs()
                        .map_err(|_| 502u16)?;
                    checked_addresses(addresses)
                })
                .await
                .map_err(|_| 502u16)?
            }
        }
    }
}

fn is_listener(destination: SocketAddr, listener: SocketAddr) -> bool {
    if destination.port() != listener.port() {
        return false;
    }
    if !listener.ip().is_unspecified() {
        return destination.ip() == listener.ip();
    }
    if destination.is_ipv4() != listener.is_ipv4() {
        return false;
    }
    // At the wildcard socket's port, a bind to the destination IP succeeds only
    // on an assigned address. This avoids connecting to this listener via another
    // interface even when the browser reached it through loopback.
    !matches!(UdpSocket::bind((destination.ip(), 0)), Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable)
}

fn checked_addresses(
    addresses: impl IntoIterator<Item = SocketAddr>,
) -> Result<Vec<SocketAddr>, u16> {
    let mut result = Vec::new();
    for (index, address) in addresses.into_iter().enumerate() {
        if index >= ADDRESS_LIMIT {
            return Err(502);
        }
        if !is_public(address) {
            return Err(403);
        }
        if !result.contains(&address) {
            result.push(address);
        }
    }
    if result.is_empty() {
        return Err(502);
    }
    // Alternate families when the resolver offers both. A nonresponsive address in
    // the preferred family must leave enough time to try the other family.
    if let Some(other_family) = result
        .iter()
        .position(|address| address.is_ipv4() != result[0].is_ipv4())
    {
        result[1..=other_family].rotate_right(1);
    }
    Ok(result)
}

fn is_public(address: SocketAddr) -> bool {
    match address {
        SocketAddr::V4(address) => !matches!(
            address.ip().octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        SocketAddr::V6(address) => {
            let segments = address.ip().segments();
            address.scope_id() == 0
                && (0x2000..=0x3fff).contains(&segments[0])
                && !matches!(
                    segments,
                    [0x2001, 0..=0x01ff | 0x0db8, ..] | [0x2002 | 0x3fff, ..]
                )
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Host {
    Ip(IpAddr),
    Dns(String),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Endpoint {
    host: Host,
    port: u16,
}

impl Endpoint {
    pub(crate) fn for_request(
        target: &str,
        host_header: &str,
        port: u16,
        connect: bool,
    ) -> Result<Self, u16> {
        let destination = Self::parse(target, port, connect)?;
        if destination != Self::parse(host_header, port, false)? {
            return Err(403);
        }
        Ok(destination)
    }

    pub(crate) fn host(&self) -> String {
        match &self.host {
            Host::Ip(address) => address.to_string(),
            Host::Dns(name) => name.clone(),
        }
    }

    fn parse(authority: &str, allowed_port: u16, require_port: bool) -> Result<Self, u16> {
        let (host, suffix) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (literal, suffix) = bracketed.split_once(']').ok_or(400u16)?;
            let address = literal.parse::<Ipv6Addr>().map_err(|_| 400u16)?;
            (Host::Ip(address.into()), suffix)
        } else {
            let end = authority.find(':').unwrap_or(authority.len());
            let (label, suffix) = authority.split_at(end);
            let host = match label.parse::<IpAddr>() {
                Ok(address) => Host::Ip(address),
                Err(_) => Host::Dns(dns_name(label)?),
            };
            (host, suffix)
        };
        let port = if suffix.is_empty() && !require_port {
            allowed_port
        } else {
            suffix
                .strip_prefix(':')
                .filter(|port| !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()))
                .and_then(|port| port.parse::<u16>().ok())
                .filter(|port| *port != 0)
                .ok_or(400u16)?
        };
        if port != allowed_port {
            return Err(403);
        }
        Ok(Self { host, port })
    }
}

fn dns_name(label: &str) -> Result<String, u16> {
    let qualified = label.strip_suffix('.').unwrap_or(label);
    let (parent, suffix) = qualified.rsplit_once('.').ok_or(400u16)?;
    if parent.is_empty()
        || qualified.len() > 253
        || !suffix.bytes().any(|byte| byte.is_ascii_alphabetic())
        || !qualified.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(400);
    }
    let name = qualified.to_ascii_lowercase();
    if [".localhost", ".local", ".internal", ".home.arpa"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
    {
        return Err(403);
    }
    Ok(name)
}

pub(crate) async fn tunnel<R, W, S>(reader: R, mut writer: W, mut upstream: S) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    http::write_all(
        &mut writer,
        b"HTTP/1.1 200 Connection Established\r\n\r\n",
        IDLE_TIMEOUT,
    )
    .await
    .map_err(|_| io::Error::other("Unable to acknowledge the HTTPS tunnel"))?;
    // Preserve client bytes that already reached the buffered request reader.
    copy_bidirectional(&mut join(reader, writer), &mut upstream).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socket(address: &str) -> SocketAddr {
        address.parse().unwrap()
    }

    #[test]
    fn web_authorities_require_the_expected_protocol_port_and_matching_host() {
        let target =
            Endpoint::for_request("WWW.Example.com:443", "www.example.com", 443, true).unwrap();
        assert_eq!(target.host(), "www.example.com");
        assert_eq!(
            Endpoint::for_request("www.example.com.", "www.example.com:80", 80, false)
                .unwrap()
                .host(),
            "www.example.com"
        );
        assert_eq!(
            Endpoint::for_request(
                "[2606:4700:4700::1111]:443",
                "[2606:4700:4700:0::1111]:443",
                443,
                true
            )
            .unwrap()
            .host(),
            "2606:4700:4700::1111"
        );
        for invalid in [
            "example.com",
            "example.com:443/path",
            "example.com:443#note",
            "example..com:443",
            "example.com%00:443",
            "example.com@other.com:443",
            "example.com:0",
            "example.com::443",
            "[example.com]:443",
            "example.com :443",
            "127.000.0.1:443",
        ] {
            assert_eq!(Endpoint::parse(invalid, 443, true), Err(400), "{invalid}");
        }
        assert_eq!(Endpoint::parse("example.com:444", 443, true), Err(403));
        assert_eq!(
            Endpoint::for_request("example.com:443", "another.example:443", 443, true),
            Err(403)
        );
        assert_eq!(Endpoint::parse("device.local:443", 443, true), Err(403));
    }

    #[test]
    fn mixed_dns_answers_and_special_networks_are_rejected_before_connection() {
        for address in [
            "0.0.0.0:80",
            "10.1.1.1:443",
            "100.100.100.200:443",
            "127.0.0.1:443",
            "169.254.169.254:80",
            "172.31.0.1:80",
            "192.0.0.192:80",
            "192.0.2.1:80",
            "192.88.99.1:80",
            "192.168.1.1:80",
            "198.18.0.1:80",
            "198.51.100.1:80",
            "203.0.113.1:80",
            "225.1.1.1:80",
            "240.0.0.1:80",
            "255.255.255.255:80",
            "[::1]:443",
            "[::ffff:169.254.169.254]:80",
            "[64:ff9b::a9fe:a9fe]:80",
            "[fc00::1]:80",
            "[fe80::1%1]:443",
            "[ff02::1]:80",
            "[2001:db8::1]:80",
            "[2001::1]:80",
            "[2002:a9fe:a9fe::1]:80",
            "[3fff::1]:80",
        ] {
            assert_eq!(
                checked_addresses([socket("8.8.8.8:443"), socket(address)]),
                Err(403),
                "{address}"
            );
        }
        let a = socket("[2001:4860:4860::8888]:443");
        let b = socket("[2606:4700:4700::1111]:443");
        let c = socket("8.8.8.8:443");
        assert_eq!(checked_addresses([a, b, a, c]).unwrap(), vec![a, c, b]);
    }

    #[test]
    fn public_route_does_not_connect_to_its_own_listener() {
        let public = socket("8.8.8.8:443");
        assert!(is_listener(public, public));
        assert!(!is_listener(public, socket("8.8.8.8:80")));
        assert!(!is_listener(public, socket("8.8.4.4:443")));
        assert!(is_listener(socket("127.0.0.1:443"), socket("0.0.0.0:443")));
        assert!(!is_listener(socket("[::1]:443"), socket("0.0.0.0:443")));
    }

    #[tokio::test]
    async fn tunnel_keeps_opaque_buffered_bytes_and_half_closes() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, duplex, split};

        let (mut client, proxy) = duplex(256);
        let (proxy_upstream, mut server) = duplex(256);
        let (reader, writer) = split(proxy);
        let mut reader = BufReader::new(reader);
        // Simulate bytes already queued after the request head.
        client.write_all(b"opaque-client").await.unwrap();
        assert_eq!(reader.fill_buf().await.unwrap(), b"opaque-client");
        let relay = tokio::spawn(tunnel(reader, writer, proxy_upstream));
        let mut acknowledgement = [0; 39];
        client.read_exact(&mut acknowledgement).await.unwrap();
        assert_eq!(
            &acknowledgement,
            b"HTTP/1.1 200 Connection Established\r\n\r\n"
        );
        client.shutdown().await.unwrap();
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent, b"opaque-client");
        server.write_all(b"opaque-server").await.unwrap();
        server.shutdown().await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"opaque-server");
        relay.await.unwrap().unwrap();
    }
}
