//! Resolve and connect request-selected HTTP proxy destinations.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, BufReader, copy_bidirectional, join};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::{IDLE_TIMEOUT, http, io_reason, status_reason, upstream_status};

const DNS_WORKERS: usize = 8;
const ADDRESS_LIMIT: usize = 32;
const CONNECT_ATTEMPT: Duration = Duration::from_secs(2);
static DNS_PERMITS: OnceLock<Arc<Semaphore>> = OnceLock::new();

#[derive(Debug)]
pub(crate) struct RouteFailure {
    pub status: u16,
    pub stage: &'static str,
    pub reason: &'static str,
    pub host: Option<String>,
}

impl RouteFailure {
    fn new(status: u16, stage: &'static str, reason: &'static str, host: &str) -> Self {
        Self {
            status,
            stage,
            reason,
            host: Some(host.to_owned()),
        }
    }
}

impl From<u16> for RouteFailure {
    fn from(status: u16) -> Self {
        Self {
            status,
            stage: "origin_connect",
            reason: status_reason(status),
            host: None,
        }
    }
}

#[derive(Clone, Copy)]
enum DnsPreference {
    System,
    Ipv4,
    Ipv6,
}

impl DnsPreference {
    fn order(self, addresses: &mut [SocketAddr]) {
        let prefer_ipv4 = match self {
            Self::System => addresses[0].is_ipv4(),
            Self::Ipv4 => true,
            Self::Ipv6 => false,
        };
        if let Some(first) = addresses
            .iter()
            .position(|address| address.is_ipv4() == prefer_ipv4)
        {
            addresses[..=first].rotate_right(1);
        }
        // Give the other family the second attempt, inside the total connect deadline.
        if let Some(alternate) = addresses
            .iter()
            .position(|address| address.is_ipv4() != addresses[0].is_ipv4())
        {
            addresses[1..=alternate].rotate_right(1);
        }
    }
}

#[derive(Clone)]
pub(crate) struct Route {
    preference: DnsPreference,
    gateway: Option<Arc<Endpoint>>,
    dns_overrides: Arc<HashMap<String, IpAddr>>,
    rules: Arc<Vec<UpstreamRule>>,
}

struct UpstreamRule {
    destination_host: String,
    gateway: Option<Endpoint>,
}

impl Route {
    pub(crate) fn new(
        upstream: Option<(&str, u16)>,
        dns_preference: &str,
        overrides: &[(String, String)],
        rules: &[(String, Option<(String, u16)>)],
    ) -> io::Result<Self> {
        let preference = match dns_preference {
            "system" => DnsPreference::System,
            "ipv4" => DnsPreference::Ipv4,
            "ipv6" => DnsPreference::Ipv6,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid DNS preference",
                ));
            }
        };
        let gateway = upstream
            .map(|(host, port)| Endpoint::gateway(host, port))
            .transpose()?
            .map(Arc::new);
        if rules.len() > 16 || gateway.is_some() && !rules.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid upstream rules",
            ));
        }
        let rules = rules
            .iter()
            .map(|(pattern, proxy)| {
                Ok(UpstreamRule {
                    destination_host: route_pattern(pattern)?,
                    gateway: proxy
                        .as_ref()
                        .map(|(host, port)| Endpoint::gateway(host, *port))
                        .transpose()?,
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        if overrides.len() > 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Too many DNS overrides",
            ));
        }
        let mut dns_overrides = HashMap::with_capacity(overrides.len());
        for (hostname, address) in overrides {
            let name = dns_name(hostname).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "Invalid DNS override hostname")
            })?;
            let ip = address.parse::<IpAddr>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "Invalid DNS override address")
            })?;
            if !is_connectable_address(SocketAddr::new(ip, 1))
                || dns_overrides.insert(name, ip).is_some()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid or duplicate DNS override",
                ));
            }
        }
        Ok(Self {
            preference,
            gateway,
            dns_overrides: Arc::new(dns_overrides),
            rules: Arc::new(rules),
        })
    }

    pub(crate) async fn connect(
        &self,
        endpoint: &Endpoint,
        listener: SocketAddr,
    ) -> Result<(SocketAddr, BufReader<TcpStream>), RouteFailure> {
        let (address, stream, _) = self.connect_selected(endpoint, listener, false).await?;
        Ok((address.ok_or(502u16)?, stream))
    }

    pub(crate) async fn connect_http(
        &self,
        endpoint: &Endpoint,
        listener: SocketAddr,
    ) -> Result<(Option<SocketAddr>, BufReader<TcpStream>, bool), RouteFailure> {
        self.connect_selected(endpoint, listener, true).await
    }

    pub(crate) fn gateway_for(&self, endpoint: &Endpoint) -> Option<&Endpoint> {
        if self.rules.is_empty() {
            return self.gateway.as_deref();
        }
        let host = endpoint.host();
        self.rules
            .iter()
            .find(|rule| pattern_matches(&rule.destination_host, &host))
            .and_then(|rule| rule.gateway.as_ref())
    }

    async fn connect_selected(
        &self,
        endpoint: &Endpoint,
        listener: SocketAddr,
        proxy_http: bool,
    ) -> Result<(Option<SocketAddr>, BufReader<TcpStream>, bool), RouteFailure> {
        let gateway = self.gateway_for(endpoint);
        let connect_stage = if gateway.is_some() {
            "upstream_connect"
        } else {
            "origin_connect"
        };
        let mut phase = connect_stage;
        let mut phase_host = endpoint.host();
        timeout(IDLE_TIMEOUT, async {
            if let Some(gateway) = gateway {
                phase = if matches!(gateway.host, Host::Dns(_)) {
                    "dns_resolution"
                } else {
                    "upstream_connect"
                };
                phase_host = gateway.host();
                let gateways = self
                    .resolve(gateway, "upstream_connect", move |address| {
                        is_connectable_address(address) && !is_listener(address, listener)
                    })
                    .await?;
                phase = "upstream_connect";
                let pinned_by_override = matches!(&endpoint.host, Host::Dns(name)
                    if self.dns_overrides.contains_key(name));
                if proxy_http && !pinned_by_override {
                    if let Host::Ip(ip) = &endpoint.host {
                        let destination = SocketAddr::new(*ip, endpoint.port);
                        if !is_connectable_address(destination)
                            || is_listener(destination, listener)
                            || gateways.contains(&destination)
                        {
                            return Err(RouteFailure::new(
                                403,
                                "upstream_connect",
                                "destination_rejected",
                                &endpoint.host(),
                            ));
                        }
                    }
                    if matches!(&endpoint.host, Host::Dns(name) if name == "localhost")
                        && endpoint.port == listener.port()
                    {
                        return Err(RouteFailure::new(
                            403,
                            "upstream_connect",
                            "destination_rejected",
                            &endpoint.host(),
                        ));
                    }
                    return Ok((
                        None,
                        BufReader::new(dial(&gateways, "upstream_connect", &gateway.host()).await?),
                        true,
                    ));
                }
                phase = if matches!(endpoint.host, Host::Dns(_)) {
                    "dns_resolution"
                } else {
                    "upstream_connect"
                };
                phase_host = endpoint.host();
                let destinations = self
                    .resolve(endpoint, "upstream_connect", move |address| {
                        is_connectable_address(address) && !is_listener(address, listener)
                    })
                    .await?;
                phase = "upstream_connect";
                phase_host = gateway.host();
                if destinations
                    .iter()
                    .any(|destination| gateways.contains(destination))
                {
                    return Err(RouteFailure::new(
                        403,
                        "upstream_connect",
                        "destination_rejected",
                        &endpoint.host(),
                    ));
                }
                let (address, stream) =
                    connect_via_gateway(&gateways, &destinations, &gateway.host(), &mut phase)
                        .await?;
                return Ok((Some(address), stream, false));
            }
            phase = if matches!(endpoint.host, Host::Dns(_)) {
                "dns_resolution"
            } else {
                "origin_connect"
            };
            phase_host = endpoint.host();
            let destinations = self
                .resolve(endpoint, "origin_connect", move |address| {
                    is_connectable_address(address) && !is_listener(address, listener)
                })
                .await?;
            phase = "origin_connect";
            let stream = dial(&destinations, "origin_connect", &endpoint.host()).await?;
            let destination = stream.peer_addr().map_err(|error| {
                RouteFailure::new(
                    502,
                    "origin_connect",
                    io_reason(error.kind()),
                    &endpoint.host(),
                )
            })?;
            Ok((Some(destination), BufReader::new(stream), false))
        })
        .await
        .map_err(|_| RouteFailure::new(504, phase, "timeout", &phase_host))?
    }

    async fn resolve(
        &self,
        endpoint: &Endpoint,
        numeric_stage: &'static str,
        allowed: impl Fn(SocketAddr) -> bool + Send + 'static,
    ) -> Result<Vec<SocketAddr>, RouteFailure> {
        let mut addresses = match &endpoint.host {
            Host::Ip(address) => {
                checked_addresses([SocketAddr::new(*address, endpoint.port)], allowed).map_err(
                    |error| {
                        RouteFailure::new(
                            error.status(),
                            numeric_stage,
                            error.reason(),
                            &endpoint.host(),
                        )
                    },
                )?
            }
            Host::Dns(name) => {
                if let Some(address) = self.dns_overrides.get(name) {
                    checked_addresses([SocketAddr::new(*address, endpoint.port)], allowed).map_err(
                        |error| {
                            RouteFailure::new(
                                error.status(),
                                "dns_resolution",
                                error.reason(),
                                name,
                            )
                        },
                    )?
                } else {
                    let permit = DNS_PERMITS
                        .get_or_init(|| Arc::new(Semaphore::new(DNS_WORKERS)))
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| {
                            RouteFailure::new(502, "dns_resolution", "dns_worker_unavailable", name)
                        })?;
                    let name = name.clone();
                    let join_host = name.clone();
                    let port = endpoint.port;
                    // Keep the permit until the system resolver finishes, even after cancellation.
                    tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        let answers = (name.as_str(), port).to_socket_addrs().map_err(|_| {
                            RouteFailure::new(502, "dns_resolution", "dns_lookup_failed", &name)
                        })?;
                        checked_addresses(answers, allowed).map_err(|error| {
                            RouteFailure::new(
                                error.status(),
                                "dns_resolution",
                                error.reason(),
                                &name,
                            )
                        })
                    })
                    .await
                    .map_err(|_| {
                        RouteFailure::new(
                            502,
                            "dns_resolution",
                            "dns_worker_unavailable",
                            &join_host,
                        )
                    })??
                }
            }
        };
        self.preference.order(&mut addresses);
        Ok(addresses)
    }
}

fn route_pattern(value: &str) -> io::Result<String> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid upstream destination pattern",
        )
    };
    if value.is_empty() || value.len() > 253 || !value.is_ascii() {
        return Err(invalid());
    }
    let canonical = value.to_ascii_lowercase();
    let pattern = canonical.strip_suffix('.').unwrap_or(&canonical);
    let literal = pattern
        .strip_prefix('[')
        .and_then(|part| part.strip_suffix(']'))
        .unwrap_or(pattern);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if pattern.is_empty()
        || pattern.starts_with('.')
        || pattern.ends_with('.')
        || pattern.contains("..")
        || !pattern.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'-' | b'*' | b'?')
        })
    {
        return Err(invalid());
    }
    Ok(pattern.to_owned())
}

fn pattern_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.as_bytes();
    let host = host.as_bytes();
    let (mut part, mut index, mut star, mut retry) = (0, 0, None, 0);
    while index < host.len() {
        if part < pattern.len()
            && (pattern[part] == host[index] || pattern[part] == b'?' && host[index] != b'.')
        {
            part += 1;
            index += 1;
        } else if part < pattern.len() && pattern[part] == b'*' {
            star = Some(part);
            part += 1;
            retry = index;
        } else if let Some(previous) = star {
            retry += 1;
            index = retry;
            part = previous + 1;
        } else {
            return false;
        }
    }
    pattern[part..].iter().all(|byte| *byte == b'*')
}

async fn dial(
    addresses: &[SocketAddr],
    stage: &'static str,
    host: &str,
) -> Result<TcpStream, RouteFailure> {
    let mut timed_out = false;
    let mut last_reason = "io_error";
    for &address in addresses {
        match timeout(CONNECT_ATTEMPT, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last_reason = io_reason(error.kind()),
            Err(_) => timed_out = true,
        }
    }
    Err(RouteFailure::new(
        if timed_out { 504 } else { 502 },
        stage,
        if timed_out { "timeout" } else { last_reason },
        host,
    ))
}

async fn connect_via_gateway(
    gateways: &[SocketAddr],
    destinations: &[SocketAddr],
    gateway_host: &str,
    phase: &mut &'static str,
) -> Result<(SocketAddr, BufReader<TcpStream>), RouteFailure> {
    let mut failure = RouteFailure::new(502, "upstream_connect", "http_502", gateway_host);
    for &destination in destinations {
        *phase = "upstream_connect";
        let mut gateway = BufReader::new(dial(gateways, "upstream_connect", gateway_host).await?);
        let request = format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n");
        *phase = "upstream_request_write";
        http::write_all(&mut gateway, request.as_bytes(), IDLE_TIMEOUT)
            .await
            .map_err(|error| {
                RouteFailure::new(
                    upstream_status(&error),
                    "upstream_request_write",
                    error.reason_code(),
                    gateway_host,
                )
            })?;
        *phase = "upstream_response_head";
        let response = http::read_response(&mut gateway, "CONNECT", IDLE_TIMEOUT)
            .await
            .map_err(|error| {
                RouteFailure::new(
                    upstream_status(&error),
                    "upstream_response_head",
                    error.reason_code(),
                    gateway_host,
                )
            })?;
        match response.status {
            200..=299 => return Ok((destination, gateway)),
            403 => {
                return Err(RouteFailure::new(
                    403,
                    "upstream_connect",
                    "http_403",
                    gateway_host,
                ));
            }
            407 => {
                return Err(RouteFailure::new(
                    502,
                    "upstream_auth",
                    "http_407",
                    gateway_host,
                ));
            }
            code @ (502 | 504) => {
                failure =
                    RouteFailure::new(code, "upstream_connect", status_reason(code), gateway_host)
            }
            // In particular, do not forward an authentication challenge from the gateway.
            _ => {
                return Err(RouteFailure::new(
                    502,
                    "upstream_connect",
                    "upstream_rejected",
                    gateway_host,
                ));
            }
        }
    }
    Err(failure)
}

fn is_listener(destination: SocketAddr, listener: SocketAddr) -> bool {
    if destination.port() != listener.port() {
        return false;
    }
    if !listener.ip().is_unspecified() {
        return destination.ip() == listener.ip();
    }
    // A wildcard IPv6 listener may accept IPv4-mapped clients on some systems.
    // Reject any assigned local address on the same port for either family.
    !matches!(UdpSocket::bind((destination.ip(), 0)), Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddressFailure {
    TooMany,
    Rejected,
    Empty,
}

impl AddressFailure {
    fn status(self) -> u16 {
        match self {
            Self::Rejected => 403,
            Self::TooMany | Self::Empty => 502,
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::TooMany => "too_many_addresses",
            Self::Rejected => "destination_rejected",
            Self::Empty => "no_addresses",
        }
    }
}

fn checked_addresses(
    addresses: impl IntoIterator<Item = SocketAddr>,
    allowed: impl Fn(SocketAddr) -> bool,
) -> Result<Vec<SocketAddr>, AddressFailure> {
    let mut result = Vec::new();
    for (index, address) in addresses.into_iter().enumerate() {
        if index >= ADDRESS_LIMIT {
            return Err(AddressFailure::TooMany);
        }
        if !allowed(address) {
            return Err(AddressFailure::Rejected);
        }
        if !result.contains(&address) {
            result.push(address);
        }
    }
    if result.is_empty() {
        return Err(AddressFailure::Empty);
    }
    Ok(result)
}

fn is_connectable_address(address: SocketAddr) -> bool {
    let ip = address.ip();
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match address {
        SocketAddr::V4(address) => {
            !address.ip().is_broadcast() && (1..240).contains(&address.ip().octets()[0])
        }
        SocketAddr::V6(address) => {
            address.scope_id() == 0 && address.ip().to_ipv4_mapped().is_none()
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
    fn gateway(host: &str, port: u16) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid upstream proxy address",
            )
        };
        if port == 0 {
            return Err(invalid());
        }
        let host = match host.parse::<IpAddr>() {
            Ok(ip) if is_connectable_address(SocketAddr::new(ip, port)) => Host::Ip(ip),
            Ok(_) => return Err(invalid()),
            Err(_) => Host::Dns(dns_name(host).map_err(|_| invalid())?),
        };
        Ok(Self { host, port })
    }

    pub(crate) fn for_request(
        target: &str,
        host_header: &str,
        default_port: u16,
        connect: bool,
    ) -> Result<Self, u16> {
        let destination = Self::parse(target, default_port, connect)?;
        if destination != Self::parse(host_header, default_port, false)? {
            return Err(403);
        }
        Ok(destination)
    }

    pub(crate) fn host(&self) -> String {
        match &self.host {
            Host::Ip(address) => address.to_string(),
            Host::Dns(name) => name.trim_end_matches('.').to_owned(),
        }
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn check_host(&self, authority: &str) -> Result<(), u16> {
        if Self::parse(authority, 443, false)? == *self {
            Ok(())
        } else {
            Err(403)
        }
    }

    fn parse(authority: &str, default_port: u16, require_port: bool) -> Result<Self, u16> {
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
            default_port
        } else {
            suffix
                .strip_prefix(':')
                .filter(|port| !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()))
                .and_then(|port| port.parse::<u16>().ok())
                .filter(|port| *port != 0)
                .ok_or(400u16)?
        };
        Ok(Self { host, port })
    }
}

fn dns_name(label: &str) -> Result<String, u16> {
    let qualified = label.strip_suffix('.').unwrap_or(label);
    if !valid_dns_labels(qualified) {
        return Err(400);
    }
    Ok(qualified.to_ascii_lowercase())
}

fn valid_dns_labels(name: &str) -> bool {
    let lowercase = name.to_ascii_lowercase();
    let numeric_like = |label: &str| {
        label.bytes().all(|byte| byte.is_ascii_digit())
            || label.strip_prefix("0x").is_some_and(|hex| {
                !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
    };
    name.len() <= 253
        && !lowercase.split('.').all(numeric_like)
        && name
            .rsplit('.')
            .next()
            .is_some_and(|label| label.bytes().any(|byte| byte.is_ascii_alphabetic()))
        && name.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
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

    #[tokio::test]
    async fn route_failures_identify_dns_policy_and_refused_origin() {
        use tokio::net::TcpListener;

        let route = Route::new(
            None,
            "system",
            &[("example.test".into(), "127.0.0.1".into())],
            &[],
        )
        .unwrap();
        let endpoint = Endpoint::gateway("example.test", 8081).unwrap();
        let denied = route
            .resolve(&endpoint, "origin_connect", |_| false)
            .await
            .unwrap_err();
        assert_eq!(
            (
                denied.status,
                denied.stage,
                denied.reason,
                denied.host.as_deref()
            ),
            (
                403,
                "dns_resolution",
                "destination_rejected",
                Some("example.test")
            )
        );

        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = reserved.local_addr().unwrap().port();
        drop(reserved);
        let endpoint = Endpoint::gateway("127.0.0.1", port).unwrap();
        let refused = route
            .connect(&endpoint, socket("127.0.0.1:0"))
            .await
            .unwrap_err();
        assert_eq!(
            (refused.status, refused.stage, refused.reason),
            (502, "origin_connect", "connection_refused")
        );
    }

    #[tokio::test]
    async fn upstream_auth_failure_keeps_gateway_identity_and_status() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let gateway = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut client);
            let _ = http::read_request(&mut reader, IDLE_TIMEOUT).await.unwrap();
            drop(reader);
            client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let route = Route::new(Some(("127.0.0.1", port)), "system", &[], &[]).unwrap();
        let endpoint = Endpoint::gateway("127.0.0.1", 18443).unwrap();
        let error = route
            .connect(&endpoint, socket("127.0.0.1:0"))
            .await
            .unwrap_err();
        assert_eq!(
            (
                error.status,
                error.stage,
                error.reason,
                error.host.as_deref()
            ),
            (502, "upstream_auth", "http_407", Some("127.0.0.1"))
        );
        gateway.await.unwrap();
    }

    #[tokio::test]
    async fn stalled_gateway_response_reports_response_head_timeout() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let gateway = tokio::spawn(async move {
            let mut client = BufReader::new(listener.accept().await.unwrap().0);
            let request = http::read_request(&mut client, IDLE_TIMEOUT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(request.method, "CONNECT");
            std::future::pending::<()>().await;
        });
        let route = Route::new(Some(("127.0.0.1", port)), "system", &[], &[]).unwrap();
        let endpoint = Endpoint::gateway("127.0.0.1", 18443).unwrap();
        let error = route
            .connect(&endpoint, socket("127.0.0.1:0"))
            .await
            .unwrap_err();
        assert_eq!(
            (
                error.status,
                error.stage,
                error.reason,
                error.host.as_deref()
            ),
            (504, "upstream_response_head", "timeout", Some("127.0.0.1"))
        );
        gateway.abort();
    }

    fn socket(address: &str) -> SocketAddr {
        address.parse().unwrap()
    }

    #[test]
    fn proxy_authorities_match_hosts_and_allow_nondefault_ports() {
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
        assert_eq!(
            Endpoint::for_request("intranet:8443", "INTRANET:8443", 443, true)
                .unwrap()
                .port,
            8443
        );
        assert_eq!(
            Endpoint::for_request("device.local:8443", "device.local:8443", 443, true)
                .unwrap()
                .host(),
            "device.local"
        );
        assert_eq!(
            Endpoint::for_request("127.0.0.1:8081", "127.0.0.1:8081", 80, false)
                .unwrap()
                .port,
            8081
        );
        assert_eq!(
            Endpoint::for_request("[::1]:9443", "[0:0:0:0:0:0:0:1]:9443", 443, true)
                .unwrap()
                .port,
            9443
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
        assert_eq!(
            Endpoint::parse("example.com:444", 443, true).unwrap().port,
            444
        );
        assert_eq!(
            Endpoint::for_request("example.com:443", "another.example:443", 443, true),
            Err(403)
        );
        assert_eq!(
            Endpoint::for_request("example.com:8443", "example.com", 443, true),
            Err(403)
        );
        assert_eq!(
            Endpoint::for_request("example.com:8443", "example.com:8444", 443, true),
            Err(403)
        );
    }

    #[test]
    fn nonconnectable_dns_answers_are_rejected_before_connection() {
        for address in [
            "0.0.0.0:80",
            "0.1.2.3:80",
            "225.1.1.1:80",
            "240.0.0.1:80",
            "255.255.255.255:80",
            "[::]:443",
            "[::ffff:169.254.169.254]:80",
            "[ff02::1]:80",
        ] {
            assert_eq!(
                checked_addresses(
                    [socket("8.8.8.8:443"), socket(address)],
                    is_connectable_address
                ),
                Err(AddressFailure::Rejected),
                "{address}"
            );
        }
        let a = socket("[2001:4860:4860::8888]:443");
        let b = socket("[fc00::1]:443");
        let c = socket("127.0.0.1:443");
        let d = socket("10.0.0.1:8081");
        let e = socket("169.254.169.254:8081");
        assert_eq!(
            checked_addresses([a, b, a, c, d, e], is_connectable_address).unwrap(),
            vec![a, b, c, d, e]
        );
    }

    #[test]
    fn address_limit_has_distinct_reason_from_empty_dns_answer() {
        use std::net::Ipv4Addr;
        let many = (1..=33).map(|port| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        let overflow = checked_addresses(many, |_| true).unwrap_err();
        assert_eq!(
            (overflow.status(), overflow.reason()),
            (502, "too_many_addresses")
        );
        let empty = checked_addresses([], |_| true).unwrap_err();
        assert_eq!((empty.status(), empty.reason()), (502, "no_addresses"));
    }

    #[test]
    fn request_route_does_not_connect_to_its_own_listener() {
        let public = socket("8.8.8.8:443");
        assert!(is_listener(public, public));
        assert!(!is_listener(public, socket("8.8.8.8:80")));
        assert!(!is_listener(public, socket("8.8.4.4:443")));
        assert!(is_listener(socket("127.0.0.1:443"), socket("0.0.0.0:443")));
        assert!(is_listener(socket("[::1]:443"), socket("0.0.0.0:443")));
        assert!(is_listener(socket("127.0.0.1:443"), socket("[::]:443")));
    }

    #[test]
    fn gateway_settings_and_dns_family_preference() {
        for gateway in ["proxy", "proxy.corp.", "127.0.0.1", "::1"] {
            assert!(
                Route::new(Some((gateway, 3128)), "system", &[], &[]).is_ok(),
                "{gateway}"
            );
        }
        for gateway in [
            "https://proxy",
            "me@proxy",
            "proxy:3128",
            "[::1]",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
        ] {
            assert!(
                Route::new(Some((gateway, 3128)), "system", &[], &[]).is_err(),
                "{gateway}"
            );
        }
        assert!(Route::new(Some(("proxy", 0)), "system", &[], &[]).is_err());
        assert!(Route::new(None, "other", &[], &[]).is_err());

        for overrides in [
            vec![("host.invalid".to_owned(), "0.0.0.0".to_owned())],
            vec![("host.invalid".to_owned(), "224.0.0.1".to_owned())],
            vec![("127.0.0.1".to_owned(), "127.0.0.1".to_owned())],
            vec![
                ("host.invalid".to_owned(), "127.0.0.1".to_owned()),
                ("HOST.invalid".to_owned(), "127.0.0.2".to_owned()),
            ],
        ] {
            assert!(Route::new(None, "system", &overrides, &[]).is_err());
        }

        let a = socket("[2001:4860:4860::8888]:443");
        let b = socket("[2606:4700:4700::1111]:443");
        let c = socket("8.8.8.8:443");
        let d = socket("1.1.1.1:443");
        let mut system = [a, b, c, d];
        DnsPreference::System.order(&mut system);
        assert_eq!(system, [a, c, b, d]);
        let mut ipv4 = [a, b, c, d];
        DnsPreference::Ipv4.order(&mut ipv4);
        assert_eq!(ipv4, [c, a, b, d]);
        let mut ipv6 = [c, d, a, b];
        DnsPreference::Ipv6.order(&mut ipv6);
        assert_eq!(ipv6, [a, c, d, b]);
        let mut fallback = [c, d];
        DnsPreference::Ipv6.order(&mut fallback);
        assert_eq!(fallback, [c, d]);
    }

    #[tokio::test]
    async fn dns_override_bypasses_system_lookup_and_retains_requested_port() {
        let route = Route::new(
            None,
            "system",
            &[("service.invalid".into(), "127.0.0.1".into())],
            &[],
        )
        .unwrap();
        let endpoint =
            Endpoint::for_request("SERVICE.invalid:9443", "service.invalid:9443", 80, false)
                .unwrap();
        let addresses = route
            .resolve(&endpoint, "origin_connect", |_| true)
            .await
            .unwrap();
        assert_eq!(addresses, vec![socket("127.0.0.1:9443")]);
    }

    #[test]
    fn ordered_upstream_rules_select_first_matching_hostname() {
        let route = Route::new(
            None,
            "system",
            &[],
            &[
                ("private.example".into(), None),
                ("api?.example".into(), Some(("127.0.0.1".into(), 3128))),
                ("*".into(), Some(("127.0.0.1".into(), 8081))),
            ],
        )
        .unwrap();
        let selected = |name| Endpoint::gateway(name, 80).unwrap();
        assert!(route.gateway_for(&selected("private.example")).is_none());
        assert_eq!(
            route.gateway_for(&selected("api1.example")).unwrap().port,
            3128
        );
        assert_eq!(
            route.gateway_for(&selected("api12.example")).unwrap().port,
            8081
        );
        assert_eq!(
            route.gateway_for(&selected("other.test")).unwrap().port,
            8081
        );
        assert!(pattern_matches("*.example", "a.b.example"));
        assert!(!pattern_matches("api?.example", "api.x.example"));
        assert!(
            Route::new(
                Some(("127.0.0.1", 3128)),
                "system",
                &[],
                &[("*".into(), None)]
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn http_dns_override_uses_numeric_connect_through_gateway() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway = listener.local_addr().unwrap();
        let service = tokio::spawn(async move {
            let mut connection = BufReader::new(listener.accept().await.unwrap().0);
            let request = http::read_request(&mut connection, IDLE_TIMEOUT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(request.method, "CONNECT");
            assert_eq!(request.target, "127.0.0.1:18443");
            connection
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
        });
        let route = Route::new(
            None,
            "system",
            &[("mapped.invalid".into(), "127.0.0.1".into())],
            &[("*".into(), Some(("127.0.0.1".into(), gateway.port())))],
        )
        .unwrap();
        let endpoint = Endpoint::gateway("mapped.invalid", 18443).unwrap();
        let (address, _, absolute_form) = route
            .connect_http(&endpoint, socket("127.0.0.1:8080"))
            .await
            .unwrap();
        assert_eq!(address, Some(socket("127.0.0.1:18443")));
        assert!(!absolute_form);
        service.await.unwrap();
    }

    #[tokio::test]
    async fn http_gateway_route_rejects_numeric_self_destination_and_listener_gateway() {
        let listener = socket("127.0.0.1:8080");
        let numeric = Endpoint::gateway("127.0.0.1", 8080).unwrap();
        let route = Route::new(
            None,
            "system",
            &[],
            &[("*".into(), Some(("127.0.0.1".into(), 3128)))],
        )
        .unwrap();
        assert!(matches!(
            route.connect_http(&numeric, listener).await,
            Err(RouteFailure { status: 403, .. })
        ));
        let remote_only = Endpoint::gateway("remote-only.invalid", 80).unwrap();
        let route = Route::new(
            None,
            "system",
            &[],
            &[("*".into(), Some(("127.0.0.1".into(), 8080)))],
        )
        .unwrap();
        assert!(matches!(
            route.connect_http(&remote_only, listener).await,
            Err(RouteFailure {
                status: 403,
                stage: "upstream_connect",
                reason: "destination_rejected",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn gateway_connect_pins_numeric_destination_and_preserves_overread() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway = listener.local_addr().unwrap();
        let ipv4 = socket("93.184.216.34:80");
        let ipv6 = socket("[2606:4700:4700::1111]:80");
        let service = tokio::spawn(async move {
            for (destination, response) in [
                (
                    ipv4,
                    &b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"[..],
                ),
                (
                    ipv6,
                    &b"HTTP/1.1 200 Connection Established\r\nContent-Length: 40\r\n\r\nopaque"[..],
                ),
            ] {
                let mut incoming = BufReader::new(listener.accept().await.unwrap().0);
                let request = http::read_request(&mut incoming, IDLE_TIMEOUT)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(request.method, "CONNECT");
                assert_eq!(request.target, destination.to_string());
                assert_eq!(request.headers.len(), 1);
                assert_eq!(request.headers[0].name, "Host");
                assert_eq!(request.headers[0].value, destination.to_string().as_bytes());
                incoming.write_all(response).await.unwrap();
            }
        });
        let mut phase = "upstream_connect";
        let (destination, mut received) =
            connect_via_gateway(&[gateway], &[ipv4, ipv6], "gateway.test", &mut phase)
                .await
                .unwrap();
        assert_eq!(destination, ipv6);
        let mut content = Vec::new();
        received.read_to_end(&mut content).await.unwrap();
        assert_eq!(content, b"opaque");
        service.await.unwrap();
    }

    #[tokio::test]
    async fn configured_gateway_also_receives_loopback_destinations() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway = listener.local_addr().unwrap();
        let target_port = if gateway.port() == 18443 {
            18444
        } else {
            18443
        };
        let destination = socket(&format!("127.0.0.1:{target_port}"));
        let service = tokio::spawn(async move {
            let mut incoming = BufReader::new(listener.accept().await.unwrap().0);
            let request = http::read_request(&mut incoming, IDLE_TIMEOUT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(request.method, "CONNECT");
            assert_eq!(request.target, destination.to_string());
            incoming
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
        });
        let route = Route::new(Some(("127.0.0.1", gateway.port())), "system", &[], &[]).unwrap();
        let endpoint = Endpoint::gateway("127.0.0.1", target_port).unwrap();
        let (connected, _) = route
            .connect(&endpoint, socket("127.0.0.1:0"))
            .await
            .unwrap();
        assert_eq!(connected, destination);
        service.await.unwrap();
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
