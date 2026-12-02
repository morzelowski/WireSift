//! Bounded HTTP capture and same-device desktop web forwarding.

mod http;
mod public_web;
#[cfg(feature = "python")]
mod python;
pub mod tcp_stream;
mod tls;

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{timeout, timeout_at};

use http::{Framing, Header, HttpError};

const ACTIVE_LIMIT: usize = 16;
const CONNECTION_LIMIT: usize = 32;
const EVENT_LIMIT: usize = 32;
const QUEUE_TIMEOUT: Duration = Duration::from_secs(2);
const IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const LIFETIME: Duration = Duration::from_secs(30);
const TUNNEL_LIFETIME: Duration = Duration::from_secs(300);
const DNS_SHUTDOWN_GRACE: Duration = Duration::from_millis(100);

#[derive(Clone)]
pub struct Origin {
    scheme: &'static str,
    host: String,
    address: SocketAddr,
    tls: Option<tls::Client>,
}

impl Origin {
    pub fn new(scheme: &str, host: &str, port: u16, ca_file: Option<&Path>) -> io::Result<Self> {
        let Some((host, address)) = loopback_host(host) else {
            return Err(io::Error::other("The origin must be a loopback host"));
        };
        if port == 0 {
            return Err(io::Error::other("The origin port must be nonzero"));
        }
        let (scheme, tls) = match scheme {
            "http" if ca_file.is_none() => ("http", None),
            "https" => (
                "https",
                Some(tls::Client::load(&host, ca_file).map_err(io::Error::other)?),
            ),
            _ => return Err(io::Error::other("The origin must use HTTP or HTTPS")),
        };
        Ok(Self {
            scheme,
            host,
            address: SocketAddr::new(address, port),
            tls,
        })
    }

    fn default_port(&self) -> u16 {
        if self.tls.is_some() { 443 } else { 80 }
    }

    fn authority(&self) -> String {
        let mut authority = if self.host.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.address.port() != self.default_port() {
            authority.push_str(&format!(":{}", self.address.port()));
        }
        authority
    }

    fn check_authority(&self, authority: &str) -> Result<(), u16> {
        let (host, address) = parse_authority(authority, self.default_port())?;
        if host != self.host || address != self.address {
            return Err(403);
        }
        Ok(())
    }

    fn target(&self, request: &http::RequestHead) -> Result<String, u16> {
        self.check_authority(request_host(request)?)?;
        if request.target.starts_with('/') {
            return Ok(format!("/{}", request.target.trim_start_matches('/')));
        }
        let (scheme, authority, path) = absolute_target(&request.target)?;
        if !scheme.eq_ignore_ascii_case(self.scheme) {
            return if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http") {
                Err(403)
            } else {
                Err(400)
            };
        }
        self.check_authority(authority)?;
        Ok(origin_form(path))
    }

    fn from_request(
        request: &http::RequestHead,
        listener: SocketAddr,
    ) -> Result<(Self, String), u16> {
        let host_header = request_host(request)?;
        let (scheme, authority, path) = absolute_target(&request.target)?;
        if scheme.eq_ignore_ascii_case("https") {
            parse_authority(authority, 443)?;
            return Err(405);
        }
        if !scheme.eq_ignore_ascii_case("http") {
            return Err(400);
        }
        let (host, address) = parse_authority(authority, 80)?;
        if address == listener
            || (listener.ip().is_unspecified()
                && listener.is_ipv4() == address.is_ipv4()
                && listener.port() == address.port())
        {
            return Err(403);
        }
        let origin = Self {
            scheme: "http",
            host,
            address,
            tls: None,
        };
        origin.check_authority(host_header)?;
        Ok((origin, origin_form(path)))
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, SocketAddr), u16> {
    let (host, suffix) = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split_once(']').ok_or(400u16)?
    } else {
        let end = authority.find(':').unwrap_or(authority.len());
        authority.split_at(end)
    };
    let (host, address) = loopback_host(host).ok_or(400u16)?;
    if authority.starts_with('[') && !address.is_ipv6() {
        return Err(400);
    }
    let port = if suffix.is_empty() {
        default_port
    } else {
        suffix
            .strip_prefix(':')
            .filter(|port| !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|port| port.parse::<u16>().ok())
            .filter(|port| *port != 0)
            .ok_or(400u16)?
    };
    Ok((host, SocketAddr::new(address, port)))
}

fn request_host(request: &http::RequestHead) -> Result<&str, u16> {
    let mut hosts = request.headers.iter().filter(|header| header.named("host"));
    let host = hosts
        .next()
        .and_then(|header| std::str::from_utf8(&header.value).ok())
        .ok_or(400u16)?;
    if hosts.next().is_some()
        || !request
            .target
            .bytes()
            .all(|byte| (33..127).contains(&byte) && byte != b'#')
    {
        return Err(400);
    }
    let host = host.trim_matches([' ', '\t']);
    if host.contains(['/', '?', '#']) {
        return Err(400);
    }
    Ok(host)
}

fn absolute_target(target: &str) -> Result<(&str, &str, &str), u16> {
    let (scheme, rest) = target.split_once("://").ok_or(400u16)?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    Ok((scheme, authority, path))
}

fn origin_form(path: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

fn loopback_host(host: &str) -> Option<(String, IpAddr)> {
    if host.eq_ignore_ascii_case("localhost") {
        return Some(("localhost".to_owned(), Ipv4Addr::LOCALHOST.into()));
    }
    let address = host.parse::<IpAddr>().ok()?;
    address
        .is_loopback()
        .then(|| (address.to_string(), address))
}

use tls::TlsMetadata;

pub(crate) struct HttpClientSocket {
    pub client_endpoint: SocketAddr,
    pub listener_endpoint: SocketAddr,
    pub accepted_ns: i64,
}

pub(crate) struct Exchange {
    pub started_ns: i64,
    pub duration_ns: i64,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub request_headers: Vec<Header>,
    pub response_headers: Vec<Header>,
    pub request_preview: Vec<u8>,
    pub response_preview: Vec<u8>,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub tls: Option<TlsMetadata>,
    pub client_socket: Option<HttpClientSocket>,
}

#[derive(Default)]
pub(crate) struct Counters {
    pub dropped: AtomicU64,
    pub failed: AtomicU64,
    pub tls_failed: AtomicU64,
    pub event_drops: AtomicU64,
}

pub(crate) struct Capture {
    pub port: u16,
    pub counters: Arc<Counters>,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

#[derive(Clone)]
enum Routing {
    Fixed(Arc<Origin>),
    Local,
    Desktop(public_web::Resolver),
}

impl Routing {
    async fn connect_http<'a>(
        &'a self,
        request: &http::RequestHead,
        listener: SocketAddr,
    ) -> Result<(Cow<'a, Origin>, String, TcpStream), u16> {
        if let Self::Desktop(resolver) = self {
            let (scheme, authority, path) = absolute_target(&request.target)?;
            if scheme.eq_ignore_ascii_case("http") && parse_authority(authority, 80).is_err() {
                let endpoint = public_web::Endpoint::for_request(
                    authority,
                    request_host(request)?,
                    80,
                    false,
                )?;
                let upstream = resolver.connect(&endpoint, listener).await?;
                let address = upstream.peer_addr().map_err(|_| 502u16)?;
                let origin = Origin {
                    scheme: "http",
                    host: endpoint.host(),
                    address,
                    tls: None,
                };
                return Ok((Cow::Owned(origin), origin_form(path), upstream));
            }
        }
        let (origin, target) = match self {
            Self::Fixed(origin) => (Cow::Borrowed(origin.as_ref()), origin.target(request)?),
            Self::Local | Self::Desktop(_) => {
                let (origin, target) = Origin::from_request(request, listener)?;
                (Cow::Owned(origin), target)
            }
        };
        let upstream = timeout(IDLE_TIMEOUT, TcpStream::connect(origin.address))
            .await
            .map_err(|_| 504u16)?
            .map_err(|_| 502u16)?;
        Ok((origin, target, upstream))
    }
}

impl Capture {
    pub fn start(
        origin: Option<Arc<Origin>>,
        bind_address: SocketAddr,
    ) -> io::Result<(Self, mpsc::Receiver<Exchange>)> {
        Self::start_routed(origin.map_or(Routing::Local, Routing::Fixed), bind_address)
    }

    pub fn start_desktop_proxy(
        bind_address: SocketAddr,
    ) -> io::Result<(Self, mpsc::Receiver<Exchange>)> {
        Self::start_routed(Routing::Desktop(public_web::Resolver::new()), bind_address)
    }

    fn start_routed(
        routing: Routing,
        bind_address: SocketAddr,
    ) -> io::Result<(Self, mpsc::Receiver<Exchange>)> {
        let host = bind_address.ip();
        let same_device = !matches!(routing, Routing::Fixed(_)) && !host.is_loopback();
        let ipv4_wildcard = same_device && host == IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        if (host.is_unspecified() && !ipv4_wildcard)
            || host.is_multicast()
            || host == IpAddr::V4(Ipv4Addr::BROADCAST)
            || matches!(bind_address, SocketAddr::V6(address) if address.scope_id() != 0 || address.ip().to_ipv4_mapped().is_some())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid numeric HTTP listener address",
            ));
        }
        let listener = std::net::TcpListener::bind(bind_address)?;
        listener.set_nonblocking(true)?;
        let listener_endpoint = listener.local_addr()?;
        let port = listener_endpoint.port();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let listener = {
            let _context = runtime.enter();
            TcpListener::from_std(listener)?
        };
        let (stop, stopped) = oneshot::channel();
        let (send, receive) = mpsc::channel(EVENT_LIMIT);
        let counters = Arc::new(Counters::default());
        let worker_counters = counters.clone();
        let worker = thread::Builder::new()
            .name("WireSift HTTP capture".into())
            .spawn(move || {
                runtime.block_on(accept(
                    listener,
                    listener_endpoint,
                    routing,
                    same_device,
                    send,
                    stopped,
                    worker_counters,
                ));
                runtime.shutdown_timeout(DNS_SHUTDOWN_GRACE);
            })?;
        Ok((
            Self {
                port,
                counters,
                stop: Some(stop),
                worker: Some(worker),
            },
            receive,
        ))
    }

    pub fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(worker) = self.worker.take()
            && worker.join().is_err()
        {
            self.counters.failed.fetch_add(1, Relaxed);
        }
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn accept(
    listener: TcpListener,
    listener_endpoint: SocketAddr,
    routing: Routing,
    same_device: bool,
    send: mpsc::Sender<Exchange>,
    mut stop: oneshot::Receiver<()>,
    counters: Arc<Counters>,
) {
    let active = Arc::new(Semaphore::new(ACTIVE_LIMIT));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut stop => break,
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if result.is_err() { counters.failed.fetch_add(1, Relaxed); }
            }
            result = listener.accept() => {
                let Ok((client, client_endpoint)) = result else {
                    counters.failed.fetch_add(1, Relaxed);
                    // A queued peer can disconnect before accept completes.
                    tokio::select! {
                        _ = &mut stop => break,
                        _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                    }
                };
                let accepted_destination = if listener_endpoint.ip().is_unspecified() {
                    client.local_addr().ok()
                } else {
                    Some(listener_endpoint)
                };
                if same_device && !is_same_device(client_endpoint.ip(), accepted_destination) {
                    // A non-loopback bind still admits only this machine as a client.
                    counters.dropped.fetch_add(1, Relaxed);
                    continue;
                }
                // Measure acceptance before the worker admission queue can delay the request.
                let client_socket = accepted_destination.zip(checked_epoch_nanos(SystemTime::now()))
                    .map(|(listener_endpoint, accepted_ns)| HttpClientSocket { client_endpoint, listener_endpoint, accepted_ns });
                if connections.len() >= CONNECTION_LIMIT {
                    counters.dropped.fetch_add(1, Relaxed);
                    continue;
                }
                let (routing, send, active, counters) = (routing.clone(), send.clone(), active.clone(), counters.clone());
                connections.spawn(async move {
                    let Ok(Ok(_permit)) = timeout(QUEUE_TIMEOUT, active.acquire_owned()).await else {
                        counters.dropped.fetch_add(1, Relaxed);
                        return;
                    };
                    handle(client, client_socket, listener_endpoint, &routing, &send, &counters).await;
                });
            }
        }
    }
    connections.shutdown().await;
}

fn is_same_device(peer: IpAddr, destination: Option<SocketAddr>) -> bool {
    peer.is_loopback() || destination.is_some_and(|endpoint| endpoint.ip() == peer)
}

async fn handle(
    client: TcpStream,
    client_socket: Option<HttpClientSocket>,
    listener_endpoint: SocketAddr,
    routing: &Routing,
    send: &mpsc::Sender<Exchange>,
    counters: &Counters,
) {
    let deadline = tokio::time::Instant::now() + LIFETIME;
    let _ = client.set_nodelay(true);
    let (reader, mut writer) = client.into_split();
    let mut reader = BufReader::new(reader);
    let mut request =
        match timeout_at(deadline, http::read_request(&mut reader, IDLE_TIMEOUT)).await {
            Ok(Ok(Some(request))) => request,
            Ok(Ok(None)) => return,
            Ok(Err(error)) => return reject(&mut writer, counters, request_status(&error)).await,
            Err(_) => return reject(&mut writer, counters, 408).await,
        };
    if request.method == "CONNECT" {
        if let Routing::Desktop(resolver) = routing {
            return handle_connect(
                &mut reader,
                &mut writer,
                &request,
                listener_endpoint,
                resolver,
                counters,
            )
            .await;
        }
        return reject(&mut writer, counters, 405).await;
    }
    if !matches!(
        request.method.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) {
        return reject(&mut writer, counters, 501).await;
    }
    let started = Instant::now();
    let started_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, nanos);
    let mut response_started = false;
    let result = timeout_at(deadline, async {
        let (origin, target, upstream) = routing.connect_http(&request, listener_endpoint).await?;
        request.target = target;
        if let Some(tls) = &origin.tls {
            match timeout(IDLE_TIMEOUT, tls.connect(upstream)).await {
                Ok(Ok((stream, metadata))) => {
                    forward(
                        &mut reader,
                        &mut writer,
                        stream,
                        &origin,
                        request,
                        &mut response_started,
                        Some(metadata),
                    )
                    .await
                }
                Ok(Err(_)) => {
                    counters.tls_failed.fetch_add(1, Relaxed);
                    Err(502)
                }
                Err(_) => Err(504),
            }
        } else {
            forward(
                &mut reader,
                &mut writer,
                upstream,
                &origin,
                request,
                &mut response_started,
                None,
            )
            .await
        }
    })
    .await;
    match result {
        Ok(Ok(mut exchange)) => {
            exchange.started_ns = started_ns;
            exchange.duration_ns = nanos(started.elapsed());
            exchange.client_socket = client_socket;
            if send.try_send(exchange).is_err() {
                counters.event_drops.fetch_add(1, Relaxed);
            }
        }
        _ if response_started => {
            counters.failed.fetch_add(1, Relaxed);
        }
        Ok(Err(status)) => reject(&mut writer, counters, status).await,
        Err(_) => reject(&mut writer, counters, 504).await,
    }
}

async fn handle_connect<R, W>(
    reader: R,
    mut writer: W,
    request: &http::RequestHead,
    listener: SocketAddr,
    resolver: &public_web::Resolver,
    counters: &Counters,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let target = (|| {
        if !matches!(request.framing, Framing::Empty | Framing::Fixed(0)) {
            return Err(400);
        }
        public_web::Endpoint::for_request(&request.target, request_host(request)?, 443, true)
    })();
    let endpoint = match target {
        Ok(endpoint) => endpoint,
        Err(status) => return reject(&mut writer, counters, status).await,
    };
    let upstream = match resolver.connect(&endpoint, listener).await {
        Ok(stream) => stream,
        Err(status) => return reject(&mut writer, counters, status).await,
    };
    if let Ok(Err(_)) = timeout(
        TUNNEL_LIFETIME,
        public_web::tunnel(reader, writer, upstream),
    )
    .await
    {
        counters.failed.fetch_add(1, Relaxed);
    }
}

async fn forward<R, W, S>(
    reader: &mut R,
    writer: &mut W,
    upstream: S,
    origin: &Origin,
    request: http::RequestHead,
    response_started: &mut bool,
    tls: Option<TlsMetadata>,
) -> Result<Exchange, u16>
where
    R: tokio::io::AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut upstream = BufReader::new(upstream);
    let authority = origin.authority();
    let mut request_headers = end_to_end(request.headers, true);
    request_headers.push(header("Host", authority.as_bytes()));
    if let Framing::Fixed(length) = request.framing {
        request_headers.push(header("Content-Length", length.to_string().as_bytes()));
    }
    let first_line = format!("{} {} HTTP/1.1", request.method, request.target);
    http::write_all(
        &mut upstream,
        &serialize_head(&first_line, &request_headers, false),
        IDLE_TIMEOUT,
    )
    .await
    .map_err(upstream_status)?;
    let request_body =
        http::forward_body(reader, &mut upstream, request.framing, IDLE_TIMEOUT, false)
            .await
            .map_err(request_body_status)?;
    timeout(IDLE_TIMEOUT, upstream.flush())
        .await
        .map_err(|_| 504u16)?
        .map_err(|_| 502u16)?;

    let response = http::read_response(&mut upstream, &request.method, IDLE_TIMEOUT)
        .await
        .map_err(upstream_status)?;
    let declared_size = response
        .headers
        .iter()
        .find(|header| header.named("content-length"))
        .map(|header| header.value.trim_ascii().to_owned());
    let mut response_headers = end_to_end(response.headers, false);
    let chunked = matches!(response.framing, Framing::Chunked | Framing::Eof);
    match response.status {
        204 => {}
        205 => response_headers.push(header("Content-Length", b"0")),
        _ => {
            if let Some(length) = declared_size {
                response_headers.push(header("Content-Length", &length));
            }
        }
    }
    let first_line = format!("HTTP/1.1 {} {}", response.status, response.reason);
    *response_started = true;
    http::write_all(
        writer,
        &serialize_head(&first_line, &response_headers, chunked),
        IDLE_TIMEOUT,
    )
    .await
    .map_err(upstream_status)?;
    let response_body = http::forward_body(
        &mut upstream,
        writer,
        response.framing,
        IDLE_TIMEOUT,
        chunked,
    )
    .await
    .map_err(upstream_status)?;
    timeout(IDLE_TIMEOUT, writer.shutdown())
        .await
        .map_err(|_| 504u16)?
        .map_err(|_| 502u16)?;
    Ok(Exchange {
        started_ns: 0,
        duration_ns: 0,
        method: request.method,
        url: format!("{}://{authority}{}", origin.scheme, request.target),
        status: response.status,
        request_headers,
        response_headers,
        request_preview: request_body.preview,
        response_preview: response_body.preview,
        request_bytes: request_body.total,
        response_bytes: response_body.total,
        tls,
        client_socket: None,
    })
}

impl Header {
    fn named(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }
}

fn end_to_end(mut headers: Vec<Header>, request: bool) -> Vec<Header> {
    let nominated: Vec<_> = headers
        .iter()
        .filter(|header| header.named("connection") || header.named("proxy-connection"))
        .flat_map(|header| {
            header
                .value
                .split(|byte| *byte == b',')
                .map(|value| value.trim_ascii().to_owned())
        })
        .collect();
    headers.retain(|header| {
        let name = header.name.to_ascii_lowercase();
        !matches!(
            name.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "proxy-authorization"
                | "proxy-authenticate"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
        ) && !(request && name == "host")
            && !nominated
                .iter()
                .any(|value| value.eq_ignore_ascii_case(name.as_bytes()))
    });
    headers
}

fn header(name: &str, value: &[u8]) -> Header {
    Header {
        name: name.into(),
        value: value.to_owned(),
    }
}

fn serialize_head(first_line: &str, headers: &[Header], chunked: bool) -> Vec<u8> {
    let mut output = first_line.as_bytes().to_owned();
    output.extend_from_slice(b"\r\n");
    for header in headers {
        output.extend_from_slice(header.name.as_bytes());
        output.extend_from_slice(b": ");
        output.extend_from_slice(&header.value);
        output.extend_from_slice(b"\r\n");
    }
    if chunked {
        output.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    output.extend_from_slice(b"Connection: close\r\n\r\n");
    output
}

async fn reject(writer: &mut (impl AsyncWrite + Unpin), counters: &Counters, status: u16) {
    counters.failed.fetch_add(1, Relaxed);
    let response = format!(
        "HTTP/1.1 {status} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        reason(status)
    );
    let _ = http::write_all(writer, response.as_bytes(), IDLE_TIMEOUT).await;
}

fn request_status(error: &HttpError) -> u16 {
    match error {
        HttpError::Timeout => 408,
        HttpError::HeaderTooLarge => 431,
        HttpError::UnsupportedVersion => 505,
        HttpError::UnsupportedTransfer | HttpError::Upgrade => 501,
        HttpError::Expectation => 417,
        _ => 400,
    }
}

fn request_body_status(error: HttpError) -> u16 {
    match error {
        HttpError::Timeout => 408,
        HttpError::UnexpectedEof => 400,
        _ => 502,
    }
}

fn upstream_status(error: HttpError) -> u16 {
    if matches!(error, HttpError::Timeout) {
        504
    } else {
        502
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        205 => "Reset Content",
        304 => "Not Modified",
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        417 => "Expectation Failed",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "",
    }
}

fn nanos(duration: Duration) -> i64 {
    i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX)
}

fn checked_epoch_nanos(time: SystemTime) -> Option<i64> {
    i64::try_from(time.duration_since(UNIX_EPOCH).ok()?.as_nanos()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(target: &str, host: &str) -> http::RequestHead {
        http::RequestHead {
            method: "GET".into(),
            target: target.into(),
            headers: vec![header("Host", host.as_bytes())],
            framing: Framing::Empty,
        }
    }

    #[test]
    fn request_routing_uses_numeric_loopback_and_preserves_paths() {
        let listener = "127.0.0.1:8000".parse().unwrap();
        let (origin, path) = Origin::from_request(
            &request("HTTP://LOCALHOST:8080/a//%2F?", "localhost:8080"),
            listener,
        )
        .ok()
        .unwrap();
        assert_eq!(origin.address, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(origin.authority(), "localhost:8080");
        assert_eq!(path, "/a//%2F?");

        let (origin, path) = Origin::from_request(
            &request("http://[0:0:0:0:0:0:0:1]?x=1", "[::1]:80"),
            listener,
        )
        .ok()
        .unwrap();
        assert_eq!(origin.address, "[::1]:80".parse().unwrap());
        assert_eq!(origin.authority(), "[::1]");
        assert_eq!(path, "/?x=1");
    }

    #[test]
    fn interface_listeners_require_same_device_and_prevent_wildcard_self_routing() {
        let destination = Some("192.0.2.1:8000".parse().unwrap());
        assert!(is_same_device("192.0.2.1".parse().unwrap(), destination));
        assert!(is_same_device(Ipv4Addr::LOCALHOST.into(), destination));
        assert!(!is_same_device("192.0.2.2".parse().unwrap(), destination));
        assert!(!is_same_device("192.0.2.1".parse().unwrap(), None));

        let wildcard = "0.0.0.0:8000".parse().unwrap();
        let request = request("http://127.0.0.1:8000/status", "127.0.0.1:8000");
        assert!(matches!(Origin::from_request(&request, wildcard), Err(403)));
    }

    #[test]
    fn request_routing_rejects_unavailable_destinations_without_dialing() {
        let listener = "127.0.0.1:8000".parse().unwrap();
        for (target, host, status) in [
            ("/owned", "127.0.0.1:8080", 400),
            ("http://outside.test/owned", "outside.test", 400),
            ("http://192.0.2.1/owned", "192.0.2.1", 400),
            (
                "http://127.0.0.1:8080/owned#fragment",
                "127.0.0.1:8080",
                400,
            ),
            ("https://127.0.0.1/owned", "127.0.0.1", 405),
            ("http://localhost:8000/owned", "localhost:8000", 403),
            ("http://127.0.0.1:8080/owned", "localhost:8080", 403),
            ("http://127.0.0.1:8080/owned", "127.0.0.1:8081", 403),
            ("http://[::1]extra:8080/owned", "[::1]:8080", 400),
        ] {
            assert_eq!(
                Origin::from_request(&request(target, host), listener).err(),
                Some(status)
            );
        }
        let mut duplicate = request("http://localhost:8080/owned", "localhost:8080");
        duplicate.headers.push(header("Host", b"localhost:8080"));
        assert_eq!(Origin::from_request(&duplicate, listener).err(), Some(400));
    }

    #[test]
    fn accepted_timestamp_requires_representable_epoch_nanoseconds() {
        assert_eq!(checked_epoch_nanos(UNIX_EPOCH), Some(0));
        assert_eq!(
            checked_epoch_nanos(UNIX_EPOCH + Duration::from_secs(1)),
            Some(1_000_000_000)
        );
        assert_eq!(
            checked_epoch_nanos(UNIX_EPOCH - Duration::from_secs(1)),
            None
        );
        assert_eq!(
            checked_epoch_nanos(UNIX_EPOCH + Duration::from_secs(10_000_000_000)),
            None
        );
    }
}
