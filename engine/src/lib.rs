//! Bounded HTTP capture and same-device desktop web forwarding.

mod ca;
mod http;
mod public_web;
#[cfg(feature = "python")]
mod python;
pub mod tcp_stream;
mod tls;

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, join, split};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{timeout, timeout_at};
use tokio_rustls::TlsAcceptor;

use http::{Framing, Header, HttpError};

const ACTIVE_LIMIT: usize = 16;
const CONNECTION_LIMIT: usize = 32;
// A browser can open dozens of concurrent HTTPS origins on one page. Keep a
// finite per-listener cap without rejecting normal multi-origin page loads.
const TUNNEL_LIMIT: usize = 128;
const EVENT_LIMIT: usize = 32;
const FAILURE_DETAIL_LIMIT: usize = 128;
const QUEUE_TIMEOUT: Duration = Duration::from_secs(2);
const STOP_DRAIN_GRACE: Duration = Duration::from_secs(2);
const IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const LIFETIME: Duration = Duration::from_secs(30);
const TUNNEL_LIFETIME: Duration = Duration::from_secs(300);
const INSPECTED_CERT_LIMIT: usize = 64;
const DNS_SHUTDOWN_GRACE: Duration = Duration::from_millis(100);
static NEXT_CAPTURE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct Origin {
    scheme: &'static str,
    host: String,
    port: u16,
    address: Option<SocketAddr>,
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
            port,
            address: Some(SocketAddr::new(address, port)),
            tls,
        })
    }

    fn default_port(&self) -> u16 {
        if self.scheme == "https" { 443 } else { 80 }
    }

    fn authority(&self) -> String {
        let mut authority = if self.host.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port != self.default_port() {
            authority.push_str(&format!(":{}", self.port));
        }
        authority
    }

    fn check_authority(&self, authority: &str) -> Result<(), u16> {
        let (host, address) = parse_authority(authority, self.default_port())?;
        if host != self.host || Some(address) != self.address {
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
            port: address.port(),
            address: Some(address),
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

#[derive(Clone, Copy)]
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
    pub capture_id: u64,
    pub request_first_line: String,
    pub response_first_line: String,
}

pub(crate) struct BodyChunk {
    pub capture_id: u64,
    pub direction: u8,
    pub offset: u64,
    pub data: Vec<u8>,
}

pub(crate) enum CaptureEvent {
    Chunk(BodyChunk),
    Exchange(Box<Exchange>),
}

pub(crate) struct FailureDetail {
    pub code: &'static str,
    pub stage: &'static str,
    pub host: Option<String>,
    pub reason: &'static str,
}

impl FailureDetail {
    fn new(
        code: &'static str,
        stage: &'static str,
        host: Option<&str>,
        reason: &'static str,
    ) -> Self {
        // The project diagnostic never receives a URL, request line, or raw I/O text.
        let host = host
            .filter(|host| {
                !host.is_empty()
                    && host.len() <= 255
                    && host.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric()
                            || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
                    })
            })
            .map(str::to_owned);
        Self {
            code,
            stage,
            host,
            reason,
        }
    }

    fn rejected(status: u16) -> Self {
        Self::new(
            "proxy_network_failed",
            "request_rejected",
            None,
            status_reason(status),
        )
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        400 => "http_400",
        403 => "http_403",
        405 => "http_405",
        408 => "http_408",
        417 => "http_417",
        431 => "http_431",
        501 => "http_501",
        502 => "http_502",
        503 => "http_503",
        504 => "http_504",
        505 => "http_505",
        _ => "http_error",
    }
}

#[derive(Default)]
pub(crate) struct Counters {
    pub dropped: AtomicU64,
    pub failed: AtomicU64,
    pub tls_failed: AtomicU64,
    pub event_drops: AtomicU64,
    active_recordings: AtomicU64,
    failure_details: Mutex<VecDeque<FailureDetail>>,
    failure_detail_drops: AtomicU64,
}

impl Counters {
    fn push_detail(&self, detail: FailureDetail) {
        let mut details = self
            .failure_details
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if details.len() == FAILURE_DETAIL_LIMIT {
            details.pop_front();
            self.failure_detail_drops.fetch_add(1, Relaxed);
        }
        details.push_back(detail);
    }

    fn failure(&self, detail: FailureDetail) {
        self.failed.fetch_add(1, Relaxed);
        self.push_detail(detail);
    }

    pub(crate) fn drain_failure_details(&self, limit: usize) -> (Vec<FailureDetail>, u64) {
        let mut details = self
            .failure_details
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let count = limit.min(FAILURE_DETAIL_LIMIT).min(details.len());
        let drained = details.drain(..count).collect();
        let dropped = self.failure_detail_drops.swap(0, Relaxed);
        (drained, dropped)
    }
}

struct RecordingGuard<'a> {
    counters: &'a Counters,
    armed: bool,
}

impl<'a> RecordingGuard<'a> {
    fn new(counters: &'a Counters) -> Self {
        counters.active_recordings.fetch_add(1, Relaxed);
        Self {
            counters,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        if self.armed {
            self.armed = false;
            self.counters.active_recordings.fetch_sub(1, Relaxed);
        }
    }
}

impl Drop for RecordingGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.counters.active_recordings.fetch_sub(1, Relaxed);
            // A task cancelled during recording has no Exchange to report.
            // Panics are counted by the JoinSet instead of twice here.
            if !std::thread::panicking() {
                self.counters.failure(FailureDetail::new(
                    "proxy_network_failed",
                    "capture_lifecycle",
                    None,
                    "cancelled",
                ));
            }
        }
    }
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
    Desktop {
        route: public_web::Route,
        inspection: Option<Arc<Inspection>>,
    },
}

struct Inspection {
    ca: ca::LocalCa,
    client: tls::ClientFactory,
    certificates: Mutex<HashMap<String, TlsAcceptor>>,
}

impl Inspection {
    fn load(directory: &Path) -> io::Result<Self> {
        Ok(Self {
            ca: ca::LocalCa::load(directory)?,
            client: tls::ClientFactory::load(None).map_err(io::Error::other)?,
            certificates: Mutex::new(HashMap::new()),
        })
    }

    fn acceptor(&self, host: &str) -> io::Result<TlsAcceptor> {
        let mut certificates = self
            .certificates
            .lock()
            .map_err(|_| io::Error::other("Certificate cache failed"))?;
        if let Some(acceptor) = certificates.get(host) {
            return Ok(acceptor.clone());
        }
        let (chain, key) = self.ca.issue(host)?;
        let acceptor = tls::server_acceptor(chain, key).map_err(io::Error::other)?;
        if certificates.len() >= INSPECTED_CERT_LIMIT {
            certificates.clear();
        }
        certificates.insert(host.to_owned(), acceptor.clone());
        Ok(acceptor)
    }
}

impl Routing {
    async fn connect_http<'a>(
        &'a self,
        request: &http::RequestHead,
        listener: SocketAddr,
    ) -> Result<
        (
            Cow<'a, Origin>,
            String,
            Option<String>,
            BufReader<TcpStream>,
            Option<String>,
        ),
        ForwardError,
    > {
        if let Self::Desktop { route, .. } = self {
            let (scheme, authority, path) = absolute_target(&request.target)?;
            if !scheme.eq_ignore_ascii_case("http") {
                return Err(ForwardError::from(
                    if scheme.eq_ignore_ascii_case("https") {
                        405
                    } else {
                        400
                    },
                ));
            }
            let endpoint =
                public_web::Endpoint::for_request(authority, request_host(request)?, 80, false)?;
            let (address, upstream, proxied) = route
                .connect_http(&endpoint, listener)
                .await
                .map_err(ForwardError::route)?;
            let gateway_host = if proxied {
                Some(
                    route
                        .gateway_for(&endpoint)
                        .ok_or_else(|| {
                            ForwardError::status(502, "upstream_connect", &endpoint.host())
                        })?
                        .host(),
                )
            } else {
                None
            };
            let origin = Origin {
                scheme: "http",
                host: endpoint.host(),
                port: endpoint.port(),
                address,
                tls: None,
            };
            let target = origin_form(path);
            let wire_target = proxied.then(|| format!("http://{}{target}", origin.authority()));
            return Ok((
                Cow::Owned(origin),
                target,
                wire_target,
                upstream,
                gateway_host,
            ));
        }
        let (origin, target) = match self {
            Self::Fixed(origin) => (Cow::Borrowed(origin.as_ref()), origin.target(request)?),
            Self::Local | Self::Desktop { .. } => {
                let (origin, target) = Origin::from_request(request, listener)?;
                (Cow::Owned(origin), target)
            }
        };
        let host = origin.host.clone();
        let upstream = timeout(
            IDLE_TIMEOUT,
            TcpStream::connect(
                origin
                    .address
                    .ok_or_else(|| ForwardError::status(502, "origin_connect", &host))?,
            ),
        )
        .await
        .map_err(|_| {
            ForwardError::new(
                "proxy_network_failed",
                504,
                "origin_connect",
                "timeout",
                &host,
            )
        })?
        .map_err(|error| {
            ForwardError::new(
                "proxy_network_failed",
                502,
                "origin_connect",
                io_reason(error.kind()),
                &host,
            )
        })?;
        Ok((origin, target, None, BufReader::new(upstream), None))
    }
}

impl Capture {
    pub fn start(
        origin: Option<Arc<Origin>>,
        bind_address: SocketAddr,
    ) -> io::Result<(Self, mpsc::Receiver<CaptureEvent>)> {
        Self::start_routed(origin.map_or(Routing::Local, Routing::Fixed), bind_address)
    }

    pub fn start_desktop_proxy_inspecting(
        bind_address: SocketAddr,
        upstream: Option<(&str, u16)>,
        dns_preference: &str,
        dns_overrides: &[(String, String)],
        upstream_rules: &[(String, Option<(String, u16)>)],
        ca_directory: Option<&Path>,
    ) -> io::Result<(Self, mpsc::Receiver<CaptureEvent>)> {
        let inspection = ca_directory
            .map(Inspection::load)
            .transpose()?
            .map(Arc::new);
        Self::start_routed(
            Routing::Desktop {
                route: public_web::Route::new(
                    upstream,
                    dns_preference,
                    dns_overrides,
                    upstream_rules,
                )?,
                inspection,
            },
            bind_address,
        )
    }

    fn start_routed(
        routing: Routing,
        bind_address: SocketAddr,
    ) -> io::Result<(Self, mpsc::Receiver<CaptureEvent>)> {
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
            self.counters.failure(FailureDetail::new(
                "proxy_network_failed",
                "capture_lifecycle",
                None,
                "worker_panic",
            ));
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
    send: mpsc::Sender<CaptureEvent>,
    mut stop: oneshot::Receiver<()>,
    counters: Arc<Counters>,
) {
    let slots = Arc::new(ConnectionSlots {
        http: Semaphore::new(ACTIVE_LIMIT),
        tunnels: Semaphore::new(TUNNEL_LIMIT),
    });
    let connection_limit = if matches!(routing, Routing::Desktop { .. }) {
        CONNECTION_LIMIT + TUNNEL_LIMIT
    } else {
        CONNECTION_LIMIT
    };
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut stop => break,
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if result.is_err() { counters.failure(FailureDetail::new("proxy_network_failed", "capture_lifecycle", None, "worker_panic")); }
            }
            result = listener.accept() => {
                let Ok((client, client_endpoint)) = result else {
                    counters.failure(FailureDetail::new("proxy_network_failed", "listener", None, "io_error"));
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
                if connections.len() >= connection_limit {
                    counters.dropped.fetch_add(1, Relaxed);
                    continue;
                }
                let (routing, send, slots, counters) = (routing.clone(), send.clone(), slots.clone(), counters.clone());
                connections.spawn(async move {
                    handle(client, client_socket, listener_endpoint, &routing, &send, &counters, &slots).await;
                });
            }
        }
    }
    // A client can finish reading its response while its body event is still
    // waiting for the bounded recording channel. Close the listener, let only
    // active recordings finish, then abort idle connections without delay.
    drop(listener);
    if counters.active_recordings.load(Relaxed) > 0 {
        let _ = timeout(STOP_DRAIN_GRACE, async {
            while counters.active_recordings.load(Relaxed) > 0 && !connections.is_empty() {
                tokio::select! {
                    result = connections.join_next() => {
                        if result.is_some_and(|result| result.is_err_and(|error| error.is_panic())) {
                            counters.failure(FailureDetail::new("proxy_network_failed", "capture_lifecycle", None, "worker_panic"));
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        })
        .await;
    }
    connections.abort_all();
    while let Some(result) = connections.join_next().await {
        if result.is_err_and(|error| error.is_panic()) {
            counters.failure(FailureDetail::new(
                "proxy_network_failed",
                "capture_lifecycle",
                None,
                "worker_panic",
            ));
        }
    }
}

fn is_same_device(peer: IpAddr, destination: Option<SocketAddr>) -> bool {
    peer.is_loopback() || destination.is_some_and(|endpoint| endpoint.ip() == peer)
}

struct ConnectionSlots {
    http: Semaphore,
    tunnels: Semaphore,
}

async fn handle(
    client: TcpStream,
    client_socket: Option<HttpClientSocket>,
    listener_endpoint: SocketAddr,
    routing: &Routing,
    send: &mpsc::Sender<CaptureEvent>,
    counters: &Counters,
    slots: &ConnectionSlots,
) {
    let Ok(Ok(http_permit)) = timeout(QUEUE_TIMEOUT, slots.http.acquire()).await else {
        counters.dropped.fetch_add(1, Relaxed);
        return;
    };
    let deadline = tokio::time::Instant::now() + LIFETIME;
    let _ = client.set_nodelay(true);
    let (reader, mut writer) = client.into_split();
    let mut reader = BufReader::new(reader);
    let mut request =
        match timeout_at(deadline, http::read_request(&mut reader, IDLE_TIMEOUT)).await {
            Ok(Ok(Some(request))) => request,
            Ok(Ok(None)) => return,
            Ok(Err(error)) => {
                return reject_detail(
                    &mut writer,
                    counters,
                    request_status(&error),
                    FailureDetail::new(
                        "proxy_network_failed",
                        "request_head",
                        None,
                        error.reason_code(),
                    ),
                )
                .await;
            }
            Err(_) => {
                return reject_detail(
                    &mut writer,
                    counters,
                    408,
                    FailureDetail::new("proxy_network_failed", "request_head", None, "timeout"),
                )
                .await;
            }
        };
    if request.method == "CONNECT" {
        let Routing::Desktop { route, inspection } = routing else {
            return reject(&mut writer, counters, 405).await;
        };
        let endpoint = match connect_endpoint(&request) {
            Ok(endpoint) => endpoint,
            Err(status) => return reject(&mut writer, counters, status).await,
        };
        if let Some(inspection) = inspection {
            drop(http_permit);
            let Ok(Ok(_tunnel_permit)) = timeout(QUEUE_TIMEOUT, slots.tunnels.acquire()).await
            else {
                return reject(&mut writer, counters, 503).await;
            };
            return handle_inspected_connect(
                &mut reader,
                &mut writer,
                &endpoint,
                listener_endpoint,
                route,
                inspection,
                send,
                counters,
                client_socket,
                tokio::time::Instant::now() + TUNNEL_LIFETIME,
            )
            .await;
        }
        drop(http_permit);
        let Ok(Ok(_tunnel_permit)) = timeout(QUEUE_TIMEOUT, slots.tunnels.acquire()).await else {
            return reject(&mut writer, counters, 503).await;
        };
        return handle_connect(
            &mut reader,
            &mut writer,
            &endpoint,
            listener_endpoint,
            route,
            counters,
        )
        .await;
    }
    if !matches!(
        request.method.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) {
        return reject(&mut writer, counters, 501).await;
    }
    let mut recording = RecordingGuard::new(counters);
    let started = Instant::now();
    let started_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, nanos);
    let mut response_started = false;
    let request_host = request_host(&request).unwrap_or_default().to_owned();
    let result = timeout_at(deadline, async {
        let (origin, target, wire_target, upstream, gateway_host) =
            routing.connect_http(&request, listener_endpoint).await?;
        request.target = target;
        if let Some(tls) = &origin.tls {
            // Fixed HTTPS origins dial directly, so their reader is still empty.
            match timeout(IDLE_TIMEOUT, tls.connect(upstream.into_inner())).await {
                Ok(Ok((stream, metadata))) => {
                    let mut upstream = BufReader::new(stream);
                    forward(
                        &mut reader,
                        &mut writer,
                        &mut upstream,
                        &origin,
                        request,
                        wire_target.as_deref(),
                        gateway_host.as_deref(),
                        &mut response_started,
                        Some(metadata),
                        true,
                        send,
                    )
                    .await
                }
                Ok(Err(error)) => {
                    let (code, status, reason) = classify_origin_tls(Some(&error));
                    if code == "tls_verification_failed" {
                        counters.tls_failed.fetch_add(1, Relaxed);
                    }
                    Err(ForwardError::new(
                        code,
                        status,
                        "origin_tls",
                        reason,
                        &origin.host,
                    ))
                }
                Err(_) => {
                    let (code, status, reason) = classify_origin_tls(None);
                    Err(ForwardError::new(
                        code,
                        status,
                        "origin_tls",
                        reason,
                        &origin.host,
                    ))
                }
            }
        } else {
            let mut upstream = upstream;
            forward(
                &mut reader,
                &mut writer,
                &mut upstream,
                &origin,
                request,
                wire_target.as_deref(),
                gateway_host.as_deref(),
                &mut response_started,
                None,
                true,
                send,
            )
            .await
        }
    })
    .await;
    match result {
        Ok(Ok((mut exchange, _))) => {
            exchange.started_ns = started_ns;
            exchange.duration_ns = nanos(started.elapsed());
            exchange.client_socket = client_socket;
            if send
                .send(CaptureEvent::Exchange(Box::new(exchange)))
                .await
                .is_err()
            {
                counters.event_drops.fetch_add(1, Relaxed);
            }
            recording.disarm();
        }
        Ok(Err(error)) if response_started => {
            counters.failure(error.detail());
            recording.disarm();
        }
        Err(_) if response_started => {
            counters.failure(FailureDetail::new(
                "proxy_network_failed",
                "capture_lifecycle",
                Some(&request_host),
                "timeout",
            ));
            recording.disarm();
        }
        Ok(Err(error)) => {
            recording.disarm();
            reject_detail(&mut writer, counters, error.status, error.detail()).await;
        }
        Err(_) => {
            recording.disarm();
            reject_detail(
                &mut writer,
                counters,
                504,
                FailureDetail::new(
                    "proxy_network_failed",
                    "capture_lifecycle",
                    Some(&request_host),
                    "timeout",
                ),
            )
            .await;
        }
    }
}

fn connect_endpoint(request: &http::RequestHead) -> Result<public_web::Endpoint, u16> {
    if !matches!(request.framing, Framing::Empty | Framing::Fixed(0)) {
        return Err(400);
    }
    public_web::Endpoint::for_request(&request.target, request_host(request)?, 443, true)
}

fn inspected_target(
    request: &http::RequestHead,
    endpoint: &public_web::Endpoint,
) -> Result<String, u16> {
    endpoint.check_host(request_host(request)?)?;
    if request.target.starts_with('/') {
        return Ok(origin_form(&request.target));
    }
    let (scheme, authority, path) = absolute_target(&request.target)?;
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(403);
    }
    endpoint.check_host(authority)?;
    Ok(origin_form(path))
}

#[expect(
    clippy::too_many_arguments,
    reason = "the connection carries explicit route, inspection, and recording state"
)]
async fn handle_inspected_connect<R, W>(
    reader: &mut R,
    writer: &mut W,
    endpoint: &public_web::Endpoint,
    listener: SocketAddr,
    route: &public_web::Route,
    inspection: &Inspection,
    send: &mpsc::Sender<CaptureEvent>,
    counters: &Counters,
    client_socket: Option<HttpClientSocket>,
    deadline: tokio::time::Instant,
) where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let host = endpoint.host();
    let (address, upstream) = match route.connect(endpoint, listener).await {
        Ok(connected) => connected,
        Err(error) => {
            return reject_detail(
                writer,
                counters,
                error.status,
                FailureDetail::new(
                    "proxy_network_failed",
                    error.stage,
                    error.host.as_deref().or(Some(host.as_str())),
                    error.reason,
                ),
            )
            .await;
        }
    };
    let client = match inspection.client.for_host(&host) {
        Ok(client) => client,
        Err(_) => {
            return reject_detail(
                writer,
                counters,
                502,
                FailureDetail::new(
                    "proxy_network_failed",
                    "origin_tls",
                    Some(&host),
                    "invalid_server_name",
                ),
            )
            .await;
        }
    };
    let (upstream, metadata) = match timeout(IDLE_TIMEOUT, client.connect(upstream)).await {
        Ok(Ok(connected)) => connected,
        Ok(Err(error)) => {
            let (code, status, reason) = classify_origin_tls(Some(&error));
            if code == "tls_verification_failed" {
                counters.tls_failed.fetch_add(1, Relaxed);
            }
            return reject_detail(
                writer,
                counters,
                status,
                FailureDetail::new(code, "origin_tls", Some(&host), reason),
            )
            .await;
        }
        Err(_) => {
            let (code, status, reason) = classify_origin_tls(None);
            return reject_detail(
                writer,
                counters,
                status,
                FailureDetail::new(code, "origin_tls", Some(&host), reason),
            )
            .await;
        }
    };
    let acceptor = match inspection.acceptor(&host) {
        Ok(acceptor) => acceptor,
        Err(_) => {
            return reject_detail(
                writer,
                counters,
                502,
                client_tls_detail(&host, "ca_issue_failed"),
            )
            .await;
        }
    };
    if let Err(error) = http::write_all(
        writer,
        b"HTTP/1.1 200 Connection Established\r\n\r\n",
        IDLE_TIMEOUT,
    )
    .await
    {
        counters.failure(FailureDetail::new(
            "proxy_network_failed",
            "client_response_write",
            Some(&host),
            error.reason_code(),
        ));
        return;
    }
    let client_tls = match timeout(IDLE_TIMEOUT, acceptor.accept(join(reader, writer))).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
            // The browser closed before completing its TLS handshake. There is
            // no peer certificate or HTTP request to classify as a failure.
            return;
        }
        Ok(Err(error)) => {
            let reason = if error.kind() == io::ErrorKind::Other {
                "tls_error"
            } else {
                io_reason(error.kind())
            };
            counters.failure(client_tls_detail(&host, reason));
            return;
        }
        Err(_) => {
            counters.failure(client_tls_detail(&host, "timeout"));
            return;
        }
    };
    if client_tls
        .get_ref()
        .1
        .server_name()
        .is_some_and(|sni| !sni.eq_ignore_ascii_case(&host))
    {
        counters.failure(client_tls_detail(&host, "sni_mismatch"));
        return;
    }
    let (client_read, mut client_write) = split(client_tls);
    let mut client_read = BufReader::new(client_read);
    let mut upstream = BufReader::new(upstream);
    let origin = Origin {
        scheme: "https",
        host: host.clone(),
        port: address.port(),
        address: Some(address),
        tls: None,
    };
    loop {
        let mut request =
            match timeout_at(deadline, http::read_request(&mut client_read, IDLE_TIMEOUT)).await {
                Ok(Ok(Some(request))) => request,
                Ok(Ok(None)) => return,
                Ok(Err(error)) => {
                    return reject_detail(
                        &mut client_write,
                        counters,
                        request_status(&error),
                        FailureDetail::new(
                            "proxy_network_failed",
                            "request_head",
                            Some(&host),
                            error.reason_code(),
                        ),
                    )
                    .await;
                }
                Err(_) => {
                    return reject_detail(
                        &mut client_write,
                        counters,
                        408,
                        FailureDetail::new(
                            "proxy_network_failed",
                            "request_head",
                            Some(&host),
                            "timeout",
                        ),
                    )
                    .await;
                }
            };
        if !matches!(
            request.method.as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
        ) {
            return reject(&mut client_write, counters, 501).await;
        }
        request.target = match inspected_target(&request, endpoint) {
            Ok(target) => target,
            Err(status) => return reject(&mut client_write, counters, status).await,
        };
        let mut recording = RecordingGuard::new(counters);
        let started = Instant::now();
        let started_ns = checked_epoch_nanos(SystemTime::now()).unwrap_or_default();
        let mut response_started = false;
        let result = timeout_at(
            deadline,
            forward(
                &mut client_read,
                &mut client_write,
                &mut upstream,
                &origin,
                request,
                None,
                None,
                &mut response_started,
                Some(metadata.clone()),
                false,
                send,
            ),
        )
        .await;
        match result {
            Ok(Ok((mut exchange, keep_alive))) => {
                exchange.started_ns = started_ns;
                exchange.duration_ns = nanos(started.elapsed());
                exchange.client_socket = client_socket;
                if send
                    .send(CaptureEvent::Exchange(Box::new(exchange)))
                    .await
                    .is_err()
                {
                    counters.event_drops.fetch_add(1, Relaxed);
                }
                recording.disarm();
                if !keep_alive {
                    return;
                }
            }
            Ok(Err(error)) if response_started => {
                counters.failure(error.detail());
                recording.disarm();
                return;
            }
            Err(_) if response_started => {
                counters.failure(FailureDetail::new(
                    "proxy_network_failed",
                    "capture_lifecycle",
                    Some(&host),
                    "timeout",
                ));
                recording.disarm();
                return;
            }
            Ok(Err(error)) => {
                recording.disarm();
                return reject_detail(&mut client_write, counters, error.status, error.detail())
                    .await;
            }
            Err(_) => {
                recording.disarm();
                return reject_detail(
                    &mut client_write,
                    counters,
                    504,
                    FailureDetail::new(
                        "proxy_network_failed",
                        "capture_lifecycle",
                        Some(&host),
                        "timeout",
                    ),
                )
                .await;
            }
        }
    }
}

async fn handle_connect<R, W>(
    reader: R,
    mut writer: W,
    endpoint: &public_web::Endpoint,
    listener: SocketAddr,
    route: &public_web::Route,
    counters: &Counters,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let endpoint_host = endpoint.host();
    let upstream = match route.connect(endpoint, listener).await {
        Ok((_, stream)) => stream,
        Err(error) => {
            return reject_detail(
                &mut writer,
                counters,
                error.status,
                FailureDetail::new(
                    "proxy_network_failed",
                    error.stage,
                    error.host.as_deref().or(Some(endpoint_host.as_str())),
                    error.reason,
                ),
            )
            .await;
        }
    };
    match timeout(
        TUNNEL_LIFETIME,
        public_web::tunnel(reader, writer, upstream),
    )
    .await
    {
        Ok(Err(error)) => counters.failure(FailureDetail::new(
            "proxy_network_failed",
            "tunnel",
            Some(&endpoint.host()),
            io_reason(error.kind()),
        )),
        Err(_) => counters.failure(FailureDetail::new(
            "proxy_network_failed",
            "tunnel",
            Some(&endpoint.host()),
            "timeout",
        )),
        Ok(Ok(())) => {}
    }
}

struct ForwardError {
    code: &'static str,
    status: u16,
    stage: &'static str,
    reason: &'static str,
    host: String,
}

impl ForwardError {
    fn new(
        code: &'static str,
        status: u16,
        stage: &'static str,
        reason: &'static str,
        host: &str,
    ) -> Self {
        Self {
            code,
            status,
            stage,
            reason,
            host: host.to_owned(),
        }
    }

    fn route(error: public_web::RouteFailure) -> Self {
        Self {
            code: "proxy_network_failed",
            status: error.status,
            stage: error.stage,
            reason: error.reason,
            host: error.host.unwrap_or_default(),
        }
    }

    fn status(status: u16, stage: &'static str, host: &str) -> Self {
        Self {
            code: "proxy_network_failed",
            status,
            stage,
            reason: status_reason(status),
            host: host.to_owned(),
        }
    }

    fn http(error: HttpError, stage: &'static str, status: u16, host: &str) -> Self {
        Self {
            code: "proxy_network_failed",
            status,
            stage,
            reason: error.reason_code(),
            host: host.to_owned(),
        }
    }

    fn detail(&self) -> FailureDetail {
        FailureDetail::new(self.code, self.stage, Some(&self.host), self.reason)
    }
}

impl From<u16> for ForwardError {
    fn from(status: u16) -> Self {
        Self::status(status, "request_head", "")
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the shared forwarding path preserves explicit connection and response state"
)]
async fn forward<R, W, S>(
    reader: &mut R,
    writer: &mut W,
    mut upstream: &mut S,
    origin: &Origin,
    request: http::RequestHead,
    wire_target: Option<&str>,
    gateway_host: Option<&str>,
    response_started: &mut bool,
    tls: Option<TlsMetadata>,
    close_client: bool,
    send: &mpsc::Sender<CaptureEvent>,
) -> Result<(Exchange, bool), ForwardError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
    S: AsyncBufRead + AsyncWrite + Unpin,
{
    let capture_id = NEXT_CAPTURE_ID.fetch_add(1, Relaxed);
    let authority = origin.authority();
    let upstream_name = gateway_host.unwrap_or(&origin.host);
    let request_write_stage = if gateway_host.is_some() {
        "upstream_request_write"
    } else {
        "origin_request_write"
    };
    let response_head_stage = if gateway_host.is_some() {
        "upstream_response_head"
    } else {
        "origin_response_head"
    };
    let request_close = connection_close(&request.headers);
    let mut request_headers = end_to_end(request.headers, true);
    request_headers.push(header("Host", authority.as_bytes()));
    if let Framing::Fixed(length) = request.framing {
        request_headers.push(header("Content-Length", length.to_string().as_bytes()));
    }
    let request_first_line = format!("{} {} HTTP/1.1", request.method, request.target);
    let wire_first_line = wire_target
        .map(|target| format!("{} {target} HTTP/1.1", request.method))
        .unwrap_or_else(|| request_first_line.clone());
    http::write_all(
        &mut upstream,
        &serialize_head(
            &wire_first_line,
            &request_headers,
            false,
            close_client || request_close,
        ),
        IDLE_TIMEOUT,
    )
    .await
    .map_err(|error| {
        let status = upstream_status(&error);
        ForwardError::http(error, request_write_stage, status, upstream_name)
    })?;
    if close_client || request_close {
        request_headers.push(header("Connection", b"close"));
    }
    let request_body = http::forward_body_recorded(
        reader,
        &mut upstream,
        request.framing,
        IDLE_TIMEOUT,
        false,
        Some(http::BodyRecorder {
            sender: send,
            capture_id,
            direction: 0,
        }),
    )
    .await
    .map_err(|error| {
        let body_write = error.is_body_write();
        let stage = if body_write {
            request_write_stage
        } else {
            "request_body_read"
        };
        let status = request_body_status(&error);
        ForwardError::http(
            error,
            stage,
            status,
            if body_write {
                upstream_name
            } else {
                &origin.host
            },
        )
    })?;
    timeout(IDLE_TIMEOUT, upstream.flush())
        .await
        .map_err(|_| ForwardError {
            code: "proxy_network_failed",
            status: 504,
            stage: request_write_stage,
            reason: "timeout",
            host: upstream_name.to_owned(),
        })?
        .map_err(|error| ForwardError {
            code: "proxy_network_failed",
            status: 502,
            stage: request_write_stage,
            reason: io_reason(error.kind()),
            host: upstream_name.to_owned(),
        })?;

    let response = http::read_response(&mut upstream, &request.method, IDLE_TIMEOUT)
        .await
        .map_err(|error| {
            let status = upstream_status(&error);
            ForwardError::http(error, response_head_stage, status, upstream_name)
        })?;
    if gateway_host.is_some() && response.status == 407 {
        return Err(ForwardError {
            code: "proxy_network_failed",
            status: 502,
            stage: "upstream_auth",
            reason: "http_407",
            host: upstream_name.to_owned(),
        });
    }
    let keep_alive = !request_close
        && !connection_close(&response.headers)
        && !matches!(response.framing, Framing::Eof)
        && response.status != 101;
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
    let response_first_line = format!("HTTP/1.1 {} {}", response.status, response.reason);
    *response_started = true;
    http::write_all(
        writer,
        &serialize_head(
            &response_first_line,
            &response_headers,
            chunked,
            close_client || !keep_alive,
        ),
        IDLE_TIMEOUT,
    )
    .await
    .map_err(|error| {
        let status = upstream_status(&error);
        ForwardError::http(error, "client_response_write", status, &origin.host)
    })?;
    if chunked {
        response_headers.push(header("Transfer-Encoding", b"chunked"));
    }
    if close_client || !keep_alive {
        response_headers.push(header("Connection", b"close"));
    }
    let response_body = http::forward_body_recorded(
        &mut upstream,
        writer,
        response.framing,
        IDLE_TIMEOUT,
        chunked,
        Some(http::BodyRecorder {
            sender: send,
            capture_id,
            direction: 1,
        }),
    )
    .await
    .map_err(|error| {
        let body_write = error.is_body_write();
        let stage = if body_write {
            "client_response_body_write"
        } else if gateway_host.is_some() {
            "upstream_response_body_read"
        } else {
            "origin_response_body_read"
        };
        let status = upstream_status(&error);
        ForwardError::http(
            error,
            stage,
            status,
            if body_write {
                &origin.host
            } else {
                upstream_name
            },
        )
    })?;
    if close_client || !keep_alive {
        timeout(IDLE_TIMEOUT, writer.shutdown())
            .await
            .map_err(|_| ForwardError {
                code: "proxy_network_failed",
                status: 504,
                stage: "client_response_write",
                reason: "timeout",
                host: origin.host.clone(),
            })?
            .map_err(|error| ForwardError {
                code: "proxy_network_failed",
                status: 502,
                stage: "client_response_write",
                reason: io_reason(error.kind()),
                host: origin.host.clone(),
            })?;
    }
    Ok((
        Exchange {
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
            capture_id,
            request_first_line,
            response_first_line,
        },
        keep_alive,
    ))
}

fn connection_close(headers: &[Header]) -> bool {
    headers
        .iter()
        .filter(|header| header.named("connection"))
        .flat_map(|header| header.value.split(|byte| *byte == b','))
        .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"close"))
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

fn serialize_head(
    first_line: &str,
    headers: &[Header],
    chunked: bool,
    close_connection: bool,
) -> Vec<u8> {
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
    if close_connection {
        output.extend_from_slice(b"Connection: close\r\n");
    }
    output.extend_from_slice(b"\r\n");
    output
}

async fn reject(writer: &mut (impl AsyncWrite + Unpin), counters: &Counters, status: u16) {
    reject_detail(writer, counters, status, FailureDetail::rejected(status)).await;
}

async fn reject_detail(
    writer: &mut (impl AsyncWrite + Unpin),
    counters: &Counters,
    status: u16,
    detail: FailureDetail,
) {
    counters.failure(detail);
    let response = format!(
        "HTTP/1.1 {status} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        reason(status)
    );
    let _ = http::write_all(writer, response.as_bytes(), IDLE_TIMEOUT).await;
}

fn request_status(error: &HttpError) -> u16 {
    match error.root() {
        HttpError::Timeout => 408,
        HttpError::HeaderTooLarge => 431,
        HttpError::UnsupportedVersion => 505,
        HttpError::UnsupportedTransfer | HttpError::Upgrade => 501,
        HttpError::Expectation => 417,
        _ => 400,
    }
}

fn request_body_status(error: &HttpError) -> u16 {
    match error.root() {
        HttpError::Timeout => 408,
        HttpError::UnexpectedEof => 400,
        _ => 502,
    }
}

fn upstream_status(error: &HttpError) -> u16 {
    if matches!(error.root(), HttpError::Timeout) {
        504
    } else {
        502
    }
}

fn io_reason(kind: io::ErrorKind) -> &'static str {
    match kind {
        io::ErrorKind::ConnectionReset => "connection_reset",
        io::ErrorKind::BrokenPipe => "broken_pipe",
        io::ErrorKind::TimedOut => "timeout",
        io::ErrorKind::UnexpectedEof => "unexpected_eof",
        io::ErrorKind::ConnectionRefused => "connection_refused",
        _ => "io_error",
    }
}

fn classify_origin_tls(error: Option<&io::Error>) -> (&'static str, u16, &'static str) {
    match error {
        None => ("proxy_network_failed", 504, "timeout"),
        Some(error) => match tls::origin_certificate_failure(error) {
            Some(reason) => ("tls_verification_failed", 502, reason),
            None => (
                "proxy_network_failed",
                502,
                if error.kind() == io::ErrorKind::Other {
                    "tls_error"
                } else {
                    io_reason(error.kind())
                },
            ),
        },
    }
}

fn client_tls_detail(host: &str, reason: &'static str) -> FailureDetail {
    FailureDetail::new("proxy_network_failed", "client_tls", Some(host), reason)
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
        503 => "Service Unavailable",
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

    #[test]
    fn tls_timeouts_and_local_client_setup_are_network_failures() {
        assert_eq!(
            classify_origin_tls(None),
            ("proxy_network_failed", 504, "timeout")
        );
        let local_setup = client_tls_detail("example.test", "ca_issue_failed");
        assert_eq!(
            (local_setup.code, local_setup.stage, local_setup.reason),
            ("proxy_network_failed", "client_tls", "ca_issue_failed")
        );
        assert_eq!(
            client_tls_detail("example.test", "timeout").code,
            "proxy_network_failed"
        );
    }

    #[test]
    fn failure_details_are_bounded_and_exclude_request_paths() {
        let counters = Counters::default();
        assert!(counters.drain_failure_details(64).0.is_empty());
        for _ in 0..FAILURE_DETAIL_LIMIT + 3 {
            counters.failure(FailureDetail::new(
                "proxy_network_failed",
                "client_response_body_write",
                Some("example.test/path"),
                "broken_pipe",
            ));
        }
        let (first, dropped) = counters.drain_failure_details(64);
        assert_eq!(first.len(), 64);
        assert_eq!(dropped, 3);
        assert!(first.iter().all(|detail| detail.host.is_none()));
        let (rest, dropped) = counters.drain_failure_details(64);
        assert_eq!(rest.len(), 64);
        assert_eq!(dropped, 0);
    }

    async fn next_exchange(records: &mut mpsc::Receiver<CaptureEvent>) -> Option<Exchange> {
        loop {
            match records.recv().await? {
                CaptureEvent::Exchange(exchange) => return Some(*exchange),
                CaptureEvent::Chunk(_) => continue,
            }
        }
    }

    fn request(target: &str, host: &str) -> http::RequestHead {
        http::RequestHead {
            method: "GET".into(),
            target: target.into(),
            headers: vec![header("Host", host.as_bytes())],
            framing: Framing::Empty,
        }
    }

    struct BackpressuredResponse {
        capture: tokio::task::JoinHandle<()>,
        stop: oneshot::Sender<()>,
        records: mpsc::Receiver<CaptureEvent>,
        counters: Arc<Counters>,
        server: tokio::task::JoinHandle<()>,
        _client: BufReader<TcpStream>,
        origin_address: SocketAddr,
    }

    async fn backpressured_response() -> BackpressuredResponse {
        use tokio::io::AsyncReadExt;

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_address = origin_listener.local_addr().unwrap();
        let origin =
            Arc::new(Origin::new("http", "127.0.0.1", origin_address.port(), None).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener_address = listener.local_addr().unwrap();
        let (send, records) = mpsc::channel(1);
        let (stop, stopped) = oneshot::channel();
        let counters = Arc::new(Counters::default());
        let capture = tokio::spawn(accept(
            listener,
            listener_address,
            Routing::Fixed(origin),
            false,
            send,
            stopped,
            counters.clone(),
        ));
        let server = tokio::spawn(async move {
            let (socket, _) = origin_listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let request = http::read_request(&mut socket, IDLE_TIMEOUT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(request.method, "POST");
            assert_eq!(request.target, "/stop-drain");
            let mut body = [0; 2];
            socket.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"hi");
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .await
                .unwrap();
        });
        let mut client = BufReader::new(TcpStream::connect(listener_address).await.unwrap());
        client
            .write_all(
                format!(
                    "POST http://{origin_address}/stop-drain HTTP/1.1\r\nHost: {origin_address}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        assert_eq!(
            http::read_response(&mut client, "POST", IDLE_TIMEOUT)
                .await
                .unwrap()
                .status,
            200
        );
        let mut response = [0; 2];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"OK");

        BackpressuredResponse {
            capture,
            stop,
            records,
            counters,
            server,
            _client: client,
            origin_address,
        }
    }

    #[tokio::test]
    async fn stop_drains_client_completed_response_while_body_event_is_backpressured() {
        timeout(Duration::from_secs(4), async {
            let BackpressuredResponse {
                mut capture,
                stop,
                mut records,
                counters,
                server,
                _client,
                origin_address,
            } = backpressured_response().await;

            // The one-slot event channel still holds the request body chunk.
            // The response body has reached the client, but its event cannot be
            // sent until the receiver consumes the first chunk.
            stop.send(()).unwrap();
            assert!(
                timeout(Duration::from_millis(50), &mut capture)
                    .await
                    .is_err()
            );
            let request_chunk = records.recv().await.unwrap();
            assert!(matches!(
                request_chunk,
                CaptureEvent::Chunk(ref chunk) if chunk.direction == 0 && chunk.data == b"hi"
            ));
            let response_chunk = records.recv().await.unwrap();
            assert!(matches!(
                response_chunk,
                CaptureEvent::Chunk(ref chunk) if chunk.direction == 1 && chunk.data == b"OK"
            ));
            let exchange = next_exchange(&mut records).await.unwrap();
            assert_eq!(exchange.url, format!("http://{origin_address}/stop-drain"));
            assert_eq!(exchange.status, 200);
            capture.await.unwrap();
            server.await.unwrap();
            assert_eq!(counters.active_recordings.load(Relaxed), 0);
            assert_eq!(counters.failed.load(Relaxed), 0);
            assert_eq!(counters.event_drops.load(Relaxed), 0);
        })
        .await
        .expect("a completed response was lost during Stop");
    }

    #[tokio::test]
    async fn stop_counts_request_aborted_after_bounded_body_event_drain() {
        timeout(STOP_DRAIN_GRACE + Duration::from_secs(2), async {
            let BackpressuredResponse {
                capture,
                stop,
                mut records,
                counters,
                server,
                _client,
                ..
            } = backpressured_response().await;

            // Keep the one-slot receiver full until the Stop grace expires.
            stop.send(()).unwrap();
            capture.await.unwrap();
            assert_eq!(counters.active_recordings.load(Relaxed), 0);
            assert_eq!(counters.failed.load(Relaxed), 1);
            assert!(matches!(records.recv().await, Some(CaptureEvent::Chunk(_))));
            assert!(records.recv().await.is_none());
            server.await.unwrap();
        })
        .await
        .expect("Stop exceeded its bounded drain grace");
    }

    #[tokio::test]
    async fn stop_does_not_count_an_idle_connection_as_failed_recording() {
        timeout(STOP_DRAIN_GRACE + Duration::from_secs(2), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (send, _records) = mpsc::channel(1);
            let (stop, stopped) = oneshot::channel();
            let counters = Arc::new(Counters::default());
            let capture = tokio::spawn(accept(
                listener,
                address,
                Routing::Local,
                false,
                send,
                stopped,
                counters.clone(),
            ));
            let mut client = TcpStream::connect(address).await.unwrap();
            client
                .write_all(b"GET /incomplete HTTP/1.1\r\nHost: localhost")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            let started = Instant::now();
            stop.send(()).unwrap();
            capture.await.unwrap();
            assert!(started.elapsed() < Duration::from_secs(1));
            assert_eq!(counters.active_recordings.load(Relaxed), 0);
            assert_eq!(counters.failed.load(Relaxed), 0);
        })
        .await
        .expect("Stop did not close the idle connection in time");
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
        assert_eq!(origin.address, Some("127.0.0.1:8080".parse().unwrap()));
        assert_eq!(origin.authority(), "localhost:8080");
        assert_eq!(path, "/a//%2F?");

        let (origin, path) = Origin::from_request(
            &request("http://[0:0:0:0:0:0:0:1]?x=1", "[::1]:80"),
            listener,
        )
        .ok()
        .unwrap();
        assert_eq!(origin.address, Some("[::1]:80".parse().unwrap()));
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

    #[tokio::test]
    async fn ordered_http_proxy_rule_uses_absolute_form_and_preserves_history_origin() {
        use tokio::io::AsyncReadExt;

        timeout(Duration::from_secs(5), async {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_port = origin.local_addr().unwrap().port();
            let origin_service = tokio::spawn(async move {
                let mut connection = BufReader::new(origin.accept().await.unwrap().0);
                let request = http::read_request(&mut connection, IDLE_TIMEOUT)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(request.target, "/check");
                assert!(request.headers.iter().any(|header| {
                    header.name == "Host"
                        && header.value == format!("fixture.invalid:{origin_port}").as_bytes()
                }));
                connection
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                    .await
                    .unwrap();
            });
            let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let gateway_port = gateway.local_addr().unwrap().port();
            let gateway_service = tokio::spawn(async move {
                let mut connection = BufReader::new(gateway.accept().await.unwrap().0);
                let request = http::read_request(&mut connection, IDLE_TIMEOUT)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(request.method, "GET");
                let (_, authority, path) = absolute_target(&request.target).unwrap();
                let mut upstream = TcpStream::connect((Ipv4Addr::LOCALHOST, origin_port))
                    .await
                    .unwrap();
                upstream
                    .write_all(format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                tokio::io::copy(&mut upstream, &mut connection).await.unwrap();
            });
            let (mut capture, mut records) = Capture::start_desktop_proxy_inspecting(
                "127.0.0.1:0".parse().unwrap(),
                None,
                "system",
                &[],
                &[("*.invalid".into(), Some(("127.0.0.1".into(), gateway_port)))],
                None,
            )
            .unwrap();
            let mut client = BufReader::new(
                TcpStream::connect((Ipv4Addr::LOCALHOST, capture.port))
                    .await
                    .unwrap(),
            );
            client
                .write_all(format!("GET http://fixture.invalid:{origin_port}/check HTTP/1.1\r\nHost: fixture.invalid:{origin_port}\r\nConnection: close\r\n\r\n").as_bytes())
                .await
                .unwrap();
            assert_eq!(
                http::read_response(&mut client, "GET", IDLE_TIMEOUT)
                    .await
                    .unwrap()
                    .status,
                200
            );
            let mut body = [0; 2];
            client.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"OK");
            let exchange = next_exchange(&mut records).await.unwrap();
            assert_eq!(exchange.url, format!("http://fixture.invalid:{origin_port}/check"));
            assert_eq!(exchange.request_first_line, "GET /check HTTP/1.1");
            capture.stop();
            gateway_service.await.unwrap();
            origin_service.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn http_gateway_response_failure_identifies_gateway_stage_and_host() {
        let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway_port = gateway.local_addr().unwrap().port();
        let service = tokio::spawn(async move {
            let mut connection = BufReader::new(gateway.accept().await.unwrap().0);
            let request = http::read_request(&mut connection, IDLE_TIMEOUT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(request.target, "http://example.test/resource");
            // Closing before the upstream response must identify this gateway.
        });
        let (mut capture, _records) = Capture::start_desktop_proxy_inspecting(
            "127.0.0.1:0".parse().unwrap(),
            Some(("127.0.0.1", gateway_port)),
            "system",
            &[],
            &[],
            None,
        )
        .unwrap();
        let mut client = BufReader::new(
            TcpStream::connect((Ipv4Addr::LOCALHOST, capture.port))
                .await
                .unwrap(),
        );
        client
            .write_all(b"GET http://example.test/resource HTTP/1.1\r\nHost: example.test\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(
            http::read_response(&mut client, "GET", IDLE_TIMEOUT)
                .await
                .unwrap()
                .status,
            502
        );
        service.await.unwrap();
        capture.stop();
        let (details, dropped) = capture.counters.drain_failure_details(64);
        assert_eq!(dropped, 0);
        assert!(
            details
                .iter()
                .any(|detail| detail.stage == "upstream_response_head"
                    && detail.host.as_deref() == Some("127.0.0.1")
                    && detail.reason == "unexpected_eof")
        );
    }

    #[tokio::test]
    async fn busy_desktop_tunnels_leave_capacity_for_local_http() {
        use tokio::io::AsyncReadExt;

        timeout(Duration::from_secs(15), async {
            let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let gateway_port = gateway.local_addr().unwrap().port();
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let authority = origin.local_addr().unwrap();
            let (release_tunnel, released_tunnel) = oneshot::channel::<()>();
            let gateway = tokio::spawn(async move {
                let mut connections = Vec::new();
                for _ in 0..TUNNEL_LIMIT {
                    let mut request = BufReader::new(gateway.accept().await.unwrap().0);
                    let head = http::read_request(&mut request, IDLE_TIMEOUT)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(head.method, "CONNECT");
                    assert_eq!(head.target, "93.184.216.34:443");
                    request
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .unwrap();
                    connections.push(request);
                }
                released_tunnel.await.unwrap();
                drop(connections.remove(0));
                let mut queued = BufReader::new(gateway.accept().await.unwrap().0);
                let head = http::read_request(&mut queued, IDLE_TIMEOUT)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(head.method, "CONNECT");
                queued
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                connections.push(queued);
                let mut local = BufReader::new(gateway.accept().await.unwrap().0);
                let head = http::read_request(&mut local, IDLE_TIMEOUT)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(head.method, "GET");
                assert_eq!(head.target, format!("http://{authority}/synthetic"));
                let mut origin = TcpStream::connect(authority).await.unwrap();
                origin
                    .write_all(
                        format!("GET /synthetic HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
                tokio::io::copy(&mut origin, &mut local).await.unwrap();
                connections
            });
            let (mut capture, mut records) = Capture::start_desktop_proxy_inspecting(
                "127.0.0.1:0".parse().unwrap(),
                Some(("127.0.0.1", gateway_port)),
                "system",
                &[],
                &[],
                None,
            )
            .unwrap();
            let address = (Ipv4Addr::LOCALHOST, capture.port);
            let connect = b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n";
            let mut tunnels = Vec::new();
            for _ in 0..TUNNEL_LIMIT {
                let mut client = BufReader::new(TcpStream::connect(address).await.unwrap());
                client.write_all(connect).await.unwrap();
                assert_eq!(
                    http::read_response(&mut client, "CONNECT", IDLE_TIMEOUT)
                        .await
                        .unwrap()
                        .status,
                    200
                );
                tunnels.push(client);
            }
            let mut surplus = BufReader::new(TcpStream::connect(address).await.unwrap());
            surplus.write_all(connect).await.unwrap();
            assert_eq!(
                http::read_response(&mut surplus, "CONNECT", IDLE_TIMEOUT)
                    .await
                    .unwrap()
                    .status,
                503
            );

            let mut queued = BufReader::new(TcpStream::connect(address).await.unwrap());
            queued.write_all(connect).await.unwrap();
            assert!(timeout(Duration::from_millis(50), http::read_response(&mut queued, "CONNECT", IDLE_TIMEOUT)).await.is_err());
            drop(tunnels.remove(0));
            release_tunnel.send(()).unwrap();
            assert_eq!(
                http::read_response(&mut queued, "CONNECT", IDLE_TIMEOUT)
                    .await
                    .unwrap()
                    .status,
                200
            );
            tunnels.push(queued);

            let server = tokio::spawn(async move {
                let mut stream = BufReader::new(origin.accept().await.unwrap().0);
                let head = http::read_request(&mut stream, IDLE_TIMEOUT)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(head.target, "/synthetic");
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                    .await
                    .unwrap();
            });
            let mut client = TcpStream::connect(address).await.unwrap();
            let local =
                format!("GET http://{authority}/synthetic HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            client.write_all(local.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
            assert!(response.ends_with(b"\r\n\r\nOK"));
            assert_eq!(
                next_exchange(&mut records).await.unwrap().url,
                format!("http://{authority}/synthetic")
            );
            server.await.unwrap();
            let _gateway_connections = gateway.await.unwrap();

            capture.stop();
            for mut tunnel in tunnels {
                assert_eq!(tunnel.read(&mut [0]).await.unwrap(), 0);
            }
            assert!(next_exchange(&mut records).await.is_none());
        })
        .await
        .expect("desktop tunnel and local HTTP test did not finish in time");
    }

    #[tokio::test]
    async fn inspected_connect_records_verified_https_inside_the_existing_history() {
        use std::fs;
        use std::path::PathBuf;
        use tokio::io::AsyncReadExt;
        use tokio_rustls::TlsConnector;
        use tokio_rustls::rustls::pki_types::pem::PemObject;
        use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
        use tokio_rustls::rustls::{ClientConfig, RootCertStore, crypto};

        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "wiresift-inspection-{}-{}", std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
        )));
        fs::create_dir(&scratch.0).unwrap();
        let browser_ca = ca::LocalCa::ensure(&scratch.0.join("browser")).unwrap();
        let origin_ca = ca::LocalCa::ensure(&scratch.0.join("origin")).unwrap();
        assert_eq!(
            ca::LocalCa::load(&scratch.0.join("browser"))
                .unwrap()
                .fingerprint(),
            browser_ca.fingerprint()
        );

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_address = origin_listener.local_addr().unwrap();
        let (chain, key) = origin_ca.issue("93.184.216.34").unwrap();
        let origin_acceptor = tls::server_acceptor(chain, key).unwrap();
        let origin_server = tokio::spawn(async move {
            let (socket, _) = origin_listener.accept().await.unwrap();
            let tls = origin_acceptor.accept(socket).await.unwrap();
            let mut stream = BufReader::new(tls);
            for path in ["/local-proof", "/second-request"] {
                let request = http::read_request(&mut stream, IDLE_TIMEOUT)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(request.method, "GET");
                assert_eq!(request.target, path);
                assert!(!connection_close(&request.headers));
                assert!(request.headers.iter().any(|header| header.named("host") && header.value == b"93.184.216.34:9443"));
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK").await.unwrap();
            }
            stream.shutdown().await.unwrap();
            drop(stream);
            let (socket, _) = origin_listener.accept().await.unwrap();
            let _tls = origin_acceptor.accept(socket).await.unwrap();
        });
        let gateway_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway_port = gateway_listener.local_addr().unwrap().port();
        let gateway = tokio::spawn(async move {
            for connection_index in 0..2 {
                let (socket, _) = gateway_listener.accept().await.unwrap();
                let mut proxy = BufReader::new(socket);
                let request = http::read_request(&mut proxy, IDLE_TIMEOUT)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(request.target, "93.184.216.34:9443");
                let mut origin = TcpStream::connect(origin_address).await.unwrap();
                proxy
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                let relay = tokio::io::copy_bidirectional(&mut proxy, &mut origin).await;
                if connection_index == 0 {
                    relay.unwrap();
                } else if let Err(error) = relay {
                    // This peer is deliberately abandoned after CONNECT. TCP
                    // reset is a valid outcome for the fixture relay.
                    assert!(
                        matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                        ),
                        "unexpected abandoned tunnel relay error: {error}"
                    );
                }
            }
        });
        let inspection = Inspection {
            ca: ca::LocalCa::load(&scratch.0.join("browser")).unwrap(),
            client: tls::ClientFactory::load(Some(origin_ca.public_path())).unwrap(),
            certificates: Mutex::new(HashMap::new()),
        };
        let route =
            public_web::Route::new(Some(("127.0.0.1", gateway_port)), "system", &[], &[]).unwrap();
        let (mut capture, mut records) = Capture::start_routed(
            Routing::Desktop {
                route,
                inspection: Some(Arc::new(inspection)),
            },
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let mut browser = BufReader::new(
            TcpStream::connect((Ipv4Addr::LOCALHOST, capture.port))
                .await
                .unwrap(),
        );
        browser
            .write_all(b"CONNECT 93.184.216.34:9443 HTTP/1.1\r\nHost: 93.184.216.34:9443\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(
            http::read_response(&mut browser, "CONNECT", IDLE_TIMEOUT)
                .await
                .unwrap()
                .status,
            200
        );
        let mut roots = RootCertStore::empty();
        roots
            .add(
                CertificateDer::from_pem_slice(&fs::read(browser_ca.public_path()).unwrap())
                    .unwrap(),
            )
            .unwrap();
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(config));
        let mut browser_tls = BufReader::new(
            connector
                .connect(
                    ServerName::try_from("93.184.216.34".to_owned()).unwrap(),
                    browser,
                )
                .await
                .unwrap(),
        );
        for path in ["/local-proof", "/second-request"] {
            browser_tls
                .write_all(
                    format!("GET {path} HTTP/1.1\r\nHost: 93.184.216.34:9443\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let response = http::read_response(&mut browser_tls, "GET", IDLE_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(response.status, 200);
            assert!(!connection_close(&response.headers));
            let mut body = [0; 2];
            browser_tls.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"OK");
            let exchange = timeout(Duration::from_secs(2), next_exchange(&mut records))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(exchange.method, "GET");
            assert_eq!(exchange.url, format!("https://93.184.216.34:9443{path}"));
            assert_eq!(exchange.status, 200);
            assert_eq!(exchange.response_preview, b"OK");
            assert_eq!(exchange.tls.unwrap().peer_sha256.len(), 64);
        }
        browser_tls.shutdown().await.unwrap();
        drop(browser_tls);

        let mut abandoned = BufReader::new(
            TcpStream::connect((Ipv4Addr::LOCALHOST, capture.port))
                .await
                .unwrap(),
        );
        abandoned
            .write_all(b"CONNECT 93.184.216.34:9443 HTTP/1.1\r\nHost: 93.184.216.34:9443\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(
            http::read_response(&mut abandoned, "CONNECT", IDLE_TIMEOUT)
                .await
                .unwrap()
                .status,
            200
        );
        drop(abandoned);
        gateway.await.unwrap();
        origin_server.await.unwrap();
        capture.stop();
        assert_eq!(capture.counters.tls_failed.load(Relaxed), 0);
        assert_eq!(capture.counters.failed.load(Relaxed), 0);
        assert!(next_exchange(&mut records).await.is_none());
    }
}
