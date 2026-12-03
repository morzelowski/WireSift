use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::{fs, io};

use pyo3::IntoPyObjectExt;
use pyo3::exceptions::{PyOSError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyList, PyTuple};
use tokio::sync::mpsc;

use crate::{
    Capture, CaptureEvent, Counters, Exchange, Origin, ca::LocalCa, http::Header, tcp_stream,
    tls::ConfigError,
};

const TCP_BRIDGE_PAYLOAD_LIMIT: usize = 16 * 1024 * 1024;
type ArchivedFrame<'py> = (u64, u32, u16, u32, Bound<'py, PyBytes>);
type UpstreamRuleInput = (String, Option<(String, u16)>);
type FailureRecord = (String, String, Option<String>, String);
type ArchivedSpan<'py> = (
    u32,
    u32,
    &'static str,
    Option<u64>,
    Option<u64>,
    Option<Bound<'py, PyBytes>>,
);

#[pyclass(module = "wiresift._native_capture")]
struct Listener {
    #[pyo3(get)]
    port: u16,
    counts: Arc<Counters>,
    capture: Mutex<Capture>,
    records: Mutex<mpsc::Receiver<CaptureEvent>>,
}

#[pymethods]
impl Listener {
    #[classattr]
    const SUPPORTS_BIND_HOST: bool = true;

    #[classattr]
    const SUPPORTS_NETWORK_SETTINGS: bool = true;

    #[classattr]
    const SUPPORTS_TLS_INSPECTION: bool = true;

    #[classattr]
    const SUPPORTS_DNS_OVERRIDES: bool = true;

    #[classattr]
    const SUPPORTS_UPSTREAM_RULES: bool = true;

    #[new]
    #[pyo3(signature = (scheme, host, port, listen_port, ca_file=None, *, bind_host=None))]
    fn new(
        py: Python<'_>,
        scheme: String,
        host: String,
        port: u16,
        listen_port: u16,
        ca_file: Option<PathBuf>,
        bind_host: Option<String>,
    ) -> PyResult<Self> {
        let address = bind_address(bind_host.as_deref(), listen_port)?;
        let (capture, records) = py
            .detach(|| {
                let origin = Origin::new(&scheme, &host, port, ca_file.as_deref())?;
                Capture::start(Some(Arc::new(origin)), address)
            })
            .map_err(config_error)?;
        Ok(Self::with_capture(capture, records))
    }

    #[staticmethod]
    fn from_request(py: Python<'_>, port: u16, bind_host: &str) -> PyResult<Self> {
        let address = bind_address(Some(bind_host), port)?;
        if !address.ip().is_loopback() {
            return Err(PyOSError::new_err(
                "Request-selected routing requires a loopback listener",
            ));
        }
        Self::start_request_listener(py, address)
    }

    #[staticmethod]
    fn from_local_interfaces(py: Python<'_>, port: u16, bind_host: &str) -> PyResult<Self> {
        Self::start_request_listener(py, bind_address(Some(bind_host), port)?)
    }

    #[staticmethod]
    #[pyo3(signature = (port, bind_host, upstream_host=None, upstream_port=None, dns_preference="system", *, inspect_tls=false, ca_directory=None, dns_overrides=None, upstream_rules=None))]
    #[expect(
        clippy::too_many_arguments,
        reason = "the Python bridge exposes listener and route options directly"
    )]
    fn from_desktop_proxy(
        py: Python<'_>,
        port: u16,
        bind_host: &str,
        upstream_host: Option<&str>,
        upstream_port: Option<u16>,
        dns_preference: &str,
        inspect_tls: bool,
        ca_directory: Option<PathBuf>,
        dns_overrides: Option<Vec<(String, String)>>,
        upstream_rules: Option<Vec<UpstreamRuleInput>>,
    ) -> PyResult<Self> {
        let address = bind_address(Some(bind_host), port)?;
        let upstream = match (upstream_host, upstream_port) {
            (None, None) => None,
            (Some(host), Some(port)) => Some((host, port)),
            _ => {
                return Err(PyValueError::new_err(
                    "Specify both upstream proxy host and port",
                ));
            }
        };
        let directory = match (inspect_tls, ca_directory.as_deref()) {
            (true, Some(path)) if path.is_absolute() => Some(path),
            (false, None) => None,
            _ => {
                return Err(PyValueError::new_err(
                    "TLS inspection requires an absolute local CA directory",
                ));
            }
        };
        let dns_overrides = dns_overrides.unwrap_or_default();
        let upstream_rules = upstream_rules.unwrap_or_default();
        let (capture, records) = py
            .detach(|| {
                Capture::start_desktop_proxy_inspecting(
                    address,
                    upstream,
                    dns_preference,
                    &dns_overrides,
                    &upstream_rules,
                    directory,
                )
            })
            .map_err(config_error)?;
        Ok(Self::with_capture(capture, records))
    }

    fn receive<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyTuple>>> {
        self.receive_record(py, false)
    }

    fn receive_with_socket<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyTuple>>> {
        self.receive_record(py, true)
    }

    fn receive_recording_event<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Option<Bound<'py, PyTuple>>> {
        match self.next_event(py)? {
            Some(CaptureEvent::Chunk(chunk)) => PyTuple::new(
                py,
                [
                    "chunk".into_bound_py_any(py)?,
                    chunk.capture_id.into_bound_py_any(py)?,
                    chunk.direction.into_bound_py_any(py)?,
                    chunk.offset.into_bound_py_any(py)?,
                    PyBytes::new(py, &chunk.data).into_any(),
                ],
            )
            .map(Some),
            Some(CaptureEvent::Exchange(exchange)) => {
                let id = exchange.capture_id;
                let first_lines = (
                    exchange.request_first_line.clone(),
                    exchange.response_first_line.clone(),
                );
                let fields = exchange_fields(py, *exchange, true)?;
                let mut tagged = vec!["exchange".into_bound_py_any(py)?, id.into_bound_py_any(py)?];
                tagged.extend(fields);
                tagged.push(first_lines.0.into_bound_py_any(py)?);
                tagged.push(first_lines.1.into_bound_py_any(py)?);
                PyTuple::new(py, tagged).map(Some)
            }
            None => Ok(None),
        }
    }

    fn counts(&self) -> (u64, u64, u64, u64) {
        (
            self.counts.dropped.load(Relaxed),
            self.counts.failed.load(Relaxed),
            self.counts.tls_failed.load(Relaxed),
            self.counts.event_drops.load(Relaxed),
        )
    }

    fn drain_failure_details(&self) -> (Vec<FailureRecord>, u64) {
        let (details, dropped) = self.counts.drain_failure_details(64);
        (
            details
                .into_iter()
                .map(|detail| {
                    (
                        detail.code.to_owned(),
                        detail.stage.to_owned(),
                        detail.host,
                        detail.reason.to_owned(),
                    )
                })
                .collect(),
            dropped,
        )
    }

    fn stop(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(|| {
            self.capture
                .lock()
                .map_err(|_| ())
                .map(|mut capture| capture.stop())
        })
        .map_err(|()| PyRuntimeError::new_err("Unable to stop native capture."))
    }
}

impl Listener {
    fn start_request_listener(py: Python<'_>, address: SocketAddr) -> PyResult<Self> {
        let (capture, records) = py
            .detach(|| Capture::start(None, address))
            .map_err(config_error)?;
        Ok(Self::with_capture(capture, records))
    }

    fn with_capture(capture: Capture, records: mpsc::Receiver<CaptureEvent>) -> Self {
        Self {
            port: capture.port,
            counts: capture.counters.clone(),
            capture: Mutex::new(capture),
            records: Mutex::new(records),
        }
    }

    fn receive_record<'py>(
        &self,
        py: Python<'py>,
        with_socket: bool,
    ) -> PyResult<Option<Bound<'py, PyTuple>>> {
        loop {
            match self.next_event(py)? {
                Some(CaptureEvent::Chunk(_)) => continue,
                Some(CaptureEvent::Exchange(exchange)) => {
                    return exchange_tuple(py, *exchange, with_socket).map(Some);
                }
                None => return Ok(None),
            }
        }
    }

    fn next_event(&self, py: Python<'_>) -> PyResult<Option<CaptureEvent>> {
        py.detach(|| {
            self.records
                .lock()
                .map_err(|_| ())
                .map(|mut receiver| receiver.blocking_recv())
        })
        .map_err(|()| PyRuntimeError::new_err("Unable to read native capture records."))
    }
}

fn bind_address(host: Option<&str>, port: u16) -> PyResult<SocketAddr> {
    let host = match host {
        Some(host) => host.parse::<IpAddr>().map_err(|_| {
            PyValueError::new_err("The HTTP listener needs a numeric unicast address")
        })?,
        None => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    Ok(SocketAddr::new(host, port))
}

fn config_error(error: io::Error) -> PyErr {
    if matches!(
        error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<ConfigError>()),
        Some(ConfigError::InvalidCa)
    ) {
        PyValueError::new_err("Unable to load the PEM trust anchor.")
    } else {
        PyOSError::new_err(error.to_string())
    }
}

fn ca_identity(ca: LocalCa) -> PyResult<(String, String)> {
    let path = ca
        .public_path()
        .to_str()
        .ok_or_else(|| PyValueError::new_err("Invalid local CA path"))?;
    Ok((path.to_owned(), ca.fingerprint()))
}

#[pyfunction]
fn ensure_ca(py: Python<'_>, directory: PathBuf) -> PyResult<(String, String)> {
    py.detach(|| LocalCa::ensure(&directory))
        .map_err(|error| PyOSError::new_err(error.to_string()))
        .and_then(ca_identity)
}

#[pyfunction]
fn ca_status(py: Python<'_>, directory: PathBuf) -> PyResult<Option<(String, String)>> {
    let cert = directory.join("cert.pem");
    let key = directory.join("key.pem");
    let has_file = |path: &std::path::Path| match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    };
    if !has_file(&cert).map_err(|error| PyOSError::new_err(error.to_string()))?
        && !has_file(&key).map_err(|error| PyOSError::new_err(error.to_string()))?
    {
        return Ok(None);
    }
    py.detach(|| LocalCa::load(&directory))
        .map_err(|error| PyOSError::new_err(error.to_string()))
        .and_then(ca_identity)
        .map(Some)
}

fn exchange_tuple(
    py: Python<'_>,
    exchange: Exchange,
    with_socket: bool,
) -> PyResult<Bound<'_, PyTuple>> {
    let fields = exchange_fields(py, exchange, with_socket)?;
    let field_count = if with_socket {
        fields.len()
    } else {
        fields.len() - 1
    };
    PyTuple::new(py, fields.into_iter().take(field_count))
}

fn exchange_fields(
    py: Python<'_>,
    exchange: Exchange,
    with_socket: bool,
) -> PyResult<[Bound<'_, pyo3::types::PyAny>; 13]> {
    let tls = exchange
        .tls
        .map(|tls| (tls.protocol, tls.cipher, tls.peer_sha256, tls.not_after_ns));
    let client_socket = if with_socket {
        exchange.client_socket.map(|socket| {
            (
                socket.client_endpoint.to_string(),
                socket.listener_endpoint.to_string(),
                socket.accepted_ns,
            )
        })
    } else {
        None
    };
    Ok([
        exchange.started_ns.into_bound_py_any(py)?,
        exchange.duration_ns.into_bound_py_any(py)?,
        exchange.method.into_bound_py_any(py)?,
        exchange.url.into_bound_py_any(py)?,
        exchange.status.into_bound_py_any(py)?,
        headers(exchange.request_headers).into_bound_py_any(py)?,
        headers(exchange.response_headers).into_bound_py_any(py)?,
        PyBytes::new(py, &exchange.request_preview).into_any(),
        PyBytes::new(py, &exchange.response_preview).into_any(),
        exchange.request_bytes.into_bound_py_any(py)?,
        exchange.response_bytes.into_bound_py_any(py)?,
        tls.into_bound_py_any(py)?,
        client_socket.into_bound_py_any(py)?,
    ])
}

fn headers(headers: Vec<Header>) -> Vec<(String, String)> {
    headers
        .into_iter()
        .map(|header| {
            (
                header.name,
                header.value.into_iter().map(char::from).collect(),
            )
        })
        .collect()
}

#[pyfunction]
fn assemble_tcp_direction<'py>(
    py: Python<'py>,
    anchor: u32,
    frames: &Bound<'py, PyList>,
    max_span: u32,
) -> PyResult<Bound<'py, PyTuple>> {
    if frames.len() > tcp_stream::MAX_SEGMENTS {
        return Err(PyValueError::new_err(
            "TCP direction contains too many archived frames.",
        ));
    }

    let mut payload_bytes = 0usize;
    let mut owned = Vec::with_capacity(frames.len());
    for item in frames.iter() {
        let (frame, sequence, flags, declared, payload) = item.extract::<ArchivedFrame<'_>>()?;
        // Reset diagnostics are separate from the stream payload.
        if flags & 0x04 != 0 {
            continue;
        }
        let payload = payload.as_bytes();
        if payload.len() > TCP_BRIDGE_PAYLOAD_LIMIT - payload_bytes {
            return Err(PyValueError::new_err(
                "TCP direction contains too many captured bytes.",
            ));
        }
        payload_bytes += payload.len();
        owned.push((frame, sequence, flags, declared, payload.to_vec()));
    }

    let assembly = py
        .detach(|| {
            let segments: Vec<_> = owned
                .iter()
                .map(
                    |(frame, sequence, flags, declared, payload)| tcp_stream::Segment {
                        frame: *frame,
                        sequence: *sequence,
                        syn: flags & 0x02 != 0,
                        fin: flags & 0x01 != 0,
                        declared_payload_len: *declared,
                        captured_payload: payload,
                    },
                )
                .collect();
            tcp_stream::assemble(anchor, &segments, max_span)
        })
        .map_err(|error| {
            PyValueError::new_err(format!("Unable to reconstruct TCP direction: {error:?}"))
        })?;

    let spans: Vec<ArchivedSpan<'_>> = assembly
        .spans
        .into_iter()
        .map(|span| {
            use tcp_stream::SpanKind::*;
            let (kind, first, second, bytes) = match span.kind {
                Missing => ("missing", None, None, None),
                Truncated { frame } => ("truncated", Some(frame), None, None),
                Known { frame, bytes } => {
                    ("known", Some(frame), None, Some(PyBytes::new(py, &bytes)))
                }
                Conflict {
                    first_frame,
                    other_frame,
                } => ("conflict", Some(first_frame), Some(other_frame), None),
            };
            (span.start, span.end, kind, first, second, bytes)
        })
        .collect();
    let fin = match assembly.fin {
        tcp_stream::Fin::Unobserved => ("unobserved", None, None),
        tcp_stream::Fin::Declared { offset, frame } => ("declared", Some(offset), Some(frame)),
        tcp_stream::Fin::Conflicting => ("conflicting", None, None),
    };
    (
        spans,
        assembly.observed_extent,
        assembly.policy_limited,
        fin,
    )
        .into_pyobject(py)
}

#[pymodule]
fn _native_capture(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<Listener>()?;
    module.add_function(wrap_pyfunction!(assemble_tcp_direction, module)?)?;
    module.add_function(wrap_pyfunction!(ensure_ca, module)?)?;
    module.add_function(wrap_pyfunction!(ca_status, module)?)
}
