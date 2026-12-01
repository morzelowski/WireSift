use std::io;
use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use pyo3::exceptions::{PyOSError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyTuple};
use tokio::sync::mpsc;

use crate::{Capture, Counters, Exchange, Origin, http::Header, tls::ConfigError};

#[pyclass(module = "wiresift._native_capture")]
struct Listener {
    #[pyo3(get)]
    port: u16,
    counts: Arc<Counters>,
    capture: Mutex<Capture>,
    records: Mutex<mpsc::Receiver<Exchange>>,
}

#[pymethods]
impl Listener {
    #[new]
    #[pyo3(signature = (scheme, host, port, listen_port, ca_file=None))]
    fn new(
        py: Python<'_>,
        scheme: String,
        host: String,
        port: u16,
        listen_port: u16,
        ca_file: Option<PathBuf>,
    ) -> PyResult<Self> {
        let (capture, records) = py
            .detach(|| {
                let origin = Origin::new(&scheme, &host, port, ca_file.as_deref())?;
                Capture::start(Arc::new(origin), listen_port)
            })
            .map_err(config_error)?;
        Ok(Self {
            port: capture.port,
            counts: capture.counters.clone(),
            capture: Mutex::new(capture),
            records: Mutex::new(records),
        })
    }

    fn receive<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyTuple>>> {
        let record = py
            .detach(|| {
                self.records
                    .lock()
                    .map_err(|_| ())
                    .map(|mut receiver| receiver.blocking_recv())
            })
            .map_err(|()| PyRuntimeError::new_err("Unable to read native capture records."))?;
        record
            .map(|exchange| exchange_tuple(py, exchange))
            .transpose()
    }

    fn counts(&self) -> (u64, u64, u64, u64) {
        (
            self.counts.dropped.load(Relaxed),
            self.counts.failed.load(Relaxed),
            self.counts.tls_failed.load(Relaxed),
            self.counts.event_drops.load(Relaxed),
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

fn exchange_tuple(py: Python<'_>, exchange: Exchange) -> PyResult<Bound<'_, PyTuple>> {
    let tls = exchange
        .tls
        .map(|tls| (tls.protocol, tls.cipher, tls.peer_sha256, tls.not_after_ns));
    (
        exchange.started_ns,
        exchange.duration_ns,
        exchange.method,
        exchange.url,
        exchange.status,
        headers(exchange.request_headers),
        headers(exchange.response_headers),
        PyBytes::new(py, &exchange.request_preview),
        PyBytes::new(py, &exchange.response_preview),
        exchange.request_bytes,
        exchange.response_bytes,
        tls,
    )
        .into_pyobject(py)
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

#[pymodule]
fn _native_capture(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<Listener>()
}
