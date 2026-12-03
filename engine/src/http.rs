use std::io;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::{BodyChunk, CaptureEvent};

const HEADER_LIMIT: usize = 64 * 1024;
const MAX_HEADERS: usize = 100;
const CHUNK_SIZE: usize = 64 * 1024;
const PREVIEW_LIMIT: usize = 16 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) name: String,
    pub(crate) value: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct RequestHead {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) headers: Vec<Header>,
    pub(crate) framing: Framing,
}

#[derive(Debug)]
pub(crate) struct ResponseHead {
    pub(crate) status: u16,
    pub(crate) reason: String,
    pub(crate) headers: Vec<Header>,
    pub(crate) framing: Framing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Framing {
    Empty,
    Fixed(u64),
    Chunked,
    Eof,
}

#[derive(Debug)]
pub(crate) enum HttpError {
    Io,
    ConnectionReset,
    BrokenPipe,
    Timeout,
    UnexpectedEof,
    HeaderTooLarge,
    Invalid,
    UnsupportedVersion,
    UnsupportedTransfer,
    Upgrade,
    Expectation,
    BodyWrite(Box<HttpError>),
}

impl HttpError {
    pub(crate) fn root(&self) -> &Self {
        match self {
            Self::BodyWrite(error) => error.root(),
            error => error,
        }
    }

    pub(crate) fn is_body_write(&self) -> bool {
        matches!(self, Self::BodyWrite(_))
    }

    pub(crate) fn reason_code(&self) -> &'static str {
        match self.root() {
            Self::ConnectionReset => "connection_reset",
            Self::BrokenPipe => "broken_pipe",
            Self::Timeout => "timeout",
            Self::UnexpectedEof => "unexpected_eof",
            Self::HeaderTooLarge => "header_too_large",
            Self::UnsupportedVersion => "unsupported_http_version",
            Self::UnsupportedTransfer => "unsupported_transfer_encoding",
            Self::Upgrade => "unsupported_upgrade",
            Self::Expectation => "unsupported_expectation",
            Self::Invalid => "invalid_http",
            Self::Io => "io_error",
            Self::BodyWrite(_) => unreachable!(),
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct BodyCapture {
    pub(crate) preview: Vec<u8>,
    pub(crate) total: u64,
}

pub(crate) struct BodyRecorder<'a> {
    pub(crate) sender: &'a mpsc::Sender<CaptureEvent>,
    pub(crate) capture_id: u64,
    pub(crate) direction: u8,
}

pub(crate) async fn read_request<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    idle: Duration,
) -> Result<Option<RequestHead>, HttpError> {
    let Some(wire) = read_head(reader, HEADER_LIMIT, idle, true).await? else {
        return Ok(None);
    };
    let mut fields = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut parsed = httparse::Request::new(&mut fields);
    require_complete(parsed.parse(&wire), wire.len())?;
    if parsed.version != Some(1) {
        return Err(HttpError::UnsupportedVersion);
    }
    let headers = collect_headers(&wire, parsed.headers)?;
    let length = content_length(&headers)?;
    if header_values(&headers, "upgrade").next().is_some() {
        return Err(HttpError::Upgrade);
    }
    if header_values(&headers, "transfer-encoding")
        .next()
        .is_some()
    {
        return Err(if length.is_some() {
            HttpError::Invalid
        } else {
            HttpError::UnsupportedTransfer
        });
    }
    if header_values(&headers, "expect").next().is_some() {
        return Err(HttpError::Expectation);
    }
    Ok(Some(RequestHead {
        method: parsed.method.ok_or(HttpError::Invalid)?.to_owned(),
        target: parsed.path.ok_or(HttpError::Invalid)?.to_owned(),
        headers,
        framing: length.map_or(Framing::Empty, Framing::Fixed),
    }))
}

pub(crate) async fn read_response<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    request_method: &str,
    idle: Duration,
) -> Result<ResponseHead, HttpError> {
    let mut remaining = HEADER_LIMIT;
    loop {
        let wire = read_head(reader, remaining, idle, false)
            .await?
            .ok_or(HttpError::UnexpectedEof)?;
        remaining -= wire.len();
        let mut fields = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut parsed = httparse::Response::new(&mut fields);
        require_complete(parsed.parse(&wire), wire.len())?;
        let status = parsed.code.ok_or(HttpError::Invalid)?;
        if !(100..=599).contains(&status) {
            return Err(HttpError::Invalid);
        }
        if status == 101 {
            return Err(HttpError::Upgrade);
        }
        let headers = collect_headers(&wire, parsed.headers)?;
        if request_method == "CONNECT" && (200..=299).contains(&status) {
            // After a successful CONNECT response, the stream contains tunnel bytes.
            // Content-Length and Transfer-Encoding do not frame those bytes.
            return Ok(ResponseHead {
                status,
                reason: parsed.reason.unwrap_or_default().to_owned(),
                headers,
                framing: Framing::Empty,
            });
        }
        let length = content_length(&headers)?;
        let chunked = has_chunked_transfer(&headers, length)?;
        if status < 200 {
            if length.is_some() || chunked {
                return Err(HttpError::Invalid);
            }
            continue;
        }
        let framing = if request_method == "HEAD" || matches!(status, 204 | 205 | 304) {
            Framing::Empty
        } else if chunked {
            Framing::Chunked
        } else {
            length.map_or(Framing::Eof, Framing::Fixed)
        };
        return Ok(ResponseHead {
            status,
            reason: parsed.reason.unwrap_or_default().to_owned(),
            headers,
            framing,
        });
    }
}

#[cfg(test)]
pub(crate) async fn forward_body<R, W>(
    reader: &mut R,
    writer: &mut W,
    framing: Framing,
    idle: Duration,
    chunked_output: bool,
) -> Result<BodyCapture, HttpError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    forward_body_recorded(reader, writer, framing, idle, chunked_output, None).await
}

pub(crate) async fn forward_body_recorded<R, W>(
    reader: &mut R,
    writer: &mut W,
    framing: Framing,
    idle: Duration,
    chunked_output: bool,
    recorder: Option<BodyRecorder<'_>>,
) -> Result<BodyCapture, HttpError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut capture = BodyCapture::default();
    match framing {
        Framing::Empty => {}
        Framing::Fixed(length) => {
            stream(
                reader,
                writer,
                Some(length),
                idle,
                chunked_output,
                &mut capture,
                &recorder,
            )
            .await?;
        }
        Framing::Eof => {
            stream(
                reader,
                writer,
                None,
                idle,
                chunked_output,
                &mut capture,
                &recorder,
            )
            .await?
        }
        Framing::Chunked => {
            let mut line = Vec::new();
            loop {
                line.clear();
                require_line(reader, &mut line, HEADER_LIMIT, idle).await?;
                let size = parse_chunk_size(&line)?;
                if size == 0 {
                    let trailers = read_head(reader, HEADER_LIMIT, idle, false)
                        .await?
                        .ok_or(HttpError::UnexpectedEof)?;
                    let mut fields = [httparse::EMPTY_HEADER; MAX_HEADERS];
                    match httparse::parse_headers(&trailers, &mut fields) {
                        Ok(httparse::Status::Complete((end, _))) if end == trailers.len() => {}
                        Err(error) => return Err(parse_error(error)),
                        _ => return Err(HttpError::Invalid),
                    }
                    break;
                }
                stream(
                    reader,
                    writer,
                    Some(size),
                    idle,
                    chunked_output,
                    &mut capture,
                    &recorder,
                )
                .await?;
                line.clear();
                require_line(reader, &mut line, 2, idle).await?;
                if line != b"\r\n" {
                    return Err(HttpError::Invalid);
                }
            }
        }
    }
    if chunked_output {
        write_all(writer, b"0\r\n\r\n", idle)
            .await
            .map_err(|error| HttpError::BodyWrite(Box::new(error)))?;
    }
    Ok(capture)
}

pub(crate) async fn write_all<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut bytes: &[u8],
    idle: Duration,
) -> Result<(), HttpError> {
    while !bytes.is_empty() {
        let written = with_idle(idle, writer.write(bytes)).await?;
        if written == 0 {
            return Err(HttpError::Io);
        }
        bytes = &bytes[written..];
    }
    Ok(())
}

async fn with_idle<T>(
    idle: Duration,
    operation: impl Future<Output = io::Result<T>>,
) -> Result<T, HttpError> {
    timeout(idle, operation)
        .await
        .map_err(|_| HttpError::Timeout)?
        .map_err(|error| match error.kind() {
            io::ErrorKind::TimedOut => HttpError::Timeout,
            io::ErrorKind::UnexpectedEof => HttpError::UnexpectedEof,
            io::ErrorKind::ConnectionReset => HttpError::ConnectionReset,
            io::ErrorKind::BrokenPipe => HttpError::BrokenPipe,
            _ => HttpError::Io,
        })
}

async fn stream<R, W>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: Option<u64>,
    idle: Duration,
    chunked_output: bool,
    capture: &mut BodyCapture,
    recorder: &Option<BodyRecorder<'_>>,
) -> Result<(), HttpError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    while remaining != Some(0) {
        let available = with_idle(idle, reader.fill_buf()).await?;
        if available.is_empty() {
            return if remaining.is_none() {
                Ok(())
            } else {
                Err(HttpError::UnexpectedEof)
            };
        }
        let budget = remaining
            .and_then(|length| usize::try_from(length).ok())
            .unwrap_or(CHUNK_SIZE);
        let count = available.len().min(CHUNK_SIZE).min(budget);
        if chunked_output {
            write_all(writer, format!("{count:x}\r\n").as_bytes(), idle)
                .await
                .map_err(|error| HttpError::BodyWrite(Box::new(error)))?;
        }
        write_all(writer, &available[..count], idle)
            .await
            .map_err(|error| HttpError::BodyWrite(Box::new(error)))?;
        if chunked_output {
            write_all(writer, b"\r\n", idle)
                .await
                .map_err(|error| HttpError::BodyWrite(Box::new(error)))?;
        }
        capture.total = capture
            .total
            .checked_add(count as u64)
            .ok_or(HttpError::Invalid)?;
        let preview = count.min(PREVIEW_LIMIT - capture.preview.len());
        capture.preview.extend_from_slice(&available[..preview]);
        if let Some(recorder) = recorder {
            let chunk = BodyChunk {
                capture_id: recorder.capture_id,
                direction: recorder.direction,
                offset: capture.total - count as u64,
                data: available[..count].to_vec(),
            };
            // The bounded channel applies backpressure instead of silently clipping bodies.
            let _ = recorder.sender.send(CaptureEvent::Chunk(chunk)).await;
        }
        reader.consume(count);
        remaining = remaining.map(|length| length - count as u64);
    }
    Ok(())
}

async fn read_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
    idle: Duration,
    close_on_idle_timeout: bool,
) -> Result<Option<Vec<u8>>, HttpError> {
    let mut wire = Vec::new();
    loop {
        let start = wire.len();
        // TLS peers may close without close_notify. An idle request socket can
        // also time out before sending a header. Neither is a failed request.
        let line = match read_wire_line(reader, &mut wire, limit, idle).await {
            Err(HttpError::UnexpectedEof) if wire.is_empty() => return Ok(None),
            Err(HttpError::ConnectionReset) if wire.is_empty() => return Ok(None),
            Err(HttpError::Timeout) if wire.is_empty() && close_on_idle_timeout => return Ok(None),
            result => result?,
        };
        if !line {
            return if start == 0 {
                Ok(None)
            } else {
                Err(HttpError::UnexpectedEof)
            };
        }
        if wire.len() - start == 2 {
            return Ok(Some(wire));
        }
    }
}

async fn read_wire_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    wire: &mut Vec<u8>,
    limit: usize,
    idle: Duration,
) -> Result<bool, HttpError> {
    let start = wire.len();
    while wire.len() < limit {
        let available = with_idle(idle, reader.fill_buf()).await?;
        if available.is_empty() {
            return if wire.len() == start {
                Ok(false)
            } else {
                Err(HttpError::UnexpectedEof)
            };
        }
        let allowed = available.len().min(limit - wire.len());
        let newline = available[..allowed].iter().position(|&byte| byte == b'\n');
        let count = newline.map_or(allowed, |index| index + 1);
        wire.extend_from_slice(&available[..count]);
        reader.consume(count);
        if newline.is_some() {
            return if wire[start..].ends_with(b"\r\n") {
                Ok(true)
            } else {
                Err(HttpError::Invalid)
            };
        }
    }
    Err(HttpError::HeaderTooLarge)
}

async fn require_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    line: &mut Vec<u8>,
    limit: usize,
    idle: Duration,
) -> Result<(), HttpError> {
    if read_wire_line(reader, line, limit, idle).await? {
        Ok(())
    } else {
        Err(HttpError::UnexpectedEof)
    }
}

fn require_complete(
    parsed: Result<httparse::Status<usize>, httparse::Error>,
    length: usize,
) -> Result<(), HttpError> {
    match parsed {
        Ok(httparse::Status::Complete(end)) if end == length => Ok(()),
        Err(error) => Err(parse_error(error)),
        _ => Err(HttpError::Invalid),
    }
}

fn parse_error(error: httparse::Error) -> HttpError {
    match error {
        httparse::Error::TooManyHeaders => HttpError::HeaderTooLarge,
        httparse::Error::Version => HttpError::UnsupportedVersion,
        _ => HttpError::Invalid,
    }
}

fn collect_headers(wire: &[u8], fields: &[httparse::Header<'_>]) -> Result<Vec<Header>, HttpError> {
    // The parser validates names and values. Read the validated lines to keep the
    // original value bytes, including any trailing whitespace in an inspector row.
    fields
        .iter()
        .zip(wire.split(|&byte| byte == b'\n').skip(1))
        .map(|(header, line)| {
            let value = line
                .strip_prefix(header.name.as_bytes())
                .and_then(|line| line.strip_prefix(b":"))
                .and_then(|line| line.strip_suffix(b"\r"))
                .ok_or(HttpError::Invalid)?;
            Ok(Header {
                name: header.name.to_owned(),
                value: value.trim_ascii_start().to_vec(),
            })
        })
        .collect()
}

fn header_values<'a>(headers: &'a [Header], name: &'a str) -> impl Iterator<Item = &'a [u8]> {
    headers
        .iter()
        .filter(move |header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value.as_slice())
}

fn content_length(headers: &[Header]) -> Result<Option<u64>, HttpError> {
    let mut values = header_values(headers, "content-length");
    let Some(value) = values.next().map(<[u8]>::trim_ascii) else {
        return Ok(None);
    };
    if values.next().is_some()
        || !(1..=19).contains(&value.len())
        || !value.iter().all(u8::is_ascii_digit)
    {
        return Err(HttpError::Invalid);
    }
    let mut length = 0;
    for digit in value {
        length = length * 10 + u64::from(digit - b'0');
    }
    Ok(Some(length))
}

fn has_chunked_transfer(headers: &[Header], length: Option<u64>) -> Result<bool, HttpError> {
    let mut values = header_values(headers, "transfer-encoding");
    let Some(value) = values.next() else {
        return Ok(false);
    };
    if length.is_some()
        || values.next().is_some()
        || !value.trim_ascii().eq_ignore_ascii_case(b"chunked")
    {
        return Err(HttpError::Invalid);
    }
    Ok(true)
}

fn parse_chunk_size(line: &[u8]) -> Result<u64, HttpError> {
    if !line.first().is_some_and(u8::is_ascii_hexdigit) {
        return Err(HttpError::Invalid);
    }
    match httparse::parse_chunk_size(line) {
        Ok(httparse::Status::Complete((end, size))) if end == line.len() => Ok(size),
        _ => Err(HttpError::Invalid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, BufReader};

    const IDLE: Duration = Duration::from_secs(1);

    #[tokio::test]
    async fn request_preserves_header_order_and_bytes_without_consuming_body() {
        let mut reader = &b"POST /capture?q=%C5%BC HTTP/1.1\r\nX-Label: \tcontains\xff\t \r\nHost: localhost\r\nX-Label: repeated\r\nContent-Length: 4\r\n\r\nbody"[..];
        let head = read_request(&mut reader, IDLE).await.unwrap().unwrap();
        assert_eq!(head.method, "POST");
        assert_eq!(head.target, "/capture?q=%C5%BC");
        assert_eq!(head.framing, Framing::Fixed(4));
        assert_eq!(head.headers[0].name, "X-Label");
        assert_eq!(head.headers[0].value, b"contains\xff\t ");
        assert_eq!(head.headers[1].name, "Host");
        assert_eq!(head.headers[2].name, "X-Label");
        assert_eq!(head.headers[2].value, b"repeated");
        assert_eq!(reader, b"body");
    }

    #[tokio::test]
    async fn head_budget_and_incomplete_reads_are_bounded() {
        let mut wire = b"GET / HTTP/1.1\r\nX-Long: ".to_vec();
        wire.resize(HEADER_LIMIT, b'a');
        wire.extend_from_slice(b"\r\n\r\n");
        assert!(matches!(
            read_request(&mut wire.as_slice(), IDLE).await,
            Err(HttpError::HeaderTooLarge)
        ));
        assert!(matches!(
            read_request(&mut &b"GET / HTTP/1.1\r\nHost: localhost\r\n"[..], IDLE).await,
            Err(HttpError::UnexpectedEof)
        ));
        assert!(read_request(&mut &b""[..], IDLE).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn abrupt_idle_tls_close_is_not_a_bad_request() {
        struct AbruptEof;
        impl tokio::io::AsyncRead for AbruptEof {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
            }
        }

        let mut idle = BufReader::new(AbruptEof);
        assert!(read_request(&mut idle, IDLE).await.unwrap().is_none());

        let partial = (&b"GET / HTTP/1.1\r\n"[..]).chain(AbruptEof);
        let mut partial = BufReader::new(partial);
        assert!(matches!(
            read_request(&mut partial, IDLE).await,
            Err(HttpError::UnexpectedEof)
        ));

        struct Reset;
        impl tokio::io::AsyncRead for Reset {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
        }

        let mut idle = BufReader::new(Reset);
        assert!(read_request(&mut idle, IDLE).await.unwrap().is_none());

        let mut partial = BufReader::new((&b"GET / HTTP/1.1\r\n"[..]).chain(Reset));
        assert!(matches!(
            read_request(&mut partial, IDLE).await,
            Err(HttpError::ConnectionReset)
        ));

        let mut upstream = BufReader::new(Reset);
        assert!(matches!(
            read_response(&mut upstream, "GET", IDLE).await,
            Err(HttpError::UnexpectedEof)
        ));
    }

    #[tokio::test]
    async fn idle_request_timeout_closes_without_masking_partial_or_upstream_heads() {
        struct NeverReady;
        impl tokio::io::AsyncRead for NeverReady {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Pending
            }
        }

        let idle = Duration::from_millis(10);
        let mut idle_request = BufReader::new(NeverReady);
        assert!(
            read_request(&mut idle_request, idle)
                .await
                .unwrap()
                .is_none()
        );

        let partial = (&b"GET / HTTP/1.1\r\n"[..]).chain(NeverReady);
        let mut partial = BufReader::new(partial);
        assert!(matches!(
            read_request(&mut partial, idle).await,
            Err(HttpError::Timeout)
        ));

        let mut upstream = BufReader::new(NeverReady);
        assert!(matches!(
            read_response(&mut upstream, "GET", idle).await,
            Err(HttpError::Timeout)
        ));
    }

    #[test]
    fn content_length_requires_one_decimal_field() {
        let field = |value: &[u8]| Header {
            name: "Content-Length".to_owned(),
            value: value.to_vec(),
        };
        assert!(matches!(
            content_length(&[field(b"4"), field(b"4")]),
            Err(HttpError::Invalid)
        ));
        assert!(matches!(
            content_length(&[field(b"+4")]),
            Err(HttpError::Invalid)
        ));
        assert_eq!(content_length(&[field(b"4\t")]).unwrap(), Some(4));
    }

    #[test]
    fn response_transfer_requires_one_chunked_field_without_length() {
        let field = |value: &[u8]| Header {
            name: "Transfer-Encoding".to_owned(),
            value: value.to_vec(),
        };
        assert!(has_chunked_transfer(&[field(b"Chunked\t")], None).unwrap());
        assert!(matches!(
            has_chunked_transfer(&[field(b"chunked")], Some(4)),
            Err(HttpError::Invalid)
        ));
        assert!(matches!(
            has_chunked_transfer(&[field(b"chunked"), field(b"chunked")], None),
            Err(HttpError::Invalid)
        ));
    }

    #[tokio::test]
    async fn response_skips_informational_and_preserves_head_metadata() {
        let mut reader =
            &b"HTTP/1.1 103 Early Hints\r\nLink: </style>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n"[..];
        let head = read_response(&mut reader, "HEAD", IDLE).await.unwrap();
        assert_eq!(head.status, 200);
        assert_eq!(head.framing, Framing::Empty);
        assert_eq!(head.headers[0].value, b"42");
        assert!(reader.is_empty());
    }

    #[tokio::test]
    async fn chunked_body_forwards_only_decoded_bytes() {
        let mut reader = BufReader::with_capacity(
            3,
            &b"3\r\nabc\r\n4;part=last\r\n\x00xyz\r\n0\r\nX-Final: yes\r\n\r\n"[..],
        );
        let mut output = Vec::new();
        let capture = forward_body(&mut reader, &mut output, Framing::Chunked, IDLE, false)
            .await
            .unwrap();
        assert_eq!(output, b"abc\x00xyz");
        assert_eq!(capture.preview, output);
        assert_eq!(capture.total, 7);
    }

    #[tokio::test]
    async fn streaming_preserves_total_and_caps_preview() {
        let body = [0xff; PREVIEW_LIMIT + 29];
        let mut reader = BufReader::with_capacity(127, body.as_slice());
        let mut output = Vec::new();
        let capture = forward_body(&mut reader, &mut output, Framing::Eof, IDLE, false)
            .await
            .unwrap();
        assert_eq!(output, body);
        assert_eq!(capture.total, body.len() as u64);
        assert_eq!(capture.preview, body[..PREVIEW_LIMIT]);
    }

    #[tokio::test]
    async fn chunked_output_ends_after_complete_source_only() {
        let mut reader = &b"abc"[..];
        let mut output = Vec::new();
        forward_body(&mut reader, &mut output, Framing::Eof, IDLE, true)
            .await
            .unwrap();
        assert_eq!(output, b"3\r\nabc\r\n0\r\n\r\n");

        let mut reader = &b"2\r\nok\r\n"[..];
        output.clear();
        assert!(matches!(
            forward_body(&mut reader, &mut output, Framing::Chunked, IDLE, true).await,
            Err(HttpError::UnexpectedEof)
        ));
        assert_eq!(output, b"2\r\nok\r\n");
    }

    #[tokio::test]
    async fn truncated_and_stalled_bodies_do_not_complete() {
        let mut reader = &b"short"[..];
        let mut output = tokio::io::sink();
        assert!(matches!(
            forward_body(&mut reader, &mut output, Framing::Fixed(12), IDLE, false).await,
            Err(HttpError::UnexpectedEof)
        ));
        let (reader, _peer) = tokio::io::duplex(128);
        let mut reader = BufReader::new(reader);
        assert!(matches!(
            forward_body(
                &mut reader,
                &mut output,
                Framing::Fixed(1),
                Duration::from_millis(10),
                false,
            )
            .await,
            Err(HttpError::Timeout)
        ));
    }

    #[tokio::test]
    async fn writes_retry_partial_progress() {
        let (mut writer, mut reader) = tokio::io::duplex(2);
        let mut received = [0; 5];
        let (sent, read) = tokio::join!(
            write_all(&mut writer, b"hello", IDLE),
            tokio::io::AsyncReadExt::read_exact(&mut reader, &mut received),
        );
        sent.unwrap();
        read.unwrap();
        assert_eq!(&received, b"hello");
    }
}
