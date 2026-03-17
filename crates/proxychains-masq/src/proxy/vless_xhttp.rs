use std::{
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};

use anyhow::{bail, Context as _, Result};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::TcpStream,
};
use uuid::Uuid;

use super::{tls, BoxStream};

// ─── Chunked transfer encoding decoder ────────────────────────────────────────

/// State machine for HTTP/1.1 chunked transfer decoding.
///
/// Transitions:
/// `ReadingSize` → `ReadingData(n)` → `SkippingCrlf(2)` → `ReadingSize` → …
/// `ReadingSize` → `Done` (when chunk size is 0)
#[derive(Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    ReadingSize,
    ReadingData(usize),
    /// Bytes of trailing `\r\n` remaining after chunk data.
    SkippingCrlf(u8),
    Done,
}

/// Decodes an HTTP/1.1 chunked response body from any [`AsyncBufRead`] source.
pub struct ChunkedDecoder<R> {
    inner: R,
    state: ChunkState,
    /// Accumulates hex digits for the current chunk-size line.
    size_buf: Vec<u8>,
}

impl<R: AsyncBufRead + Unpin + Send> ChunkedDecoder<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            state: ChunkState::ReadingSize,
            size_buf: Vec::new(),
        }
    }
}

impl<R: AsyncBufRead + Unpin + Send> AsyncRead for ChunkedDecoder<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            match this.state {
                ChunkState::Done => return Poll::Ready(Ok(())),

                ChunkState::ReadingSize => {
                    let filled = ready!(Pin::new(&mut this.inner).poll_fill_buf(cx))?;
                    if filled.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "xhttp: EOF while reading chunk size",
                        )));
                    }
                    if let Some(nl) = filled.iter().position(|&b| b == b'\n') {
                        this.size_buf.extend_from_slice(&filled[..=nl]);
                        Pin::new(&mut this.inner).consume(nl + 1);
                        // Parse hex size; ignore optional chunk extensions after ';'.
                        let end = this
                            .size_buf
                            .iter()
                            .position(|&b| b == b';' || b == b'\r' || b == b'\n')
                            .unwrap_or(this.size_buf.len());
                        let hex = std::str::from_utf8(&this.size_buf[..end]).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "xhttp: non-UTF8 chunk size")
                        })?;
                        let size = usize::from_str_radix(hex.trim(), 16).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "xhttp: invalid chunk size")
                        })?;
                        this.size_buf.clear();
                        this.state = if size == 0 {
                            ChunkState::Done
                        } else {
                            ChunkState::ReadingData(size)
                        };
                    } else {
                        // No newline yet — buffer all and request more data.
                        let n = filled.len();
                        this.size_buf.extend_from_slice(filled);
                        Pin::new(&mut this.inner).consume(n);
                    }
                }

                ChunkState::ReadingData(remaining) => {
                    if buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let filled = ready!(Pin::new(&mut this.inner).poll_fill_buf(cx))?;
                    if filled.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "xhttp: EOF while reading chunk data",
                        )));
                    }
                    let n = filled.len().min(remaining).min(buf.remaining());
                    buf.put_slice(&filled[..n]);
                    Pin::new(&mut this.inner).consume(n);
                    this.state = if remaining - n == 0 {
                        ChunkState::SkippingCrlf(2)
                    } else {
                        ChunkState::ReadingData(remaining - n)
                    };
                    return Poll::Ready(Ok(()));
                }

                ChunkState::SkippingCrlf(left) => {
                    let filled = ready!(Pin::new(&mut this.inner).poll_fill_buf(cx))?;
                    if filled.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "xhttp: EOF while skipping chunk CRLF",
                        )));
                    }
                    let n = (filled.len().min(left as usize)) as u8;
                    Pin::new(&mut this.inner).consume(n as usize);
                    this.state = if left - n == 0 {
                        ChunkState::ReadingSize
                    } else {
                        ChunkState::SkippingCrlf(left - n)
                    };
                }
            }
        }
    }
}

// ─── XhttpStream ──────────────────────────────────────────────────────────────

/// A bidirectional xhttp (SplitHTTP) stream.
///
/// Reads from a chunked GET response body (download) and writes via a chunked
/// POST request body (upload), with each direction on its own connection
/// (TLS-wrapped or plain TCP depending on `security`).
/// Implements [`AsyncRead`] + [`AsyncWrite`] so it can be used as a
/// [`BoxStream`](super::BoxStream).
pub struct XhttpStream {
    download: Box<dyn AsyncRead + Send + Unpin>,
    upload: BoxStream,
    /// Encoded HTTP chunk bytes pending write to the upload stream.
    pending: Vec<u8>,
    pending_offset: usize,
    /// Length of the original `buf` encoded into the current pending chunk.
    pending_data_len: usize,
    shutting_down: bool,
}

impl AsyncRead for XhttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.download.as_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for XhttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.as_mut().get_mut();

        // First call for this buf: encode it as an HTTP chunk.
        if this.pending.is_empty() {
            this.pending
                .extend_from_slice(format!("{:X}\r\n", buf.len()).as_bytes());
            this.pending.extend_from_slice(buf);
            this.pending.extend_from_slice(b"\r\n");
            this.pending_offset = 0;
            this.pending_data_len = buf.len();
        }

        // Drain the encoded chunk to the upload stream.
        while this.pending_offset < this.pending.len() {
            let n = ready!(
                Pin::new(&mut this.upload).poll_write(cx, &this.pending[this.pending_offset..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "xhttp: upload write returned 0",
                )));
            }
            this.pending_offset += n;
        }

        let consumed = this.pending_data_len;
        this.pending.clear();
        this.pending_offset = 0;
        this.pending_data_len = 0;
        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        // Drain any pending chunk bytes first.
        while this.pending_offset < this.pending.len() {
            let n = ready!(
                Pin::new(&mut this.upload).poll_write(cx, &this.pending[this.pending_offset..])
            )?;
            this.pending_offset += n;
        }
        Pin::new(&mut this.upload).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.shutting_down {
            // Write the HTTP/1.1 chunked terminal chunk.
            this.pending = b"0\r\n\r\n".to_vec();
            this.pending_offset = 0;
            this.pending_data_len = 0;
            this.shutting_down = true;
        }
        while this.pending_offset < this.pending.len() {
            let n = ready!(
                Pin::new(&mut this.upload).poll_write(cx, &this.pending[this.pending_offset..])
            )?;
            this.pending_offset += n;
        }
        ready!(Pin::new(&mut this.upload).poll_flush(cx))?;
        Pin::new(&mut this.upload).poll_shutdown(cx)
    }
}

// ─── Public connect API ───────────────────────────────────────────────────────

/// Establish an xhttp (SplitHTTP) transport connection for VLESS.
///
/// Opens two connections to the proxy:
/// - Download: `GET /{path}/{sessionId}` — server streams chunked response body
/// - Upload: `POST /{path}/{sessionId}` — client streams chunked request body
///
/// When `use_tls` is `true` both connections are TLS-wrapped (`security=tls`);
/// when `false` plain TCP is used (`security=none`).
///
/// The returned [`XhttpStream`] is positioned after the HTTP headers on both
/// connections and ready for the VLESS protocol handshake.
///
/// # Arguments
///
/// * `stream` — established TCP connection to the proxy (used as the download/GET leg)
/// * `proxy_host` — proxy hostname for the upload/POST TCP connection
/// * `proxy_port` — proxy port for the upload/POST connection
/// * `sni` — TLS SNI hostname (used only when `use_tls` is `true`)
/// * `path` — HTTP base path from the VLESS URI `path=` query param
/// * `host_header` — `Host:` header value (from `host=` param or SNI fallback)
/// * `use_tls` — whether to wrap both legs in TLS
///
/// # Errors
///
/// Returns an error if a TLS handshake fails (when `use_tls`), the upload TCP
/// connect fails, or the server returns a non-200 HTTP status on the GET request.
pub async fn connect(
    stream: BoxStream,
    proxy_host: &str,
    proxy_port: u16,
    sni: &str,
    path: &str,
    host_header: &str,
    use_tls: bool,
) -> Result<XhttpStream> {
    let session_id = Uuid::new_v4().to_string();
    let url_path = session_url_path(path, &session_id);

    // ── Download leg: long-running GET ──────────────────────────────────────

    let mut dl: BoxStream = if use_tls {
        let connector = tls::insecure_connector();
        let domain = tls::server_name(sni).context("xhttp")?;
        let tls = connector
            .connect(domain, stream)
            .await
            .context("xhttp: download TLS handshake")?;
        Box::new(tls) as BoxStream
    } else {
        stream
    };

    let get_req = format!(
        "GET {url_path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         User-Agent: Mozilla/5.0\r\n\
         Accept: */*\r\n\
         Connection: keep-alive\r\n\
         \r\n"
    );
    dl.write_all(get_req.as_bytes())
        .await
        .context("xhttp: send GET request")?;
    dl.flush().await.context("xhttp: flush GET request")?;

    let mut dl_buf = BufReader::new(dl);
    let status = read_status(&mut dl_buf)
        .await
        .context("xhttp: read GET response status")?;
    if status != 200 {
        bail!("xhttp: server returned HTTP {status} on GET");
    }
    skip_headers(&mut dl_buf)
        .await
        .context("xhttp: skip GET response headers")?;

    // ── Upload leg: streaming POST ───────────────────────────────────────────

    let ul_tcp = TcpStream::connect((proxy_host, proxy_port))
        .await
        .context("xhttp: upload TCP connect")?;
    let mut ul: BoxStream = if use_tls {
        let connector = tls::insecure_connector();
        let domain = tls::server_name(sni).context("xhttp")?;
        let tls = connector
            .connect(domain, ul_tcp)
            .await
            .context("xhttp: upload TLS handshake")?;
        Box::new(tls) as BoxStream
    } else {
        Box::new(ul_tcp) as BoxStream
    };

    let post_req = format!(
        "POST {url_path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: application/octet-stream\r\n\
         Transfer-Encoding: chunked\r\n\
         User-Agent: Mozilla/5.0\r\n\
         Connection: keep-alive\r\n\
         \r\n"
    );
    ul.write_all(post_req.as_bytes())
        .await
        .context("xhttp: send POST headers")?;
    ul.flush().await.context("xhttp: flush POST headers")?;

    Ok(XhttpStream {
        download: Box::new(ChunkedDecoder::new(dl_buf)),
        upload: ul,
        pending: Vec::new(),
        pending_offset: 0,
        pending_data_len: 0,
        shutting_down: false,
    })
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/// Build the session URL path from the base path and session ID.
///
/// If `path` contains a query string, the session ID is inserted before the `?`
/// so the query params remain valid.  Examples: `"/ws"` + `"id"` → `"/ws/id"`,
/// `"/p?q=1"` + `"id"` → `"/p/id?q=1"`, `"/"` + `"id"` → `"/id"`.
pub fn session_url_path(path: &str, session_id: &str) -> String {
    let base = path.trim_end_matches('/');
    if let Some((p, q)) = base.split_once('?') {
        format!("{p}/{session_id}?{q}")
    } else if base.is_empty() {
        format!("/{session_id}")
    } else {
        format!("{base}/{session_id}")
    }
}

/// Read the first line of an HTTP/1.1 response and return the status code.
async fn read_status<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<u16> {
    let mut line = String::new();
    r.read_line(&mut line).await.context("read status line")?;
    // "HTTP/1.1 200 OK\r\n"
    line.split_whitespace()
        .nth(1)
        .context("malformed HTTP status line")?
        .parse::<u16>()
        .context("invalid HTTP status code")
}

/// Consume HTTP header lines up to and including the blank separator line.
async fn skip_headers<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        r.read_line(&mut line).await?;
        if line == "\r\n" || line == "\n" || line.is_empty() {
            return Ok(());
        }
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn make_decoder(data: &'static [u8]) -> ChunkedDecoder<BufReader<&'static [u8]>> {
        ChunkedDecoder::new(BufReader::new(data))
    }

    #[tokio::test]
    async fn test_chunked_single_chunk() {
        let mut dec = make_decoder(b"5\r\nhello\r\n0\r\n\r\n");
        let mut buf = Vec::new();
        dec.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"hello");
    }

    #[tokio::test]
    async fn test_chunked_multiple_chunks() {
        let mut dec = make_decoder(b"3\r\nfoo\r\n3\r\nbar\r\n0\r\n\r\n");
        let mut buf = Vec::new();
        dec.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"foobar");
    }

    #[tokio::test]
    async fn test_chunked_empty_body() {
        let mut dec = make_decoder(b"0\r\n\r\n");
        let mut buf = Vec::new();
        dec.read_to_end(&mut buf).await.unwrap();
        assert!(buf.is_empty());
    }

    #[tokio::test]
    async fn test_chunked_large_chunk() {
        let payload = b"x".repeat(1024);
        let mut raw = format!("{:X}\r\n", payload.len()).into_bytes();
        raw.extend_from_slice(&payload);
        raw.extend_from_slice(b"\r\n0\r\n\r\n");
        // Leak to get 'static lifetime for the test helper.
        let raw: &'static [u8] = Box::leak(raw.into_boxed_slice());
        let mut dec = make_decoder(raw);
        let mut buf = Vec::new();
        dec.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, payload);
    }

    #[tokio::test]
    async fn test_chunked_chunk_with_extension() {
        // Chunk extensions (`;name=value`) must be ignored.
        let mut dec = make_decoder(b"3;ext=ignored\r\nfoo\r\n0\r\n\r\n");
        let mut buf = Vec::new();
        dec.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"foo");
    }

    #[test]
    fn test_session_url_path_plain() {
        assert_eq!(session_url_path("/ws", "abc"), "/ws/abc");
    }

    #[test]
    fn test_session_url_path_root() {
        assert_eq!(session_url_path("/", "abc"), "/abc");
    }

    #[test]
    fn test_session_url_path_empty() {
        assert_eq!(session_url_path("", "abc"), "/abc");
    }

    #[test]
    fn test_session_url_path_with_query() {
        assert_eq!(session_url_path("/p?ed=2048", "abc"), "/p/abc?ed=2048");
    }

    #[test]
    fn test_session_url_path_nested() {
        assert_eq!(session_url_path("/a/b/c", "id"), "/a/b/c/id");
    }
}
