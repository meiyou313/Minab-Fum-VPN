//! Foxy HTTP/2 data plane: TLS (ALPN h2) to a Fastly edge, per-flow
//! CONNECT streams with `proxy-authorization: Bearer <Guardian JWT>`
//! (Android `H2UpstreamSession`). Optional ClientHello fragmentation
//! via a first-record splitting writer under rustls.
//!
//! Runtime: a dedicated tokio runtime thread owns the h2 session;
//! the sync SOCKS front hands each accepted flow to it. Connected is
//! only reported by the transport after a real probe through the
//! SOCKS front, never on handshake alone.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use minab_fum_core::foxy::{
    client_hello_split_points, TlsSplitMode, H2_CONNECT_TIMEOUT_SECS, H2_INITIAL_WINDOW,
    H2_MAX_FRAME,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// AsyncWrite wrapper that splits the first TLS record (ClientHello)
/// at the configured points, each segment its own write+flush.
struct FragmentWriter {
    inner: TcpStream,
    mode: TlsSplitMode,
    /// Buffered first record until its full length is known.
    pending: Vec<u8>,
    /// Segments still to emit for the first record.
    segments: std::collections::VecDeque<Vec<u8>>,
    done: bool,
}

impl FragmentWriter {
    fn new(inner: TcpStream, mode: TlsSplitMode) -> Self {
        FragmentWriter {
            inner,
            mode,
            pending: Vec::new(),
            segments: std::collections::VecDeque::new(),
            done: mode == TlsSplitMode::Off,
        }
    }

    fn plan(&mut self) {
        if self.pending.len() < 5 {
            return;
        }
        let record_len = 5 + u16::from_be_bytes([self.pending[3], self.pending[4]]) as usize;
        if self.pending.len() < record_len {
            return;
        }
        let record: Vec<u8> = self.pending.drain(..record_len).collect();
        let mut points = client_hello_split_points(&record, self.mode);
        points.retain(|&p| p > 0 && p < record.len());
        points.sort_unstable();
        points.dedup();
        let mut prev = 0;
        for p in points {
            self.segments.push_back(record[prev..p].to_vec());
            prev = p;
        }
        self.segments.push_back(record[prev..].to_vec());
        if !self.pending.is_empty() {
            let rest = std::mem::take(&mut self.pending);
            self.segments.push_back(rest);
        }
        self.done = true;
    }
}

impl AsyncWrite for FragmentWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.done {
            self.pending.extend_from_slice(buf);
            self.plan();
            if !self.done {
                // Whole write consumed into the buffer; flush happens
                // once the record is complete (rustls writes the
                // ClientHello in one flight, so this does not stall).
                return Poll::Ready(Ok(buf.len()));
            }
            // Fall through and emit segments; report full consumption
            // only after every segment is written.
            let total = buf.len();
            while let Some(seg) = self.segments.front().cloned() {
                match Pin::new(&mut self.inner).poll_write(cx, &seg) {
                    Poll::Ready(Ok(n)) if n == seg.len() => {
                        self.segments.pop_front();
                    }
                    Poll::Ready(Ok(n)) => {
                        self.segments[0].drain(..n);
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            return Poll::Ready(Ok(total));
        }
        if let Some(seg) = self.segments.front().cloned() {
            match Pin::new(&mut self.inner).poll_write(cx, &seg) {
                Poll::Ready(Ok(n)) if n == seg.len() => {
                    self.segments.pop_front();
                }
                Poll::Ready(Ok(n)) => {
                    self.segments[0].drain(..n);
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for FragmentWriter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

/// One established h2 session to an edge.
pub struct H2Session {
    send: h2::client::SendRequest<Bytes>,
    bearer: Arc<std::sync::Mutex<String>>,
    semaphore: Arc<tokio::sync::Semaphore>,
}

impl H2Session {
    pub fn update_bearer(&self, token: String) {
        if let Ok(mut slot) = self.bearer.lock() {
            *slot = token;
        }
    }

    /// Open one CONNECT stream to `authority` (host:port) and pump
    /// bytes between it and the local SOCKS client stream.
    pub async fn pump_flow(
        &self,
        authority: String,
        mut client: TcpStream,
    ) -> Result<(), String> {
        let _permit = tokio::time::timeout(
            Duration::from_secs(15),
            self.semaphore.clone().acquire_owned(),
        )
        .await
        .map_err(|_| "foxy multiplex slots busy".to_string())?
        .map_err(|e| format!("foxy semaphore: {e}"))?;
        let bearer = self
            .bearer
            .lock()
            .map(|b| b.clone())
            .unwrap_or_default();
        let request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(
                http::Uri::builder()
                    .authority(authority.as_str())
                    .build()
                    .map_err(|e| format!("connect authority: {e}"))?,
            )
            .header("proxy-authorization", format!("Bearer {bearer}"))
            .body(())
            .map_err(|e| format!("connect request: {e}"))?;
        let mut send = self
            .send
            .clone()
            .ready()
            .await
            .map_err(|e| format!("h2 session not ready: {e}"))?;
        let (response, mut send_stream) = send
            .send_request(request, false)
            .map_err(|e| format!("h2 CONNECT send: {e}"))?;
        let response = tokio::time::timeout(
            Duration::from_secs(H2_CONNECT_TIMEOUT_SECS),
            response,
        )
        .await
        .map_err(|_| "h2 CONNECT response timeout".to_string())?
        .map_err(|e| format!("h2 CONNECT response: {e}"))?;
        if !response.status().is_success() {
            return Err(format!(
                "edge refused CONNECT to {authority}: HTTP {}",
                response.status()
            ));
        }
        let mut recv_stream = response.into_body();
        // SOCKS success reply is sent by the front before pumping.
        let (mut client_read, mut client_write) = client.split();
        let up = async {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                use tokio::io::AsyncReadExt;
                let n = client_read.read(&mut buf).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    let _ = send_stream.send_data(Bytes::new(), true);
                    return Ok::<(), String>(());
                }
                send_stream.reserve_capacity(n);
                // Wait for capacity (backpressure). h2 0.4:
                // poll_capacity(cx) -> Poll<Option<Result<usize>>>.
                loop {
                    match std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await {
                        Some(Ok(cap)) if cap >= n => break,
                        Some(Ok(_)) => {
                            tokio::task::yield_now().await;
                        }
                        Some(Err(e)) => return Err(format!("h2 send capacity: {e}")),
                        None => return Err("h2 stream closed for sending".to_string()),
                    }
                }
                send_stream
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(|e| format!("h2 send data: {e}"))?;
            }
        };
        let down = async {
            use tokio::io::AsyncWriteExt;
            while let Some(chunk) = recv_stream.data().await {
                let chunk = chunk.map_err(|e| format!("h2 recv data: {e}"))?;
                let len = chunk.len();
                client_write
                    .write_all(&chunk)
                    .await
                    .map_err(|e| e.to_string())?;
                let _ = recv_stream.flow_control().release_capacity(len);
            }
            let _ = client_write.shutdown().await;
            Ok::<(), String>(())
        };
        tokio::select! {
            r = up => r,
            r = down => r,
        }
    }
}

/// Establish TLS+h2 to `edge_host` (SNI/cert name) at `addr`.
pub async fn connect_session(
    addr: SocketAddr,
    edge_host: &str,
    bearer: String,
    split_mode: TlsSplitMode,
    multiplex_streams: u32,
) -> Result<H2Session, String> {
    let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(addr))
        .await
        .map_err(|_| format!("edge TCP connect timeout {addr}"))?
        .map_err(|e| format!("edge TCP connect {addr}: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = rustls::pki_types::ServerName::try_from(edge_host.to_string())
        .map_err(|e| format!("edge server name: {e}"))?;
    let tls = tokio::time::timeout(
        Duration::from_secs(H2_CONNECT_TIMEOUT_SECS),
        connector.connect(server_name, FragmentWriter::new(tcp, split_mode)),
    )
    .await
    .map_err(|_| "edge TLS handshake timeout".to_string())?
    .map_err(|e| format!("edge TLS handshake: {e}"))?;
    if tls.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
        return Err("edge did not negotiate ALPN h2".to_string());
    }
    let (send, connection) = h2::client::Builder::new()
        .initial_window_size(H2_INITIAL_WINDOW)
        .initial_connection_window_size(H2_INITIAL_WINDOW)
        .max_frame_size(H2_MAX_FRAME)
        .handshake(tls)
        .await
        .map_err(|e| format!("h2 handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(H2Session {
        send,
        bearer: Arc::new(std::sync::Mutex::new(bearer)),
        semaphore: Arc::new(tokio::sync::Semaphore::new(
            multiplex_streams.clamp(1, 64) as usize,
        )),
    })
}
