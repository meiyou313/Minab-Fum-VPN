//! Foxy HTTP/2 data plane: TLS (ALPN h2) to a Fastly edge, per-flow
//! CONNECT streams with `proxy-authorization: Bearer <Guardian JWT>`
//! (Android `H2UpstreamSession`). Optional ClientHello fragmentation
//! via a first-record splitting writer under rustls.
//!
//! Runtime: a dedicated tokio runtime owns the h2 session; the sync
//! SOCKS front opens each flow through [`H2Session::open_flow`]
//! first, so the SOCKS reply reflects the real edge verdict, then
//! hands the client stream to [`H2Session::pump_opened`]. Connected
//! is only reported by the transport after a real probe through the
//! SOCKS front, never on handshake alone. A keepalive task PINGs
//! the session; connection death / GOAWAY flips `is_alive` so
//! `poll_status` stops claiming Connected. The Fastly bot-challenge
//! solver is deliberately not ported (docs/foxy-shard.md): a 406
//! challenge surfaces as a refused CONNECT like any other status.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use minab_fum_core::foxy::{
    client_hello_split_points, socks_reply_for_status, HealthTracker, HealthVerdict,
    TlsSplitMode, UnreachableCache, H2_CONNECT_TIMEOUT_SECS, H2_INITIAL_WINDOW, H2_MAX_FRAME,
    KEEPALIVE_ANSWER_SECS, KEEPALIVE_SILENCE_SECS,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// AsyncWrite wrapper that splits the first TLS record (ClientHello)
/// at the configured points, each segment its own write.
///
/// Contract care: bytes are only reported consumed once they are
/// queued here, queued bytes are drained strictly in order before
/// any later write reaches the socket, and `poll_flush` does not
/// complete until the queue is empty. (The previous version could
/// report `Pending` after buffering — inviting the caller to retry
/// the same bytes and duplicate them — and could let a later write
/// overtake undrained segments.)
struct FragmentWriter<W> {
    inner: W,
    mode: TlsSplitMode,
    /// First record, buffered until its full length is known.
    pending: Vec<u8>,
    planned: bool,
    queue: VecDeque<Vec<u8>>,
    queue_offset: usize,
    queued_bytes: usize,
}

/// Stop accepting into the queue past this; caller gets `Pending`
/// *before* consumption, which is the correct backpressure signal.
const MAX_QUEUED_BYTES: usize = 1024 * 1024;

impl<W> FragmentWriter<W> {
    fn new(inner: W, mode: TlsSplitMode) -> Self {
        FragmentWriter {
            inner,
            mode,
            pending: Vec::new(),
            planned: mode == TlsSplitMode::Off,
            queue: VecDeque::new(),
            queue_offset: 0,
            queued_bytes: 0,
        }
    }

    fn enqueue(&mut self, bytes: Vec<u8>) {
        self.queued_bytes += bytes.len();
        self.queue.push_back(bytes);
    }

    /// Once the whole first record is buffered, cut it into the
    /// configured segments (bytes unchanged, only segmented).
    fn plan(&mut self) {
        if self.planned || self.pending.len() < 5 {
            return;
        }
        let record_len = 5 + u16::from_be_bytes([self.pending[3], self.pending[4]]) as usize;
        if self.pending.len() < record_len {
            // A TLS record is at most ~16 KiB + header; anything far
            // larger is not a ClientHello flight — stop splitting
            // rather than buffering without bound.
            if self.pending.len() > 64 * 1024 {
                let rest = std::mem::take(&mut self.pending);
                self.enqueue(rest);
                self.planned = true;
            }
            return;
        }
        let record: Vec<u8> = self.pending.drain(..record_len).collect();
        let mut points = client_hello_split_points(&record, self.mode);
        points.retain(|&p| p > 0 && p < record.len());
        points.sort_unstable();
        points.dedup();
        let mut prev = 0;
        for p in points {
            self.enqueue(record[prev..p].to_vec());
            prev = p;
        }
        self.enqueue(record[prev..].to_vec());
        if !self.pending.is_empty() {
            let rest = std::mem::take(&mut self.pending);
            self.enqueue(rest);
        }
        self.planned = true;
    }
}

impl<W: AsyncWrite + Unpin> FragmentWriter<W> {
    /// Drain queued segments in order; `Pending` when the socket
    /// would block with bytes still queued.
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(front) = self.queue.front() {
            let slice = &front[self.queue_offset..];
            match Pin::new(&mut self.inner).poll_write(cx, slice) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "foxy edge socket wrote zero bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.queue_offset += n;
                    self.queued_bytes -= n;
                    if self.queue_offset >= front.len() {
                        self.queue.pop_front();
                        self.queue_offset = 0;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for FragmentWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.planned {
            self.pending.extend_from_slice(buf);
            self.plan();
            if self.planned {
                // Opportunistic drain; leftovers stay queued ahead
                // of any later write and flush completes the job.
                match self.drain(cx) {
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    _ => {}
                }
            }
            return Poll::Ready(Ok(buf.len()));
        }
        if self.queued_bytes > MAX_QUEUED_BYTES {
            match self.drain(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                // Nothing consumed from `buf` yet: correct Pending.
                Poll::Pending => return Poll::Pending,
            }
        }
        self.enqueue(buf.to_vec());
        match self.drain(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.planned && !self.pending.is_empty() {
            let rest = std::mem::take(&mut self.pending);
            self.enqueue(rest);
            self.planned = true;
        }
        match self.drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl<W: AsyncRead + Unpin> AsyncRead for FragmentWriter<W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Why opening one CONNECT flow failed, carrying the edge status
/// when one arrived so the SOCKS front can reply honestly.
#[derive(Debug, Clone)]
pub struct FlowError {
    pub status: Option<u16>,
    pub message: String,
}

impl FlowError {
    pub fn socks_reply(&self) -> u8 {
        socks_reply_for_status(self.status)
    }
}

/// One opened CONNECT stream pair; the multiplex permit is held
/// for the flow's whole life.
pub struct OpenFlow {
    send_stream: h2::SendStream<Bytes>,
    recv_stream: h2::RecvStream,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

/// One established h2 session to an edge.
pub struct H2Session {
    send: h2::client::SendRequest<Bytes>,
    bearer: Arc<Mutex<String>>,
    semaphore: Arc<tokio::sync::Semaphore>,
    alive: Arc<AtomicBool>,
    /// 401/403/407 seen: pass is stale; transport re-mints and
    /// calls `clear_latch` (Android redials with a fresh pass).
    latched: Arc<AtomicBool>,
    health: Arc<Mutex<HealthTracker>>,
    unreachable: Arc<Mutex<UnreachableCache>>,
}

impl H2Session {
    pub fn update_bearer(&self, token: String) {
        if let Ok(mut slot) = self.bearer.lock() {
            *slot = token;
        }
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    pub fn is_latched(&self) -> bool {
        self.latched.load(Ordering::Relaxed)
    }

    pub fn clear_latch(&self) {
        self.latched.store(false, Ordering::Relaxed);
        if let Ok(mut health) = self.health.lock() {
            health.reset();
        }
    }

    pub fn mark_dead(&self) {
        self.alive.store(false, Ordering::Relaxed);
    }

    fn record_failure(&self, authority: &str, status: Option<u16>, silent: bool) {
        if let Ok(mut cache) = self.unreachable.lock() {
            cache.record_refusal(authority, status, now_unix());
        }
        let verdict = self
            .health
            .lock()
            .map(|mut h| h.record_failure(authority, status, silent))
            .unwrap_or(HealthVerdict::TargetOnly);
        match verdict {
            HealthVerdict::SessionUnauthenticated => {
                self.latched.store(true, Ordering::Relaxed);
            }
            HealthVerdict::SessionUnhealthy => {
                // 10 distinct silent targets: session is dead in
                // practice. Stop claiming Connected; the user (or
                // the redial watchdog) reconnects.
                self.alive.store(false, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Open one CONNECT stream to `authority` (host:port). The
    /// caller sends the SOCKS reply from this result, then pumps.
    pub async fn open_flow(&self, authority: &str) -> Result<OpenFlow, FlowError> {
        if !self.is_alive() {
            return Err(FlowError {
                status: None,
                message: "foxy h2 session is dead; reconnect required".to_string(),
            });
        }
        if self
            .unreachable
            .lock()
            .map(|c| c.is_blocked(authority, now_unix()))
            .unwrap_or(false)
        {
            return Err(FlowError {
                status: Some(503),
                message: format!("{authority} recently refused by edge (cached)"),
            });
        }
        let permit = tokio::time::timeout(
            Duration::from_secs(15),
            self.semaphore.clone().acquire_owned(),
        )
        .await
        .map_err(|_| FlowError {
            status: None,
            message: "foxy multiplex slots busy".to_string(),
        })?
        .map_err(|e| FlowError {
            status: None,
            message: format!("foxy semaphore: {e}"),
        })?;
        let bearer = self
            .bearer
            .lock()
            .map(|b| b.clone())
            .unwrap_or_default();
        let request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(
                http::Uri::builder()
                    .authority(authority)
                    .build()
                    .map_err(|e| FlowError {
                        status: None,
                        message: format!("connect authority: {e}"),
                    })?,
            )
            .header("proxy-authorization", format!("Bearer {bearer}"))
            .body(())
            .map_err(|e| FlowError {
                status: None,
                message: format!("connect request: {e}"),
            })?;
        let mut send = tokio::time::timeout(
            Duration::from_secs(H2_CONNECT_TIMEOUT_SECS),
            self.send.clone().ready(),
        )
        .await
        .map_err(|_| {
            self.record_failure(authority, None, true);
            FlowError {
                status: None,
                message: "h2 session ready timeout".to_string(),
            }
        })?
        .map_err(|e| {
            self.record_failure(authority, None, true);
            FlowError {
                status: None,
                message: format!("h2 session not ready: {e}"),
            }
        })?;
        let (response, send_stream) = send.send_request(request, false).map_err(|e| {
            self.record_failure(authority, None, true);
            FlowError {
                status: None,
                message: format!("h2 CONNECT send: {e}"),
            }
        })?;
        let response = tokio::time::timeout(
            Duration::from_secs(H2_CONNECT_TIMEOUT_SECS),
            response,
        )
        .await
        .map_err(|_| {
            self.record_failure(authority, None, true);
            FlowError {
                status: None,
                message: "h2 CONNECT response timeout".to_string(),
            }
        })?
        .map_err(|e| {
            self.record_failure(authority, None, true);
            FlowError {
                status: None,
                message: format!("h2 CONNECT response: {e}"),
            }
        })?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            self.record_failure(authority, Some(status), false);
            return Err(FlowError {
                status: Some(status),
                message: format!("edge refused CONNECT to {authority}: HTTP {status}"),
            });
        }
        if let Ok(mut health) = self.health.lock() {
            health.record_success();
        }
        if let Ok(mut cache) = self.unreachable.lock() {
            cache.record_success(authority);
        }
        Ok(OpenFlow {
            send_stream,
            recv_stream: response.into_body(),
            _permit: permit,
        })
    }

    /// Pump bytes between an opened flow and the local SOCKS
    /// client. Client half-close (EOF) ends only the upload side;
    /// the download side runs until the edge closes it.
    pub async fn pump_opened(
        &self,
        flow: OpenFlow,
        mut client: TcpStream,
    ) -> Result<(), String> {
        let OpenFlow {
            mut send_stream,
            mut recv_stream,
            _permit,
        } = flow;
        let (mut client_read, mut client_write) = client.split();
        let up = async {
            use tokio::io::AsyncReadExt;
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let n = client_read
                    .read(&mut buf)
                    .await
                    .map_err(|e| e.to_string())?;
                if n == 0 {
                    let _ = send_stream.send_data(Bytes::new(), true);
                    return Ok::<(), String>(());
                }
                // Send in flow-control-sized slices; partial
                // capacity is progress, not a reason to spin.
                let mut offset = 0;
                while offset < n {
                    send_stream.reserve_capacity(n - offset);
                    let cap = loop {
                        match std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await {
                            Some(Ok(cap)) if cap > 0 => break cap,
                            Some(Ok(_)) => tokio::task::yield_now().await,
                            Some(Err(e)) => {
                                return Err(format!("h2 send capacity: {e}"));
                            }
                            None => return Err("h2 stream closed for sending".to_string()),
                        }
                    };
                    let take = cap.min(n - offset);
                    send_stream
                        .send_data(Bytes::copy_from_slice(&buf[offset..offset + take]), false)
                        .map_err(|e| format!("h2 send data: {e}"))?;
                    offset += take;
                }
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
        tokio::pin!(up);
        tokio::pin!(down);
        loop {
            tokio::select! {
                biased;
                r = &mut down => return r,
                r = &mut up => {
                    match r {
                        // Upload done (half-close): keep downloading.
                        Ok(()) => return down.await,
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }
}


impl H2Session {
    /// One DNS-over-TCP exchange on an opened CONNECT flow to a
    /// resolver :53 (length-prefixed query/answer). Used by the
    /// SOCKS front's UDP ASSOCIATE: Guardian CONNECT is TCP-only,
    /// so DNS UDP is carried this way and non-DNS UDP is dropped
    /// counted, never sent direct.
    pub async fn exchange_dns(
        &self,
        flow: OpenFlow,
        query: &[u8],
    ) -> Result<Vec<u8>, String> {
        if query.is_empty() || query.len() > u16::MAX as usize {
            return Err("bad DNS query length".to_string());
        }
        let OpenFlow {
            mut send_stream,
            mut recv_stream,
            _permit,
        } = flow;
        let mut framed = Vec::with_capacity(query.len() + 2);
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(query);
        send_stream.reserve_capacity(framed.len());
        let cap = match std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await {
            Some(Ok(cap)) => cap,
            _ => return Err("h2 stream closed for DNS query".to_string()),
        };
        if cap < framed.len() {
            return Err("h2 flow-control window too small for DNS query".to_string());
        }
        send_stream
            .send_data(Bytes::from(framed), true)
            .map_err(|e| format!("h2 DNS send: {e}"))?;
        let read = async {
            let mut buf: Vec<u8> = Vec::new();
            while buf.len() < 2
                || buf.len() < 2 + u16::from_be_bytes([buf[0], buf[1]]) as usize
            {
                match recv_stream.data().await {
                    Some(Ok(chunk)) => {
                        let len = chunk.len();
                        buf.extend_from_slice(&chunk);
                        let _ = recv_stream.flow_control().release_capacity(len);
                        if buf.len() > 65537 {
                            return Err("DNS answer too large".to_string());
                        }
                    }
                    Some(Err(e)) => return Err(format!("h2 DNS recv: {e}")),
                    None => return Err("h2 DNS stream ended early".to_string()),
                }
            }
            let answer_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            if answer_len == 0 {
                return Err("empty DNS answer".to_string());
            }
            Ok(buf[2..2 + answer_len].to_vec())
        };
        tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .map_err(|_| "DNS-over-TCP answer timeout".to_string())?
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
    let (send, mut connection) = h2::client::Builder::new()
        .initial_window_size(H2_INITIAL_WINDOW)
        .initial_connection_window_size(H2_INITIAL_WINDOW)
        .max_frame_size(H2_MAX_FRAME)
        .handshake(tls)
        .await
        .map_err(|e| format!("h2 handshake: {e}"))?;
    let alive = Arc::new(AtomicBool::new(true));
    let alive_task = alive.clone();
    let mut ping_pong = connection.ping_pong();
    tokio::spawn(async move {
        // Drive the connection; PING after each silence window and
        // give up (dropping the connection) if unanswered. GOAWAY /
        // socket death ends `connection` and flips `alive`.
        loop {
            tokio::select! {
                _ = &mut connection => break,
                _ = tokio::time::sleep(Duration::from_secs(KEEPALIVE_SILENCE_SECS)) => {
                    match ping_pong.as_mut() {
                        Some(pp) => {
                            let ping = tokio::time::timeout(
                                Duration::from_secs(KEEPALIVE_ANSWER_SECS),
                                pp.ping(h2::Ping::opaque()),
                            );
                            tokio::pin!(ping);
                            tokio::select! {
                                _ = &mut connection => break,
                                r = &mut ping => {
                                    if !matches!(r, Ok(Ok(_))) {
                                        break;
                                    }
                                }
                            }
                        }
                        None => continue,
                    }
                }
            }
        }
        alive_task.store(false, Ordering::Relaxed);
    });
    Ok(H2Session {
        send,
        bearer: Arc::new(Mutex::new(bearer)),
        semaphore: Arc::new(tokio::sync::Semaphore::new(
            multiplex_streams.clamp(1, 64) as usize,
        )),
        alive,
        latched: Arc::new(AtomicBool::new(false)),
        health: Arc::new(Mutex::new(HealthTracker::new())),
        unreachable: Arc::new(Mutex::new(UnreachableCache::new())),
    })
}

#[cfg(test)]
mod fragment_tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::task::Wake;

    struct NoopWaker;
    impl Wake for NoopWaker {
        fn wake(self: Arc<Self>) {}
    }

    fn cx() -> Context<'static> {
        // Leak is fine in tests; gives a 'static waker.
        let waker = std::task::Waker::from(Arc::new(NoopWaker));
        Context::from_waker(Box::leak(Box::new(waker)))
    }

    /// Writer that accepts at most `cap` bytes per poll and
    /// returns Pending every other poll, recording write sizes.
    struct LimitedWriter {
        cap: usize,
        pending_next: bool,
        sink: Rc<RefCell<Vec<u8>>>,
        sizes: Rc<RefCell<Vec<usize>>>,
    }

    impl AsyncWrite for LimitedWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.pending_next {
                self.pending_next = false;
                return Poll::Pending;
            }
            self.pending_next = true;
            let n = self.cap.min(buf.len());
            self.sink.borrow_mut().extend_from_slice(&buf[..n]);
            self.sizes.borrow_mut().push(n);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn client_hello_record() -> Vec<u8> {
        // Minimal record header + handshake byte; splitter only
        // needs type/version/length for FIRST_BYTE mode.
        let mut record = vec![0x16, 0x03, 0x01, 0x00, 0x08, 0x01];
        record.extend_from_slice(&[0xAB; 7]);
        record
    }

    #[test]
    fn fragment_writer_orders_and_never_duplicates() {
        let sink = Rc::new(RefCell::new(Vec::new()));
        let sizes = Rc::new(RefCell::new(Vec::new()));
        let inner = LimitedWriter {
            cap: 3,
            pending_next: false,
            sink: sink.clone(),
            sizes: sizes.clone(),
        };
        let mut writer = FragmentWriter::new(inner, TlsSplitMode::FirstByte);
        let record = client_hello_record();
        let mut cx = cx();
        // Record arrives in two writes; second write also carries
        // trailing bytes. Each write must be fully accepted once.
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, &record[..6]),
            Poll::Ready(Ok(6))
        ));
        let mut second = record[6..].to_vec();
        second.extend_from_slice(b"tail");
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, &second),
            Poll::Ready(Ok(n)) if n == second.len()
        ));
        // A later write while segments are still draining must not
        // overtake them.
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"later"),
            Poll::Ready(Ok(5))
        ));
        loop {
            match Pin::new(&mut writer).poll_flush(&mut cx) {
                Poll::Ready(Ok(())) => break,
                Poll::Pending => continue,
                Poll::Ready(Err(e)) => panic!("flush: {e}"),
            }
        }
        let mut expected = record.clone();
        expected.extend_from_slice(b"taillater");
        assert_eq!(*sink.borrow(), expected);
        // First segment on the wire is the single first byte.
        assert_eq!(sizes.borrow().first(), Some(&1));
    }

    #[test]
    fn fragment_writer_off_is_passthrough() {
        let sink = Rc::new(RefCell::new(Vec::new()));
        let sizes = Rc::new(RefCell::new(Vec::new()));
        let inner = LimitedWriter {
            cap: 64,
            pending_next: false,
            sink: sink.clone(),
            sizes,
        };
        let mut writer = FragmentWriter::new(inner, TlsSplitMode::Off);
        let mut cx = cx();
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"hello"),
            Poll::Ready(Ok(5))
        ));
        assert_eq!(*sink.borrow(), b"hello");
    }
}
