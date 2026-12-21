//! WebSocket server for Local API v1 (`ws://127.0.0.1:8787/api/v1`).
//!
//! Upgrade checks: wrong path -> 404, any `Origin` header -> 403, too many unpaired connections
//! -> 503. After the upgrade: hello -> challenge -> pair (10 s), operator approval for new keys,
//! then the request loop. Text frames only, 16 KiB per message, output queue metered in bytes.

use base64::Engine;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use localapi::{close, ApiError};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::{http, Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

use crate::hub::{bare_error, err_msg, ok_msg, Handled, Hub, Out, Outbox, PendingSlot};
use crate::pairing::{Decision, ReqKind};

type Sink = SplitSink<WebSocketStream<TcpStream>, Message>;
type Stream = futures_util::stream::SplitStream<WebSocketStream<TcpStream>>;

pub async fn serve(hub: Arc<Hub>, listener: TcpListener) {
    let mut stop = hub.shutdown_signal();
    loop {
        tokio::select! {
            _ = stop.recv() => break,
            r = listener.accept() => match r {
                Ok((s, _)) => { tokio::spawn(handle_tcp(hub.clone(), s)); }
                Err(e) => {
                    hub.note_error(format!("accept: {e}"));
                    tracing::warn!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// `127.0.0.1`, `localhost` or `[::1]`, with or without a port.
pub fn is_loopback_host(h: &str) -> bool {
    let h = h.trim().to_ascii_lowercase();
    let name = if let Some(rest) = h.strip_prefix('[') {
        match rest.split_once(']') {
            Some((inner, port)) if port.is_empty() || port.strip_prefix(':').is_some_and(is_port) => return inner == "::1",
            _ => return false,
        }
    } else {
        match h.split_once(':') {
            Some((name, port)) if is_port(port) => name.to_string(),
            Some(_) => return false,
            None => h,
        }
    };
    name == "127.0.0.1" || name == "localhost"
}

fn is_port(p: &str) -> bool {
    !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit())
}

/// A client name or version fit for a log line and the operator's prompt (F20).
fn clean_identity(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

fn refuse(status: u16, msg: &str) -> ErrorResponse {
    http::Response::builder().status(status).body(Some(msg.to_string())).unwrap()
}

/// Largest request head looked at before the upgrade; a longer one is left to tungstenite.
const MAX_HEAD: usize = 8 * 1024;

/// Peeks at the HTTP request head without consuming it. `Some(false)` when the head is complete
/// and has no `Upgrade: websocket` header; `None` when unsure (the upgrade then decides).
async fn plain_http_request(stream: &TcpStream, wait: Duration) -> Option<bool> {
    let deadline = Instant::now() + wait;
    let mut buf = vec![0u8; MAX_HEAD];
    let mut seen = 0;
    loop {
        let n = tokio::time::timeout_at(deadline, stream.peek(&mut buf)).await.ok()?.ok()?;
        if n == 0 {
            return None;
        }
        let head = &buf[..n];
        if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let text = String::from_utf8_lossy(&head[..end]).to_ascii_lowercase();
            let upgrade = text.lines().skip(1).any(|l| {
                l.split_once(':').is_some_and(|(k, v)| k.trim() == "upgrade" && v.contains("websocket"))
            });
            return Some(!upgrade);
        }
        if n >= MAX_HEAD {
            return None;
        }
        if n == seen {
            // Peek returns the same bytes until more arrive.
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        seen = n;
    }
}

#[allow(clippy::result_large_err)]
async fn handle_tcp(hub: Arc<Hub>, mut stream: TcpStream) {
    // SPEC 3.2: a request that is not a WebSocket upgrade gets 426 (tungstenite would just drop it).
    if plain_http_request(&stream, Duration::from_millis(hub.limits().hello_timeout_ms)).await == Some(true) {
        use tokio::io::AsyncWriteExt;
        let body = "Upgrade Required";
        let resp = format!(
            "HTTP/1.1 426 Upgrade Required\r\nUpgrade: websocket\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
        return;
    }
    let slot_cell: Arc<Mutex<Option<PendingSlot>>> = Arc::new(Mutex::new(None));
    let cb = {
        let hub = hub.clone();
        let cell = slot_cell.clone();
        move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
            if req.uri().path() != localapi::PATH {
                return Err(refuse(404, "Not found"));
            }
            // Native clients send no Origin; browsers always do, so a web page cannot reach the radio.
            if req.headers().contains_key("origin") {
                return Err(refuse(403, "Browsers are not allowed"));
            }
            // DNS rebinding and proxies: only a loopback name may reach the radio (F21).
            if !req.headers().get("host").and_then(|h| h.to_str().ok()).is_some_and(is_loopback_host) {
                return Err(refuse(403, "Unexpected Host header"));
            }
            match hub.reserve_pending() {
                Some(slot) => {
                    *cell.lock().unwrap() = Some(slot);
                    Ok(resp)
                }
                None => Err(refuse(503, "Too many clients")),
            }
        }
    };
    let max = hub.limits().max_message_bytes;
    let cfg = WebSocketConfig {
        max_message_size: Some(max),
        max_frame_size: Some(max),
        ..Default::default()
    };
    let ws = match tokio_tungstenite::accept_hdr_async_with_config(stream, cb, Some(cfg)).await {
        Ok(ws) => ws,
        Err(e) => {
            tracing::debug!("upgrade refused: {e}");
            return;
        }
    };
    let slot = slot_cell.lock().unwrap().take();
    connection(hub, ws, slot).await;
}

enum Msg {
    Text(String),
    Closed,
    TimedOut,
}

struct Conn {
    hub: Arc<Hub>,
    stream: Stream,
    outbox: Outbox,
    writer_done: Arc<Notify>,
    /// Close code the client sent, if it closed first.
    peer_close: Option<u16>,
}

async fn connection(hub: Arc<Hub>, ws: WebSocketStream<TcpStream>, slot: Option<PendingSlot>) {
    let (sink, stream) = ws.split();
    let (outbox, out_rx, kill) = Outbox::new(hub.limits().max_queued_bytes);
    let writer_done = Arc::new(Notify::new());
    let writer = tokio::spawn(writer_task(sink, out_rx, kill, outbox.queued_counter(), writer_done.clone(), hub.clone()));
    let mut conn = Conn { hub: hub.clone(), stream, outbox: outbox.clone(), writer_done, peer_close: None };
    let registered = conn.run(slot).await;
    outbox.close(1000, "bye");
    if let Some((name, since)) = registered {
        // One line per disconnect (F11): who, which close code and from which side, how long.
        let (side, code) = match (conn.peer_close, outbox.close_code()) {
            (Some(c), _) => ("client", Some(c)),
            (None, c) => ("server", c),
        };
        tracing::info!(client = %name, closed_by = side, code = ?code, duration_secs = since.elapsed().as_secs(), "client disconnected");
    }
    // Keep reading briefly so the peer can finish the close handshake instead of seeing a reset.
    let linger = async { while conn.stream.next().await.is_some() {} };
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let _ = tokio::join!(writer, linger);
    })
    .await;
}

async fn writer_task(
    mut sink: Sink,
    mut rx: mpsc::UnboundedReceiver<Out>,
    kill: Arc<Notify>,
    queued: Arc<AtomicUsize>,
    done: Arc<Notify>,
    hub: Arc<Hub>,
) {
    async fn close_frame(sink: &mut Sink, code: u16, reason: String, wait: Duration) {
        let frame = CloseFrame { code: code.into(), reason: reason.into() };
        let _ = tokio::time::timeout(wait, sink.send(Message::Close(Some(frame)))).await;
    }
    loop {
        tokio::select! {
            biased;
            _ = kill.notified() => {
                hub.metrics.slow_closed.fetch_add(1, Ordering::Relaxed);
                close_frame(&mut sink, close::SLOW_OR_BUSY, "slow consumer".into(), Duration::from_millis(500)).await;
                break;
            }
            m = rx.recv() => match m {
                Some(Out::Replay(s)) => {
                    let r = tokio::select! {
                        r = sink.send(Message::Text(s)) => r,
                        _ = kill.notified() => {
                            hub.metrics.slow_closed.fetch_add(1, Ordering::Relaxed);
                            close_frame(&mut sink, close::SLOW_OR_BUSY, "slow consumer".into(), Duration::from_millis(500)).await;
                            break;
                        }
                    };
                    if r.is_err() { break; }
                }
                Some(Out::Text(s)) => {
                    let n = s.len();
                    let r = tokio::select! {
                        r = sink.send(Message::Text(s)) => r,
                        _ = kill.notified() => {
                            hub.metrics.slow_closed.fetch_add(1, Ordering::Relaxed);
                            close_frame(&mut sink, close::SLOW_OR_BUSY, "slow consumer".into(), Duration::from_millis(500)).await;
                            break;
                        }
                    };
                    queued.fetch_sub(n, Ordering::Relaxed);
                    if r.is_err() { break; }
                }
                Some(Out::Close(code, reason)) => {
                    close_frame(&mut sink, code, reason, Duration::from_secs(1)).await;
                    break;
                }
                None => break,
            }
        }
    }
    done.notify_one();
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

impl Conn {
    async fn next_msg(&mut self, deadline: Option<Instant>) -> Msg {
        loop {
            let next = async {
                match deadline {
                    Some(d) => tokio::time::timeout_at(d, self.stream.next()).await.map_err(|_| ()),
                    None => Ok(self.stream.next().await),
                }
            };
            let item = tokio::select! {
                _ = self.writer_done.notified() => return Msg::Closed,
                r = next => r,
            };
            match item {
                Err(()) => return Msg::TimedOut,
                Ok(None) => return Msg::Closed,
                Ok(Some(Err(e))) => {
                    if matches!(e, WsError::Capacity(_)) {
                        self.outbox.close(close::TOO_BIG, "message too big");
                    }
                    return Msg::Closed;
                }
                Ok(Some(Ok(m))) => match m {
                    Message::Text(t) => return Msg::Text(t),
                    Message::Binary(_) => {
                        self.outbox.close(close::BINARY, "text frames only");
                        return Msg::Closed;
                    }
                    Message::Close(f) => {
                        self.peer_close = Some(f.map_or(1005, |f| f.code.into()));
                        return Msg::Closed;
                    }
                    _ => continue,
                },
            }
        }
    }

    fn reject(&self, code: &str, message: &str, close_code: u16, reason: &str) {
        self.outbox.send_json(&bare_error(code, message));
        self.outbox.close(close_code, reason);
    }

    /// Returns the client name and connect time once it was registered.
    async fn run(&mut self, mut slot: Option<PendingSlot>) -> Option<(String, Instant)> {
        let (conn_id, name) = self.handshake(&mut slot).await?;
        let since = Instant::now();
        drop(slot);
        let hub = self.hub.clone();
        let mut tasks: JoinSet<()> = JoinSet::new();
        loop {
            tokio::select! {
                msg = self.next_msg(None) => match msg {
                    Msg::Text(t) => self.handle_text(conn_id, &t, &mut tasks),
                    Msg::Closed | Msg::TimedOut => break,
                },
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
        // Dropping the JoinSet aborts pending work: a client that leaves withdraws its join request.
        drop(tasks);
        hub.unregister(conn_id);
        Some((name, since))
    }

    fn handle_text(&self, conn: u64, text: &str, tasks: &mut JoinSet<()>) {
        let msg: Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(_) => {
                self.outbox.send_json(&bare_error("bad_request", "invalid JSON"));
                return;
            }
        };
        let Some(obj) = msg.as_object() else {
            self.outbox.send_json(&bare_error("bad_request", "expected an object"));
            return;
        };
        let id = obj.get("id").cloned().unwrap_or(Value::Null);
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            self.outbox.send_json(&err_msg(&id, &ApiError::bad("method is required")));
            return;
        };
        let params = match obj.get("params") {
            Some(p @ Value::Object(_)) => p.clone(),
            _ => json!({}),
        };
        tracing::debug!(method, "request");
        match self.hub.handle(conn, &id, method, &params) {
            Handled::Done => {}
            Handled::Now(r) => {
                self.outbox.send_json(&response(&id, r));
            }
            Handled::Later(fut) => {
                let outbox = self.outbox.clone();
                tasks.spawn(async move {
                    let r = fut.await;
                    outbox.send_json(&response(&id, r));
                });
            }
        }
    }

    /// hello -> challenge -> pair -> (operator approval) -> registered. `None` ends the connection.
    async fn handshake(&mut self, slot: &mut Option<PendingSlot>) -> Option<(u64, String)> {
        let deadline = Instant::now() + Duration::from_millis(self.hub.limits().hello_timeout_ms);
        struct Challenge {
            name: String,
            version: String,
            public_key_b64: String,
            raw: [u8; 64],
            fingerprint: String,
            nonce: String,
        }
        let mut challenge: Option<Challenge> = None;
        let sig = loop {
            let text = match self.next_msg(Some(deadline)).await {
                Msg::Text(t) => t,
                Msg::Closed => return None,
                Msg::TimedOut => {
                    self.reject("unauthorized", "hello timeout", close::HANDSHAKE, "hello timeout");
                    return None;
                }
            };
            let Ok(Value::Object(m)) = serde_json::from_str::<Value>(&text) else {
                self.outbox.send_json(&bare_error("bad_request", "invalid JSON"));
                continue;
            };
            match (m.get("type").and_then(Value::as_str), &challenge) {
                (Some("hello"), None) => {
                    let c = m.get("client").and_then(Value::as_object);
                    let name = c.and_then(|c| c.get("name")).and_then(Value::as_str);
                    let version = c.and_then(|c| c.get("version")).and_then(Value::as_str);
                    let key = c.and_then(|c| c.get("publicKey")).and_then(Value::as_str);
                    let (Some(name), Some(version), Some(key)) = (name, version, key) else {
                        self.reject("bad_request", "bad client identity", close::REJECTED, "bad hello");
                        return None;
                    };
                    if name.trim().is_empty()
                        || name.chars().count() > 64
                        || version.chars().count() > 32
                        || !clean_identity(name)
                        || !clean_identity(version)
                    {
                        self.reject("bad_request", "bad client identity", close::REJECTED, "bad hello");
                        return None;
                    }
                    let Some(raw) = localapi::crypto::decode_public_key(key) else {
                        self.reject("bad_request", "invalid public key", close::REJECTED, "bad key");
                        return None;
                    };
                    let nonce = localapi::crypto::new_nonce();
                    let ch = Challenge {
                        name: name.trim().to_string(),
                        version: version.to_string(),
                        public_key_b64: b64().encode(raw),
                        raw,
                        fingerprint: localapi::crypto::fingerprint(&raw),
                        nonce,
                    };
                    // Same shape whether or not the key is paired.
                    self.outbox.send_json(&json!({
                        "type": "pairing.challenge", "protocol": localapi::PROTOCOL, "nonce": ch.nonce,
                        "fingerprint": ch.fingerprint, "message": format!("{}{}", localapi::PAIRING_PREFIX, ch.nonce),
                    }));
                    challenge = Some(ch);
                }
                (Some("pair"), Some(_)) => {
                    let Some(sig) = m.get("signature").and_then(Value::as_str) else {
                        self.reject("bad_request", "signature is required", close::REJECTED, "bad signature");
                        return None;
                    };
                    break sig.to_string();
                }
                _ => {
                    self.reject("unauthorized", "send hello, then pair once", close::HANDSHAKE, "hello first");
                    return None;
                }
            }
        };
        let ch = challenge.expect("pair only accepted after hello");
        let signed = format!("{}{}", localapi::PAIRING_PREFIX, ch.nonce);
        if !localapi::crypto::verify(&ch.raw, &signed, &sig) {
            self.reject("unauthorized", "bad signature", close::REJECTED, "bad signature");
            return None;
        }

        let hub = self.hub.clone();
        if hub.authorized(&ch.public_key_b64).is_none() {
            let kind = ReqKind::Pair;
            if let Some(code) = hub.broker.refusal(&ch.public_key_b64, &kind) {
                self.reject(code, "cannot ask the operator now", close::REJECTED, code);
                return None;
            }
            tracing::info!(client = %ch.name, fingerprint = %ch.fingerprint, "pairing request waiting for approval");
            let decision: Decision = {
                let ask = hub.broker.ask(kind, &ch.name, &ch.version, &ch.public_key_b64, &ch.fingerprint);
                tokio::pin!(ask);
                tokio::select! {
                    d = &mut ask => d,
                    // The client must keep the connection open; any frame now is out of order.
                    m = self.next_msg(None) => {
                        if matches!(m, Msg::Text(_)) {
                            self.reject("unauthorized", "wait for the operator", close::HANDSHAKE, "hello first");
                        }
                        return None;
                    }
                }
            };
            if !decision.allow {
                self.reject("unauthorized", "pairing denied", close::REJECTED, "pairing denied");
                return None;
            }
            hub.remember_client(&ch.name, &ch.public_key_b64, &ch.fingerprint, decision.permissions);
            tracing::info!(client = %ch.name, fingerprint = %ch.fingerprint, "client paired");
        }
        let name = ch.name.clone();
        match hub.register(self.outbox.clone(), &name, &ch.fingerprint, &ch.public_key_b64) {
            Ok(id) => {
                if let Some(s) = slot.as_mut() {
                    s.release();
                }
                tracing::info!(client = %name, fingerprint = %ch.fingerprint, "client connected");
                Some((id, name))
            }
            Err(e) => {
                self.reject(e.code, &e.message, close::SLOW_OR_BUSY, "busy");
                None
            }
        }
    }
}

fn response(id: &Value, r: Result<Value, ApiError>) -> Value {
    match r {
        Ok(v) => ok_msg(id, v),
        Err(e) => err_msg(id, &e),
    }
}
