//! Read-only HTTP status on loopback, for launchd health checks and monitoring (user requirement;
//! DESIGN 9.4 first left it out because of DNS rebinding).
//!
//! Defences: bind 127.0.0.1 only; the `Host` header must name this exact address and port, which a
//! rebound DNS name never does; any request with an `Origin` header is refused (browsers always send
//! one on cross-site fetches); only `GET`; and the body holds no key, channel name or client name.

use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::hub::Hub;

const MAX_REQUEST: usize = 8 * 1024;

pub async fn serve(hub: Arc<Hub>, listener: TcpListener) {
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    loop {
        let s = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                // EMFILE and friends persist; do not spin (F19).
                tracing::warn!("status endpoint: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let hub = hub.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(5), handle(hub, s, port)).await;
        });
    }
}

/// The public part of `status`: enough for "is it healthy", nothing that identifies the node.
pub fn public_status(full: &Value) -> Value {
    json!({
        "state": full["state"],
        "version": full["version"],
        "build": full["build"],
        "schema": full["schema"],
        "mode": full["mode"],
        "connected": full["connected"],
        "uptimeSecs": full["uptimeSecs"],
        "connections": full["connections"],
        "counters": full["counters"],
        "airtime": full["airtime"],
        "warnings": full["warnings"],
        "radio": full["radio"].as_object().map(|r| {
            let keep = ["link", "wedges", "reopens", "hardResets", "reboots", "lastEscalation", "lastEscalationAt", "lastHeartbeatOkAt", "portWedged", "wedgedSince", "lateReplies", "unansweredHeartbeats"];
            Value::Object(r.iter().filter(|(k, _)| keep.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect())
        }),
    })
}

/// Decides the answer from the raw request head: `(status, reason, body)`.
pub fn route(head: &str, port: u16, hub: &Hub) -> (u16, &'static str, String) {
    let mut lines = head.split("\r\n");
    let req = lines.next().unwrap_or_default();
    let mut parts = req.split(' ');
    let (method, target, version) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if !version.starts_with("HTTP/1.") {
        return (400, "Bad Request", json!({"error": "bad request"}).to_string());
    }
    let mut host = None;
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        match k.trim().to_ascii_lowercase().as_str() {
            "host" => host = Some(v.trim().to_ascii_lowercase()),
            "origin" => return (403, "Forbidden", json!({"error": "browser requests are refused"}).to_string()),
            _ => {}
        }
    }
    let ok_host = host.is_some_and(|h| h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}") || h == format!("[::1]:{port}"));
    if !ok_host {
        return (403, "Forbidden", json!({"error": "unexpected Host header"}).to_string());
    }
    if method != "GET" {
        return (405, "Method Not Allowed", json!({"error": "GET only"}).to_string());
    }
    let status = public_status(&hub.status_json());
    match target.split('?').next().unwrap_or("") {
        "/status" => (200, "OK", status.to_string()),
        "/healthz" => {
            if status["state"] == "ready" {
                (200, "OK", json!({"ok": true}).to_string())
            } else {
                (503, "Service Unavailable", json!({"ok": false, "state": status["state"]}).to_string())
            }
        }
        _ => (404, "Not Found", json!({"error": "not found"}).to_string()),
    }
}

async fn handle(hub: Arc<Hub>, mut s: TcpStream, port: u16) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > MAX_REQUEST {
            return s.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await;
        }
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let (code, reason, body) = route(&head, port, &hub);
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(resp.as_bytes()).await?;
    s.shutdown().await
}
