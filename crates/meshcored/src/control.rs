//! Control socket for the CLI (DESIGN 7.4): a Unix socket in the state directory, mode 0600,
//! one JSON line in, one JSON line out. Whoever can write to it administers the daemon.

use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::hub::Hub;

/// How long the control socket waits for the request line.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

pub fn bind(path: &Path) -> anyhow::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    if path.exists() {
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            anyhow::bail!("another meshcored already listens on {}", path.display());
        }
        std::fs::remove_file(path)?;
    }
    let l = UnixListener::bind(path)
        .map_err(|e| anyhow::anyhow!("cannot create the control socket {}: {e} (set `control_socket` in the config to a shorter path)", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

pub async fn serve(hub: Arc<Hub>, listener: UnixListener) {
    loop {
        let s = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                // A persistent error (EMFILE) must not spin a core (F19).
                tracing::warn!("control socket: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let hub = hub.clone();
        tokio::spawn(async move {
            let _ = handle(hub, s).await;
        });
    }
}

async fn handle(hub: Arc<Hub>, s: UnixStream) -> std::io::Result<()> {
    let (r, mut w) = s.into_split();
    let mut line = String::new();
    // A peer that connects and never sends a line must not hold a task forever (F19).
    match tokio::time::timeout(READ_TIMEOUT, BufReader::new(r.take(64 * 1024)).read_line(&mut line)).await {
        Ok(r) => {
            r?;
        }
        Err(_) => return Ok(()),
    }
    let reply = match serde_json::from_str::<Value>(&line) {
        Ok(req) => match dispatch(&hub, &req).await {
            Ok(v) => json!({"ok": true, "result": v}),
            Err(e) => json!({"ok": false, "error": e}),
        },
        Err(_) => json!({"ok": false, "error": "invalid request"}),
    };
    w.write_all(format!("{reply}\n").as_bytes()).await
}

async fn dispatch(hub: &Hub, req: &Value) -> Result<Value, String> {
    let cmd = req["cmd"].as_str().unwrap_or_default();
    let fp = || req["fingerprint"].as_str().ok_or_else(|| "fingerprint required".to_string());
    match cmd {
        "status" => Ok(hub.status_json()),
        "pair.list" | "join.list" => {
            let want = if cmd == "pair.list" { "pair" } else { "join" };
            Ok(Value::Array(hub.broker.list().into_iter().filter(|r| r["kind"] == want).collect()))
        }
        "pair.approve" | "pair.deny" => {
            let perms = req["allow"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default();
            hub.resolve_pairing(fp()?, cmd == "pair.approve", perms)?;
            Ok(json!({}))
        }
        "join.approve" | "join.deny" => {
            hub.resolve_join(fp()?, req["channel"].as_str(), cmd == "join.approve")?;
            Ok(json!({}))
        }
        "radio.accept" => hub.accept_radio().await,
        "radio.manualAdd" => {
            let set = match req["set"].as_str() {
                None => None,
                Some("on") => Some(true),
                Some("off") => Some(false),
                Some(_) => return Err("set must be \"on\" or \"off\"".into()),
            };
            hub.contact_add_policy(set).await
        }
        "clients.list" => Ok(hub.clients_json()),
        "clients.revoke" => Ok(json!({"closed": hub.revoke(fp()?)?})),
        _ => Err(format!("unknown command: {cmd}")),
    }
}

/// Client side, used by the CLI.
pub async fn call(path: &Path, req: Value) -> anyhow::Result<Value> {
    let mut s = UnixStream::connect(path)
        .await
        .map_err(|e| anyhow::anyhow!("cannot reach the daemon at {} ({e}); is `meshcored run` running?", path.display()))?;
    s.write_all(format!("{req}\n").as_bytes()).await?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).await?;
    let v: Value = serde_json::from_str(&line)?;
    if v["ok"] == true {
        Ok(v["result"].clone())
    } else {
        anyhow::bail!("{}", v["error"].as_str().unwrap_or("request failed"))
    }
}
