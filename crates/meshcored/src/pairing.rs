//! Pairing and `channels.join` approval without a GUI (DESIGN 7).
//!
//! Same limits as the dialogs in meshcore-open: one open request per key, three waiting overall,
//! a key may ask again 30 s after its previous request (per channel for joins), four requests per
//! minute. A request lives for the dialog timeout (2 minutes) or until the client disconnects
//! (the `ask` future is dropped). The operator answers with `meshcored pair approve|deny`.

use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReqKind {
    Pair,
    Join(String),
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub allow: bool,
    pub permissions: Vec<String>,
}

impl Decision {
    pub fn deny() -> Self {
        Decision { allow: false, permissions: vec![] }
    }
}

#[derive(Debug, Clone)]
pub struct BrokerCfg {
    pub max_pending: usize,
    pub key_interval: Duration,
    pub per_minute: usize,
    pub timeout: Duration,
    pub notify_command: Option<String>,
}

struct Pending {
    kind: ReqKind,
    public_key: String,
    name: String,
    version: String,
    fingerprint: String,
    since: Instant,
    reply: Option<oneshot::Sender<Decision>>,
}

#[derive(Default)]
struct St {
    next_id: u64,
    pending: HashMap<u64, Pending>,
    last_by_key: HashMap<String, Instant>,
    recent: VecDeque<Instant>,
}

pub struct Broker {
    cfg: BrokerCfg,
    st: Mutex<St>,
}

fn interval_key(public_key: &str, kind: &ReqKind) -> String {
    match kind {
        ReqKind::Pair => public_key.to_string(),
        ReqKind::Join(ch) => format!("{public_key} {ch}"),
    }
}

/// Removes the request when the asker goes away (timeout, answer, or dropped future).
struct Guard<'a> {
    broker: &'a Broker,
    id: u64,
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.broker.st.lock().unwrap().pending.remove(&self.id);
    }
}

impl Broker {
    pub fn new(cfg: BrokerCfg) -> Self {
        Broker { cfg, st: Mutex::new(St::default()) }
    }

    pub fn pending_count(&self) -> usize {
        self.st.lock().unwrap().pending.len()
    }

    /// Why this key may not ask now (`pairing_pending` or `rate_limited`), or `None`.
    pub fn refusal(&self, public_key: &str, kind: &ReqKind) -> Option<&'static str> {
        let mut st = self.st.lock().unwrap();
        if st.pending.values().any(|p| p.public_key == public_key) {
            return Some("pairing_pending");
        }
        let now = Instant::now();
        while st.recent.front().is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60)) {
            st.recent.pop_front();
        }
        let last = st.last_by_key.get(&interval_key(public_key, kind));
        if st.pending.len() >= self.cfg.max_pending
            || st.recent.len() >= self.cfg.per_minute
            || last.is_some_and(|t| now.duration_since(*t) < self.cfg.key_interval)
        {
            return Some("rate_limited");
        }
        None
    }

    /// Registers the request and waits for the operator; denies on timeout. Call `refusal` first.
    /// Dropping the future withdraws the request.
    pub async fn ask(&self, kind: ReqKind, name: &str, version: &str, public_key: &str, fingerprint: &str) -> Decision {
        let (tx, rx) = oneshot::channel();
        let id = {
            let mut st = self.st.lock().unwrap();
            st.next_id += 1;
            let id = st.next_id;
            let now = Instant::now();
            st.last_by_key.insert(interval_key(public_key, &kind), now);
            st.recent.push_back(now);
            st.pending.insert(
                id,
                Pending {
                    kind: kind.clone(),
                    public_key: public_key.into(),
                    name: name.into(),
                    version: version.into(),
                    fingerprint: fingerprint.into(),
                    since: now,
                    reply: Some(tx),
                },
            );
            id
        };
        let _guard = Guard { broker: self, id };
        self.notify(&kind, name, fingerprint);
        match tokio::time::timeout(self.cfg.timeout, rx).await {
            Ok(Ok(d)) => d,
            _ => Decision::deny(),
        }
    }

    fn notify(&self, kind: &ReqKind, name: &str, fingerprint: &str) {
        let Some(cmd) = self.cfg.notify_command.clone() else { return };
        let (what, channel) = match kind {
            ReqKind::Pair => ("pair", String::new()),
            ReqKind::Join(c) => ("join", c.clone()),
        };
        let name = name.to_string();
        let fingerprint = fingerprint.to_string();
        tokio::spawn(async move {
            // The client-supplied name only travels in the environment, never through the shell parser.
            let r = tokio::process::Command::new("sh")
                .arg("-c")
                .arg(&cmd)
                .env("MESHCORED_REQUEST", what)
                .env("MESHCORED_CLIENT_NAME", name)
                .env("MESHCORED_FINGERPRINT", fingerprint)
                .env("MESHCORED_CHANNEL", channel)
                .stdin(std::process::Stdio::null())
                .status()
                .await;
            if let Err(e) = r {
                tracing::warn!("notify_command failed to start: {e}");
            }
        });
    }

    pub fn list(&self) -> Vec<Value> {
        let st = self.st.lock().unwrap();
        let mut v: Vec<_> = st.pending.iter().collect();
        v.sort_by_key(|(id, _)| **id);
        v.into_iter()
            .map(|(_, p)| {
                let (kind, channel) = match &p.kind {
                    ReqKind::Pair => ("pair", Value::Null),
                    ReqKind::Join(c) => ("join", json!(c)),
                };
                json!({"kind":kind,"channel":channel,"name":p.name,"version":p.version,
                       "fingerprint":p.fingerprint,"ageSecs":p.since.elapsed().as_secs()})
            })
            .collect()
    }

    /// Answers a waiting request. The fingerprint must match a request that is waiting right now.
    pub fn resolve(&self, fingerprint: &str, join: bool, channel: Option<&str>, decision: Decision) -> Result<(), String> {
        let want = localapi::crypto::normalize_fingerprint(fingerprint);
        let mut st = self.st.lock().unwrap();
        let id = st
            .pending
            .iter()
            .filter(|(_, p)| localapi::crypto::normalize_fingerprint(&p.fingerprint) == want)
            .filter(|(_, p)| match (&p.kind, join) {
                (ReqKind::Pair, false) => true,
                (ReqKind::Join(c), true) => channel.is_none_or(|w| w == c),
                _ => false,
            })
            .map(|(id, _)| *id)
            .min();
        let Some(id) = id else {
            return Err(format!("no waiting {} request with fingerprint {fingerprint}", if join { "join" } else { "pairing" }));
        };
        let p = st.pending.get_mut(&id).unwrap();
        match p.reply.take() {
            Some(tx) => {
                let _ = tx.send(decision);
                Ok(())
            }
            None => Err("request already answered".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn broker(timeout_ms: u64) -> Arc<Broker> {
        Arc::new(Broker::new(BrokerCfg {
            max_pending: 3,
            key_interval: Duration::from_secs(30),
            per_minute: 4,
            timeout: Duration::from_millis(timeout_ms),
            notify_command: None,
        }))
    }

    #[tokio::test]
    async fn approve_resolves_and_limits_apply() {
        let b = broker(2000);
        assert!(b.refusal("k1", &ReqKind::Pair).is_none());
        let b2 = b.clone();
        let h = tokio::spawn(async move { b2.ask(ReqKind::Pair, "n", "1", "k1", "AB12 CD34 5678 9ABC").await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(b.refusal("k1", &ReqKind::Pair), Some("pairing_pending"));
        assert!(b.resolve("ab12cd3456789abd", false, None, Decision::deny()).is_err());
        assert!(b.resolve("ab12 cd34 5678 9abc", true, None, Decision::deny()).is_err(), "wrong kind");
        b.resolve("ab12 cd34 5678 9abc", false, None, Decision { allow: true, permissions: vec!["raw".into()] }).unwrap();
        let d = h.await.unwrap();
        assert!(d.allow && d.permissions == ["raw"]);
        assert_eq!(b.pending_count(), 0);
        assert_eq!(b.refusal("k1", &ReqKind::Pair), Some("rate_limited"), "30 s per key");
        assert!(b.refusal("k1", &ReqKind::Join("#a".into())).is_none(), "joins are per channel");
    }

    #[tokio::test]
    async fn times_out_and_withdraws_on_drop() {
        let b = broker(50);
        assert!(!b.ask(ReqKind::Pair, "n", "", "k", "F").await.allow);
        assert_eq!(b.pending_count(), 0);
        let b = broker(5000);
        let fut = b.ask(ReqKind::Pair, "n", "", "k2", "G");
        let _ = tokio::time::timeout(Duration::from_millis(20), fut).await;
        assert_eq!(b.pending_count(), 0, "dropped future withdraws");
    }

    #[tokio::test]
    async fn three_waiting_and_four_per_minute() {
        let b = broker(5000);
        for i in 0..3 {
            let b2 = b.clone();
            tokio::spawn(async move { b2.ask(ReqKind::Pair, "n", "", &format!("k{i}"), &format!("F{i}")).await });
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(b.refusal("k9", &ReqKind::Pair), Some("rate_limited"));
    }
}
