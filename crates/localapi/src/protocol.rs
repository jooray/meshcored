//! Constants and validators of the MeshCore Local API, protocol 1
//! (specification: <https://github.com/jooray/meshcore-local-api>, `SPEC.md`).

use chrono::{DateTime, SecondsFormat, TimeZone, Utc};
use serde_json::{json, Value};

pub const PROTOCOL: u32 = 1;
pub const PATH: &str = "/api/v1";
pub const DEFAULT_PORT: u16 = 8787;
/// The signed pairing string is this prefix plus the nonce (SPEC 5.4). Only this form is accepted.
pub const PAIRING_PREFIX: &str = "meshcore-local-api-pair-v1:";
pub const MAX_PAYLOAD_BYTES: usize = 163;
pub const MAX_TEXT_CHARS: usize = 2000;

/// The four original event types (what `events` omitted means).
pub const BASE_EVENT_TYPES: [&str; 4] = ["channel.text", "channel.data", "direct.text", "advert"];
/// Registered extension events that no driver produces (answered `unsupported`): `send.result`
/// is reserved for `tx_result` (SPEC 8.13). `radio.stats` is a method, not an event type.
pub const FUTURE_EVENT_TYPES: [&str; 1] = ["send.result"];
/// `packet.raw` (DESIGN 5.7): needs the `raw_rx` capability and the `raw` permission.
pub const RAW_EVENT_TYPE: &str = "packet.raw";

pub mod close {
    pub const GOING_AWAY: u16 = 1001;
    pub const BINARY: u16 = 1003;
    pub const TOO_BIG: u16 = 1009;
    pub const HANDSHAKE: u16 = 4001;
    pub const REJECTED: u16 = 4003;
    pub const SLOW_OR_BUSY: u16 = 4013;
}

/// An API error code plus message; `Display` is the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub code: &'static str,
    pub message: String,
    /// `radio_error` only: the command reached the radio but was not confirmed, so it may have
    /// been transmitted (audit F1). Sent as `"maybeSent": true` in the error object.
    pub maybe_sent: bool,
}

impl ApiError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        ApiError { code, message: message.into(), maybe_sent: false }
    }
    /// Marks the error as "may have been transmitted" (audit F1).
    pub fn maybe_sent(mut self) -> Self {
        self.maybe_sent = true;
        self
    }
    pub fn bad(message: impl Into<String>) -> Self {
        Self::new("bad_request", message)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_clients: usize,
    pub max_pending_clients: usize,
    pub max_message_bytes: usize,
    pub max_queued_bytes: usize,
    pub max_subscriptions: usize,
    pub max_filter_entries: usize,
    pub sends_per_minute: usize,
    pub min_send_gap_ms: u64,
    /// A `channel.sendData` payload of at most this many bytes may follow the previous send
    /// closer than `min_send_gap_ms` (an ACK right after a command). `None`: no exemption.
    pub min_send_gap_exempt_bytes: Option<usize>,
    pub hello_timeout_ms: u64,
    /// Sends waiting in the tx scheduler per client.
    pub max_pending_sends: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_clients: 4,
            max_pending_clients: 2,
            max_message_bytes: 16 * 1024,
            max_queued_bytes: 256 * 1024,
            max_subscriptions: 16,
            max_filter_entries: 32,
            sends_per_minute: 30,
            min_send_gap_ms: 2000,
            min_send_gap_exempt_bytes: Some(32),
            hello_timeout_ms: 10_000,
            max_pending_sends: 8,
        }
    }
}

impl Limits {
    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "maxPayloadBytes": MAX_PAYLOAD_BYTES,
            "maxMessageBytes": self.max_message_bytes,
            "maxQueuedBytes": self.max_queued_bytes,
            "sendsPerMinute": self.sends_per_minute,
            "minSendGapMs": self.min_send_gap_ms,
            "maxSubscriptions": self.max_subscriptions,
            "maxFilterEntries": self.max_filter_entries,
        });
        if let Some(n) = self.min_send_gap_exempt_bytes {
            v["minSendGapExemptBytes"] = json!(n);
        }
        v
    }
}

/// `#` + 1-31 of `a-z0-9-`.
pub fn is_hashtag_name(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('#') else { return false };
    (1..=31).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Well-formed region name: lowercase letters, digits, `-`, up to 30 characters.
pub fn is_region_name(s: &str) -> bool {
    (1..=30).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A challenge nonce as SPEC 5.4 allows it: `^[A-Za-z0-9_-]{16,128}={0,2}$`.
pub fn is_nonce(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    s.len() - body.len() <= 2
        && (16..=128).contains(&body.len())
        && body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The client-side check before signing (SPEC 5.5): a well-formed nonce and a `message` that is
/// exactly the pairing prefix followed by that nonce.
pub fn challenge_message_ok(nonce: &str, message: &str) -> bool {
    is_nonce(nonce) && message.strip_prefix(PAIRING_PREFIX) == Some(nonce)
}

pub fn iso(ms: i64) -> String {
    Utc.timestamp_millis_opt(ms).single().unwrap_or_default().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// `since`: ISO-8601, or epoch seconds or milliseconds (too large to be seconds means ms).
pub fn parse_since(v: &Value) -> Result<i64, ApiError> {
    let err = || ApiError::bad("since must be ISO-8601 or epoch time");
    match v {
        Value::String(s) => DateTime::parse_from_rfc3339(s).map(|d| d.timestamp_millis()).map_err(|_| err()),
        Value::Number(n) => {
            let n = n.as_i64().filter(|n| *n >= 0).ok_or_else(err)?;
            Ok(if n > 100_000_000_000 { n } else { n * 1000 })
        }
        _ => Err(err()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(is_hashtag_name("#roadstr"));
        assert!(is_hashtag_name("#a-1"));
        assert!(!is_hashtag_name("roadstr"));
        assert!(!is_hashtag_name("#Road"));
        assert!(!is_hashtag_name("#"));
        assert!(!is_hashtag_name(&format!("#{}", "a".repeat(32))));
        assert!(is_region_name("sk-ba"));
        assert!(!is_region_name("!sk"));
        assert!(!is_region_name(&"a".repeat(31)));
    }

    #[test]
    fn since_formats() {
        assert_eq!(parse_since(&json!(1_700_000_000)).unwrap(), 1_700_000_000_000);
        assert_eq!(parse_since(&json!(1_700_000_000_123i64)).unwrap(), 1_700_000_000_123);
        assert_eq!(parse_since(&json!("2026-10-26T12:00:00.000Z")).unwrap(), 1_793_016_000_000);
        assert!(parse_since(&json!("yesterday")).is_err());
        assert!(parse_since(&json!(-1)).is_err());
        assert_eq!(iso(1_793_016_000_000), "2026-10-26T12:00:00.000Z");
    }
}
