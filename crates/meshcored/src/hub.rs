//! The hub: connected clients, subscriptions, archive and replay, `device` push, request dispatch,
//! per-client send limits (DESIGN 1.1, 2). Knows nothing about WebSocket framing or radio bytes.
//!
//! Locking: one `std::sync::Mutex` over `State`, never held across an `.await`. The store has its
//! own mutex and is only taken while `State` is held (never the other way round).

use base64::Engine;
use futures_util::future::BoxFuture;
use localapi::regions::RegionCatalog;
use localapi::{ApiError, Limits};
use mc_radio::{
    Capabilities, ChannelInfo, DeviceInfo, PathSpec, Radio, RadioError, RadioEvent, RxMeta, SendOpts,
};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, Notify};
use tokio::task::JoinHandle;

use crate::airtime::{lora_airtime_ms, packet_len, Airtime, BudgetMode};
use crate::config::{Config, JoinPolicy};
use crate::pairing::{Broker, BrokerCfg, Decision, ReqKind};
use crate::store::{ClientRow, Frame, ReplayQuery, Store, TextRow};
use crate::tx::{QuietClock, TxAction, TxScheduler};

const KV_LAST_RECEIVED: &str = "last_received_at";
const KV_PIN_MODE: &str = "pin.mode";
const KV_PIN_PUBKEY: &str = "pin.pubkey";
/// The driver capabilities seen the last time the radio was usable (JSON of `Capabilities`).
const KV_RADIO_CAPS: &str = "radio.caps";
/// Direct messages are remembered this long for the repeat check.
const DM_DEDUP_MS: i64 = 10 * 60 * 1000;
const DM_DEDUP_MAX: usize = 512;
/// Path limits of a MeshCore packet (F6): a 6-bit hop count and 64 path bytes.
const MAX_PATH_HOPS: usize = 63;
const MAX_PATH_BYTES: usize = 64;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
/// Accepts padded and unpadded base64 for payloads.
const B64_LENIENT: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::GeneralPurposeConfig::new().with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
);

// ---------------------------------------------------------------------------------------------
// Outbox: per-connection output queue with byte accounting (slow consumer -> close 4013)

pub enum Out {
    Text(String),
    /// A replayed event: not metered against the slow-consumer limit, because the archive already
    /// bounds a replay (audit F4) and a full one is larger than `maxQueuedBytes`.
    Replay(String),
    Close(u16, String),
}

#[derive(Clone)]
pub struct Outbox {
    tx: mpsc::UnboundedSender<Out>,
    queued: Arc<AtomicUsize>,
    max: usize,
    kill: Arc<Notify>,
    closed: Arc<AtomicBool>,
    /// Close code this side sent (0 = none yet), for the disconnect log line.
    close_code: Arc<AtomicU32>,
}

impl Outbox {
    pub fn new(max_queued_bytes: usize) -> (Outbox, mpsc::UnboundedReceiver<Out>, Arc<Notify>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let kill = Arc::new(Notify::new());
        (
            Outbox {
                tx,
                queued: Arc::new(AtomicUsize::new(0)),
                max: max_queued_bytes,
                kill: kill.clone(),
                closed: Arc::new(AtomicBool::new(false)),
                close_code: Arc::new(AtomicU32::new(0)),
            },
            rx,
            kill,
        )
    }

    pub fn queued_counter(&self) -> Arc<AtomicUsize> {
        self.queued.clone()
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// Queues a frame; false if the connection is closing or became a slow consumer.
    pub fn send_text(&self, s: String) -> bool {
        if self.is_closed() {
            return false;
        }
        let n = s.len();
        if self.queued.fetch_add(n, Ordering::Relaxed) + n > self.max {
            self.kill_now(localapi::close::SLOW_OR_BUSY, "slow consumer");
            return false;
        }
        self.tx.send(Out::Text(s)).is_ok()
    }

    pub fn send_json(&self, v: &Value) -> bool {
        self.send_text(v.to_string())
    }

    /// Queues a replayed event outside the byte meter (see `Out::Replay`).
    pub fn send_replay_json(&self, v: &Value) -> bool {
        if self.is_closed() {
            return false;
        }
        self.tx.send(Out::Replay(v.to_string())).is_ok()
    }

    /// The close code this side sent, if it closed the connection.
    pub fn close_code(&self) -> Option<u16> {
        match self.close_code.load(Ordering::Relaxed) {
            0 => None,
            c => Some(c as u16),
        }
    }

    /// Close after everything already queued has been written.
    pub fn close(&self, code: u16, reason: &str) {
        if !self.closed.swap(true, Ordering::Relaxed) {
            self.close_code.store(code as u32, Ordering::Relaxed);
            let _ = self.tx.send(Out::Close(code, reason.into()));
        }
    }

    /// Close now, dropping the queue (a client that stopped reading).
    pub fn kill_now(&self, code: u16, reason: &str) {
        if !self.closed.swap(true, Ordering::Relaxed) {
            self.close_code.store(code as u32, Ordering::Relaxed);
            let _ = self.tx.send(Out::Close(code, reason.into()));
            self.kill.notify_one();
        }
    }
}

pub fn ok_msg(id: &Value, result: Value) -> Value {
    json!({"id": id, "ok": true, "result": result})
}

pub fn err_msg(id: &Value, e: &ApiError) -> Value {
    let mut v = json!({"id": id, "ok": false, "error": {"code": e.code, "message": e.message}});
    // WP1 (audit F1): an unconfirmed send keeps code `radio_error` and adds `maybeSent`.
    if e.maybe_sent {
        v["error"]["maybeSent"] = json!(true);
    }
    v
}

/// Error frame without request id (before pairing completes, or for unparsable input).
pub fn bare_error(code: &str, message: &str) -> Value {
    json!({"type": "error", "error": {"code": code, "message": message}})
}

// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct AllowEntry {
    pub name: String,
    pub public_key: String,
    pub permissions: Vec<String>,
}

pub struct AuthorizedClient {
    pub name: String,
    pub permissions: Vec<String>,
}

#[derive(Default)]
pub struct Metrics {
    pub rx_events: AtomicU64,
    pub tx_ok: AtomicU64,
    pub tx_failed: AtomicU64,
    pub lagged_events: AtomicU64,
    pub slow_closed: AtomicU64,
    /// Received events dropped because the node is not the pinned one (F5).
    pub rx_unpinned: AtomicU64,
}

#[derive(Clone)]
struct Sub {
    id: String,
    types: HashSet<String>,
    channel_index: Option<u8>,
    channel_name: Option<String>,
    data_types: HashSet<u16>,
    pubkeys: HashSet<String>,
    /// `packet.raw` only: payload types to keep (empty = all).
    payload_types: HashSet<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    ChannelText,
    ChannelData,
    DirectText,
    Advert,
    PacketRaw,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::ChannelText => "channel.text",
            Kind::ChannelData => "channel.data",
            Kind::DirectText => "direct.text",
            Kind::Advert => "advert",
            Kind::PacketRaw => "packet.raw",
        }
    }
}

/// An event ready for delivery: matching keys plus the JSON body shared by all subscriptions.
struct ApiEvent {
    kind: Kind,
    channel: Option<(String, u8)>,
    data_type: Option<u16>,
    pubkey: Option<String>,
    payload_type: Option<u8>,
    body: Value,
}

impl Sub {
    fn matches(&self, ev: &ApiEvent) -> bool {
        if !self.types.contains(ev.kind.name()) {
            return false;
        }
        if ev.kind == Kind::PacketRaw {
            // Raw packets are not tied to a channel, data type or key; only `payloadTypes` filters them.
            return self.payload_types.is_empty() || ev.payload_type.is_some_and(|t| self.payload_types.contains(&t));
        }
        if let Some(ci) = self.channel_index {
            match &ev.channel {
                Some((name, idx)) => {
                    if *idx != ci || self.channel_name.as_ref().is_some_and(|n| n != name) {
                        return false;
                    }
                }
                None => return false,
            }
        }
        if !self.data_types.is_empty() && !ev.data_type.is_some_and(|t| self.data_types.contains(&t)) {
            return false;
        }
        if !self.pubkeys.is_empty() && !ev.pubkey.as_ref().is_some_and(|p| self.pubkeys.contains(p)) {
            return false;
        }
        true
    }
}

struct ConnState {
    outbox: Outbox,
    name: String,
    fingerprint: String,
    public_key: String,
    subs: Vec<Sub>,
    next_sub: u64,
    last_device: String,
    sends: VecDeque<(u64, Instant)>,
    pending_sends: usize,
    connected_at: Instant,
}

#[derive(Default)]
struct State {
    conns: HashMap<u64, ConnState>,
    next_conn: u64,
    send_seq: u64,
    msg_seq: u64,
    last_received_ms: i64,
    /// `last_received_ms` as last written to `kv` (written at most once a second).
    last_persisted_ms: i64,
    /// Direct messages seen lately: (pubkey, sent_at_ms, text, seen_at_ms). The firmware repeats a DM
    /// when an ACK is late; the repeat has another packet hash but the same sender, time and text.
    recent_dm: VecDeque<(String, i64, String, i64)>,
    last_snr: Option<f32>,
    last_rssi: Option<i32>,
    dup_direct: u64,
}

#[derive(Clone)]
struct DeviceCache {
    info: DeviceInfo,
    channels: Vec<ChannelInfo>,
}

pub enum Handled {
    /// The response was already queued (subscribe keeps ack, replay and live events in order).
    Done,
    Now(Result<Value, ApiError>),
    Later(BoxFuture<'static, Result<Value, ApiError>>),
}

pub struct Hub {
    radio: Arc<dyn Radio>,
    pub store: Arc<Store>,
    limits: Limits,
    airtime: Arc<Airtime>,
    pin_problem: Mutex<Option<String>>,
    regions: RegionCatalog,
    allow: Vec<AllowEntry>,
    join_policy: JoinPolicy,
    auto_join: Vec<String>,
    archive_max_entries: usize,
    archive_max_age_ms: i64,
    state: Mutex<State>,
    device: RwLock<DeviceCache>,
    pub broker: Broker,
    tx: TxScheduler,
    quiet: Arc<QuietClock>,
    pub metrics: Metrics,
    pending_slots: AtomicUsize,
    started: Instant,
    last_error: Mutex<Option<String>>,
    /// Lasting warnings found at start (a loose config file), shown in `status`.
    extra_warnings: Mutex<Vec<String>>,
    mode: &'static str,
    shutdown: broadcast::Sender<()>,
    /// Set by `stop_gracefully`: the radio stays held whatever the pin says.
    stopping: AtomicBool,
    /// What the radio was last told by `set_rx_hold`.
    rx_held: AtomicBool,
    /// Driver capabilities from the last time the radio was usable, also from an earlier run
    /// (`KV_RADIO_CAPS`). A client that connects while the radio is away (the daemon just
    /// started, the node rebooted) still gets the full `hello.capabilities`; requests are checked
    /// against the live radio again once it is back.
    known_caps: Mutex<Option<Capabilities>>,
    /// The task that turns radio events into API events (awaited on shutdown).
    rx_task: Mutex<Option<JoinHandle<()>>>,
    /// When `radio.reboot` was last accepted.
    last_reboot: Mutex<Option<Instant>>,
}

/// How often the hub compares the radio state with what clients were told.
const DEVICE_RECHECK: Duration = Duration::from_secs(5);
/// `radio.reboot` at most this often.
const REBOOT_GAP: Duration = Duration::from_secs(60);

/// Wait between holding the radio's queue read and stopping the event task, so a message the
/// driver is reading right now still reaches the hub (F24).
const RX_SETTLE: Duration = Duration::from_millis(150);

/// Build id from `build.rs` (`MESHCORED_BUILD`, the git hash) when there is one.
pub const BUILD: &str = match option_env!("MESHCORED_BUILD") {
    Some(b) => b,
    None => "unknown",
};

/// Counts a connection that has not finished pairing; released on drop.
pub struct PendingSlot {
    hub: Arc<Hub>,
    held: bool,
}

impl PendingSlot {
    pub fn release(&mut self) {
        if self.held {
            self.held = false;
            self.hub.pending_slots.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Drop for PendingSlot {
    fn drop(&mut self) {
        self.release();
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// `hello.capabilities` (SPEC 13.1): the features the hub implements for every radio, `contacts`
/// when the driver has direct messages, then the driver's own (paths, receive metadata, raw
/// packets) and the hub's airtime accounting.
pub fn capability_names(caps: &Capabilities) -> Vec<&'static str> {
    let mut v = vec![];
    if caps.direct_text {
        v.push("contacts");
    }
    v.extend(["advert_send", "regions", "channels_join", "replay", "replay_text", "radio_stats", "tx_now"]);
    v.extend(caps.names());
    v
}

fn channel_json(c: &ChannelInfo) -> Value {
    json!({"index": c.index, "name": c.name, "isPublic": c.is_public, "storageId": c.storage_id})
}

/// Unknown values are null (SPEC 6.1): the drivers report an unknown name or key as "" and an
/// unknown firmware version as 0.
fn non_empty(s: &str) -> Value {
    if s.is_empty() { Value::Null } else { json!(s) }
}

fn ver_code(v: u32) -> Value {
    if v == 0 { Value::Null } else { json!(v) }
}

fn device_summary(i: &DeviceInfo) -> Value {
    json!({"name": non_empty(&i.name), "pubkey": non_empty(&i.pubkey), "firmwareVerCode": ver_code(i.firmware_ver_code), "connected": i.connected})
}

impl DeviceCache {
    fn message(&self) -> Value {
        json!({"type":"device","device":device_summary(&self.info),
               "channels": self.channels.iter().map(channel_json).collect::<Vec<_>>()})
    }
}

fn round2(v: f32) -> f64 {
    ((v as f64) * 100.0).round() / 100.0
}

/// `snrDb`, `hops` (always present for channel data, possibly null) plus the optional extension
/// fields `rssiDbm`, `path`, `pathHashSize`, `routeType` (only when known).
fn meta_fields(meta: &RxMeta, always_snr_hops: bool) -> Map<String, Value> {
    let mut m = Map::new();
    if always_snr_hops || meta.snr_db.is_some() {
        m.insert("snrDb".into(), meta.snr_db.map(round2).map_or(Value::Null, |v| json!(v)));
    }
    if always_snr_hops || meta.hops.is_some() {
        m.insert("hops".into(), meta.hops.map_or(Value::Null, |v| json!(v)));
    }
    if let Some(v) = meta.rssi_dbm {
        m.insert("rssiDbm".into(), json!(v));
    }
    if let Some(p) = &meta.path {
        m.insert("path".into(), json!(hex::encode(p)));
    }
    if let Some(v) = meta.path_hash_size {
        m.insert("pathHashSize".into(), json!(v));
    }
    if let Some(r) = meta.route_type {
        m.insert("routeType".into(), json!(r.as_str()));
    }
    if let Some(c) = meta.transport_code {
        m.insert("transportCode".into(), json!(c));
    }
    if let Some(sc) = &meta.scope {
        m.insert("scope".into(), json!(sc));
    }
    if meta.queued {
        m.insert("queued".into(), json!(true));
    }
    m
}

fn event_meta(ev: &RadioEvent) -> Option<&RxMeta> {
    match ev {
        RadioEvent::ChannelText { meta, .. }
        | RadioEvent::ChannelData { meta, .. }
        | RadioEvent::DirectText { meta, .. }
        | RadioEvent::RawPacket { meta, .. } => Some(meta),
        _ => None,
    }
}

fn data_event(
    channel: &str,
    index: u8,
    data_type: u16,
    payload: &[u8],
    meta: Map<String, Value>,
    outgoing: bool,
    received_at_ms: i64,
) -> ApiEvent {
    let mut body = Map::new();
    body.insert("type".into(), json!("channel.data"));
    body.insert("channel".into(), json!(channel));
    body.insert("channelIndex".into(), json!(index));
    body.insert("dataType".into(), json!(data_type));
    body.insert("payload".into(), json!(B64.encode(payload)));
    for (k, v) in meta {
        body.insert(k, v);
    }
    body.insert("outgoing".into(), json!(outgoing));
    body.insert("receivedAt".into(), json!(localapi::iso(received_at_ms)));
    ApiEvent {
        kind: Kind::ChannelData,
        channel: Some((channel.into(), index)),
        data_type: Some(data_type),
        pubkey: None,
        payload_type: None,
        body: Value::Object(body),
    }
}

fn map_radio_err(e: RadioError) -> ApiError {
    match e {
        RadioError::NotConnected => ApiError::new("not_connected", "the radio is not connected"),
        RadioError::UnsupportedFirmware => {
            ApiError::new("unsupported_firmware", "the radio firmware cannot send channel data")
        }
        RadioError::Unsupported(m) => ApiError::new("unsupported", m),
        RadioError::NoFreeSlot => ApiError::new("no_free_slot", "the radio has no free channel slot"),
        RadioError::ChannelConflict => {
            ApiError::new("channel_conflict", "a channel with that name but another key exists")
        }
        RadioError::TooLarge(m) => ApiError::new("payload_too_large", m),
        RadioError::Budget(m) => ApiError::new("budget", m),
        RadioError::Radio(m) => ApiError::new("radio_error", m),
        // WP1 (audit F1): written to the radio, not confirmed; it may be on air.
        RadioError::Unconfirmed(m) => ApiError::new("radio_error", m).maybe_sent(),
    }
}

// --- parameter helpers

fn int_param(p: &Value, name: &str) -> Result<i64, ApiError> {
    p.get(name)
        .and_then(Value::as_i64)
        .ok_or_else(|| ApiError::bad(format!("{name} must be an integer")))
}

fn text_param(p: &Value, name: &str) -> Result<String, ApiError> {
    match p.get(name) {
        Some(Value::String(s)) if !s.is_empty() => {
            if s.chars().count() > localapi::MAX_TEXT_CHARS {
                Err(ApiError::bad(format!("{name} is too long")))
            } else {
                Ok(s.clone())
            }
        }
        _ => Err(ApiError::bad(format!("{name} is required"))),
    }
}

fn list_param<T>(
    p: &Value,
    name: &str,
    max: usize,
    f: impl Fn(&Value) -> Option<T>,
) -> Result<Vec<T>, ApiError> {
    match p.get(name) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(a)) => {
            let v: Option<Vec<T>> = a.iter().map(&f).collect();
            let v = v.ok_or_else(|| ApiError::bad(format!("{name} must be a list")))?;
            if v.len() > max {
                return Err(ApiError::bad(format!("{name} has more than {max} entries")));
            }
            Ok(v)
        }
        _ => Err(ApiError::bad(format!("{name} must be a list"))),
    }
}

fn resolve_channel<'a>(channels: &'a [ChannelInfo], s: &str) -> Result<&'a ChannelInfo, ApiError> {
    let named: Vec<_> = channels.iter().filter(|c| c.name == s).collect();
    match named.len() {
        1 => return Ok(named[0]),
        n if n > 1 => return Err(ApiError::new("ambiguous_channel", format!("more than one channel named {s}"))),
        _ => {}
    }
    if let Ok(slot) = s.parse::<u8>() {
        if let Some(c) = channels.iter().find(|c| c.index == slot) {
            return Ok(c);
        }
    }
    Err(ApiError::new("unknown_channel", format!("no channel named {s}")))
}

impl Hub {
    pub async fn start(radio: Arc<dyn Radio>, store: Store, cfg: &Config) -> anyhow::Result<Arc<Hub>> {
        let mut regions = RegionCatalog::builtin();
        regions.regions.extend(cfg.regions.iter().cloned());
        let mut allow = vec![];
        for a in &cfg.pairing.allow {
            match localapi::crypto::decode_public_key(&a.public_key) {
                Some(raw) => allow.push(AllowEntry {
                    name: a.name.clone(),
                    public_key: B64.encode(raw),
                    permissions: a.permissions.clone(),
                }),
                None => tracing::warn!("ignoring allowlist entry '{}': not a P-256 public key", a.name),
            }
        }
        let budget_mode = cfg.budget_mode()?;
        let store = Arc::new(store);
        let airtime = Arc::new(Airtime::new(budget_mode, Some(store.clone())));
        radio.set_scope_names(regions.regions.iter().map(|r| r.name.clone()).collect());
        let info = radio.info().await.map_err(|e| anyhow::anyhow!("radio info: {e}"))?;
        let channels = radio.channels().await.unwrap_or_default();
        let quiet = Arc::new(QuietClock::default());
        let tx = TxScheduler::spawn(radio.clone(), cfg.tx.clone(), quiet.clone(), airtime.clone());
        // Strictly increasing across restarts, even when the archive is empty or the clock went back (D4).
        let persisted: i64 = store.kv_get(KV_LAST_RECEIVED).ok().flatten().and_then(|v| v.parse().ok()).unwrap_or(0);
        let last_received = store.max_received_at().unwrap_or(0).max(persisted);
        let known_caps: Option<Capabilities> = if info.connected {
            let caps = radio.capabilities();
            if let Ok(v) = serde_json::to_string(&caps) {
                let _ = store.kv_set(KV_RADIO_CAPS, &v);
            }
            Some(caps)
        } else {
            store.kv_get(KV_RADIO_CAPS).ok().flatten().and_then(|v| serde_json::from_str(&v).ok())
        };
        let (shutdown, _) = broadcast::channel(1);
        let hub = Arc::new(Hub {
            known_caps: Mutex::new(known_caps),
            mode: radio.mode(),
            radio: radio.clone(),
            store,
            limits: cfg.limits(),
            airtime,
            pin_problem: Mutex::new(None),
            regions,
            allow,
            join_policy: cfg.join.policy,
            auto_join: cfg.join.auto_join.clone(),
            archive_max_entries: cfg.archive.max_entries,
            archive_max_age_ms: (cfg.archive.max_age_hours as i64) * 3_600_000,
            state: Mutex::new(State { last_received_ms: last_received, last_persisted_ms: last_received, ..Default::default() }),
            device: RwLock::new(DeviceCache { info, channels }),
            broker: Broker::new(BrokerCfg {
                max_pending: cfg.pairing.max_pending,
                key_interval: Duration::from_secs(cfg.pairing.key_interval_secs),
                per_minute: cfg.pairing.per_minute,
                timeout: Duration::from_secs(cfg.pairing.timeout_secs),
                notify_command: cfg.pairing.notify_command.clone(),
            }),
            tx,
            quiet,
            metrics: Metrics::default(),
            pending_slots: AtomicUsize::new(0),
            started: Instant::now(),
            last_error: Mutex::new(None),
            extra_warnings: Mutex::new(vec![]),
            shutdown,
            stopping: AtomicBool::new(false),
            rx_held: AtomicBool::new(false),
            rx_task: Mutex::new(None),
            last_reboot: Mutex::new(None),
        });
        // Pin check for the first reading (also notes a `status` reason when the node changed).
        {
            let mut cache = hub.device.read().unwrap().clone();
            hub.apply_pin(&mut cache);
            *hub.device.write().unwrap() = cache;
        }
        // Subscribe before returning so no radio event can slip between start and the first read.
        let mut rx = radio.subscribe();
        let h = hub.clone();
        let task = tokio::spawn(async move {
            let mut stop = h.shutdown.subscribe();
            // Belt and braces for the `device` push: the state is also compared every few seconds,
            // so a lost event cannot leave clients with a radio that looks connected.
            let mut recheck = tokio::time::interval(DEVICE_RECHECK);
            recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = recheck.tick() => h.refresh_device().await,
                    _ = stop.recv() => {
                        // Finish what the radio already handed over (F24): those messages were read
                        // from the node and exist nowhere else.
                        loop {
                            match rx.try_recv() {
                                Ok(ev) => h.on_radio_event(ev).await,
                                Err(broadcast::error::TryRecvError::Lagged(n)) => {
                                    h.metrics.lagged_events.fetch_add(n, Ordering::Relaxed);
                                }
                                Err(_) => break,
                            }
                        }
                        break;
                    }
                    ev = rx.recv() => match ev {
                        Ok(ev) => h.on_radio_event(ev).await,
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            h.metrics.lagged_events.fetch_add(n, Ordering::Relaxed);
                            h.refresh_device().await;
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        });
        *hub.rx_task.lock().unwrap() = Some(task);
        Ok(hub)
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// The device as clients should see it now: the cache, but never connected while the driver
    /// says the link is down (the port cannot be opened, the link is not ready).
    fn live_device(&self) -> DeviceCache {
        let mut d = self.device.read().unwrap().clone();
        if d.info.connected && self.radio.link_up() == Some(false) {
            d.info.connected = false;
            d.channels.clear();
        }
        d
    }

    /// Driver capabilities plus what the hub adds on top (airtime accounting, the duty-cycle cap).
    pub fn radio_caps(&self) -> Capabilities {
        let connected = self.device.read().unwrap().info.connected;
        let known = if connected { None } else { self.known_caps.lock().unwrap().clone() };
        let mut c = known.unwrap_or_else(|| self.radio.capabilities());
        c.airtime = true;
        c.duty_cap = self.airtime.enabled();
        c
    }

    pub fn shutdown_signal(&self) -> broadcast::Receiver<()> {
        self.shutdown.subscribe()
    }

    /// Closes every connection with 1001 and stops the radio event task.
    pub fn shutdown(&self) {
        let st = self.state.lock().unwrap();
        if let Err(e) = self.store.kv_set(KV_LAST_RECEIVED, &st.last_received_ms.to_string()) {
            tracing::warn!("receivedAt cursor not saved: {e}");
        }
        for c in st.conns.values() {
            c.outbox.close(localapi::close::GOING_AWAY, "server stopping");
        }
        drop(st);
        let _ = self.shutdown.send(());
    }

    /// Orderly stop (F24): hold the radio's queue read, give a read in progress time to arrive,
    /// let the event task deliver and archive everything already received, then `shutdown()`.
    pub async fn stop_gracefully(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.update_rx_hold();
        tokio::time::sleep(RX_SETTLE).await;
        let _ = self.shutdown.send(());
        let task = self.rx_task.lock().unwrap().take();
        if let Some(t) = task {
            if tokio::time::timeout(Duration::from_secs(2), t).await.is_err() {
                tracing::warn!("radio events were still being processed at shutdown");
            }
        }
        self.shutdown();
    }

    /// Tells the radio to hold its queue read while the node is not the pinned one or the daemon
    /// is stopping, and to resume otherwise. Only changes are passed on.
    fn update_rx_hold(&self) {
        let hold = self.stopping.load(Ordering::SeqCst) || self.pin_problem.lock().unwrap().is_some();
        if self.rx_held.swap(hold, Ordering::SeqCst) != hold {
            if hold {
                tracing::info!("holding the node's message queue");
            } else {
                tracing::info!("reading the node's message queue again");
            }
            self.radio.set_rx_hold(hold);
        }
    }

    pub fn add_warning(&self, w: impl Into<String>) {
        self.extra_warnings.lock().unwrap().push(w.into());
    }

    pub fn note_error(&self, e: impl Into<String>) {
        *self.last_error.lock().unwrap() = Some(e.into());
    }

    // --- connection admission

    /// Counts a new connection that has not paired yet; `None` when too many (HTTP 503).
    pub fn reserve_pending(self: &Arc<Self>) -> Option<PendingSlot> {
        let n = self.pending_slots.fetch_add(1, Ordering::SeqCst);
        if n >= self.limits.max_pending_clients {
            self.pending_slots.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(PendingSlot { hub: self.clone(), held: true })
    }

    /// Paired already (store or config allowlist)? Returns the stored name and permissions.
    pub fn authorized(&self, public_key: &str) -> Option<AuthorizedClient> {
        if let Some(a) = self.allow.iter().find(|a| a.public_key == public_key) {
            return Some(AuthorizedClient { name: a.name.clone(), permissions: a.permissions.clone() });
        }
        match self.store.get_client(public_key) {
            Ok(Some(c)) => Some(AuthorizedClient { name: c.name, permissions: c.permissions }),
            _ => None,
        }
    }

    pub fn remember_client(&self, name: &str, public_key: &str, fingerprint: &str, permissions: Vec<String>) {
        let row = ClientRow {
            public_key: public_key.into(),
            name: name.into(),
            fingerprint: fingerprint.into(),
            permissions,
            paired_at_ms: now_ms(),
        };
        if let Err(e) = self.store.upsert_client(&row) {
            tracing::error!("store: cannot save paired client: {e}");
        }
    }

    /// Registers an authenticated connection and queues `hello`. Fails when four apps are connected.
    pub fn register(&self, outbox: Outbox, name: &str, fingerprint: &str, public_key: &str) -> Result<u64, ApiError> {
        let mut st = self.state.lock().unwrap();
        if st.conns.len() >= self.limits.max_clients {
            return Err(ApiError::new("too_many_clients", "too many apps connected"));
        }
        st.next_conn += 1;
        let id = st.next_conn;
        let dev = self.live_device();
        let caps = self.radio_caps();
        // `direct.text` and `advert` belong to the `contacts` feature (SPEC 8.1).
        let event_types: Vec<&str> = localapi::BASE_EVENT_TYPES
            .into_iter()
            .filter(|t| caps.direct_text || t.starts_with("channel."))
            .collect();
        let hello = json!({
            "type": "hello",
            "protocol": localapi::PROTOCOL,
            "client": {"name": name, "fingerprint": fingerprint},
            "device": device_summary(&dev.info),
            "eventTypes": event_types,
            "limits": self.limits_json(&caps),
            "server": {"name": "meshcored", "version": env!("CARGO_PKG_VERSION"), "mode": self.mode},
            "capabilities": capability_names(&caps),
        });
        outbox.send_json(&hello);
        st.conns.insert(
            id,
            ConnState {
                outbox,
                name: name.into(),
                fingerprint: fingerprint.into(),
                public_key: public_key.into(),
                subs: vec![],
                next_sub: 1,
                // hello already carries this state; push only what changes from here on.
                last_device: dev.message().to_string(),
                sends: VecDeque::new(),
                pending_sends: 0,
                connected_at: Instant::now(),
            },
        );
        Ok(id)
    }

    fn limits_json(&self, caps: &Capabilities) -> Value {
        let mut l = self.limits.to_json();
        l["maxPayloadBytes"] = json!(caps.max_payload);
        l
    }

    pub fn unregister(&self, conn: u64) {
        self.state.lock().unwrap().conns.remove(&conn);
    }

    // --- radio events

    async fn on_radio_event(&self, ev: RadioEvent) {
        match ev {
            RadioEvent::StateChanged | RadioEvent::ChannelsChanged => self.refresh_device().await,
            other => self.on_rx(other),
        }
    }

    /// Re-reads device and channels and pushes `device` to every connection whose last copy differs.
    pub async fn refresh_device(&self) {
        let info = self.radio.info().await;
        let channels = self.radio.channels().await;
        let cache = match (info, channels) {
            (Ok(info), Ok(channels)) => DeviceCache { info, channels },
            (Ok(mut info), Err(_)) => {
                info.connected = false;
                DeviceCache { info, channels: vec![] }
            }
            (Err(_), _) => {
                let mut c = self.device.read().unwrap().clone();
                c.info.connected = false;
                c.channels.clear();
                c
            }
        };
        let mut cache = cache;
        self.apply_pin(&mut cache);
        if cache.info.connected {
            let caps = self.radio.capabilities();
            let mut known = self.known_caps.lock().unwrap();
            if known.as_ref() != Some(&caps) {
                if let Err(e) = serde_json::to_string(&caps).map_err(|e| e.to_string()).and_then(|v| self.store.kv_set(KV_RADIO_CAPS, &v).map_err(|e| e.to_string())) {
                    tracing::warn!("radio capabilities not saved: {e}");
                }
                *known = Some(caps);
            }
        }
        let msg = cache.message();
        let encoded = msg.to_string();
        *self.device.write().unwrap() = cache;
        let mut st = self.state.lock().unwrap();
        for c in st.conns.values_mut() {
            if c.last_device != encoded {
                c.last_device = encoded.clone();
                c.outbox.send_text(encoded.clone());
            }
        }
    }

    /// S9: the first connected node is pinned (mode and public key). A different node (re-flashed,
    /// another board) is not used until `meshcored radio accept`; until then the device is reported
    /// as not connected and `status` says why.
    fn apply_pin(&self, cache: &mut DeviceCache) {
        if !cache.info.connected || cache.info.pubkey.is_empty() {
            return;
        }
        let want = (self.mode.to_string(), cache.info.pubkey.clone());
        let have = (
            self.store.kv_get(KV_PIN_MODE).ok().flatten(),
            self.store.kv_get(KV_PIN_PUBKEY).ok().flatten(),
        );
        match have {
            (Some(m), Some(k)) if m == want.0 && k == want.1 => {
                *self.pin_problem.lock().unwrap() = None;
            }
            (None, None) => {
                let _ = self.store.kv_set(KV_PIN_MODE, &want.0);
                let _ = self.store.kv_set(KV_PIN_PUBKEY, &want.1);
                *self.pin_problem.lock().unwrap() = None;
                tracing::info!("pinned the node: mode {}, public key {}", want.0, &want.1[..16.min(want.1.len())]);
            }
            (m, k) => {
                let why = format!(
                    "the node is not the one pinned: pinned mode {} and key {}..., now mode {} and key {}...; run `meshcored radio accept` to use it",
                    m.unwrap_or_default(),
                    k.unwrap_or_default().chars().take(16).collect::<String>(),
                    want.0,
                    &want.1[..16.min(want.1.len())]
                );
                let mut p = self.pin_problem.lock().unwrap();
                if p.as_deref() != Some(why.as_str()) {
                    tracing::error!("{why}");
                }
                *p = Some(why);
                drop(p);
                cache.info.connected = false;
                cache.channels.clear();
            }
        }
        self.update_rx_hold();
    }

    /// `meshcored radio manual-add on|off|status` (control socket only, never the Local API).
    /// `set: Some(true)` = manual add, the node stops adding contacts by itself.
    pub async fn contact_add_policy(&self, set: Option<bool>) -> Result<Value, String> {
        if set.is_some() && self.pin_problem.lock().unwrap().is_some() {
            return Err("the node is not the pinned one; its settings are not changed (see `meshcored status`)".into());
        }
        let p = self.radio.contact_add_policy(set).await.map_err(|e| e.to_string())?;
        if let Some(m) = set {
            tracing::info!("operator set the node's manual contact add {}", if m { "on" } else { "off" });
        }
        Ok(json!({
            "manualAdd": p.manual_add,
            "autoaddConfig": p.autoadd_config,
            "autoaddMaxHops": p.autoadd_max_hops,
        }))
    }

    /// `meshcored radio accept`: pin whatever node the radio shows now.
    pub async fn accept_radio(&self) -> Result<Value, String> {
        let info = self.radio.info().await.map_err(|e| e.to_string())?;
        if !info.connected || info.pubkey.is_empty() {
            return Err("the radio is not connected; nothing to accept".into());
        }
        self.store.kv_set(KV_PIN_MODE, self.mode).map_err(|e| e.to_string())?;
        self.store.kv_set(KV_PIN_PUBKEY, &info.pubkey).map_err(|e| e.to_string())?;
        *self.pin_problem.lock().unwrap() = None;
        self.update_rx_hold();
        self.refresh_device().await;
        Ok(json!({"mode": self.mode, "pubkey": info.pubkey}))
    }

    fn next_received_at(&self, st: &mut State) -> i64 {
        // Strictly increasing so a replay cursor (inclusive `since`) never confuses two frames.
        let t = now_ms().max(st.last_received_ms + 1);
        st.last_received_ms = t;
        if t - st.last_persisted_ms >= 1000 {
            st.last_persisted_ms = t;
            if let Err(e) = self.store.kv_set(KV_LAST_RECEIVED, &t.to_string()) {
                tracing::warn!("receivedAt cursor not saved: {e}");
            }
        }
        t
    }

    fn on_rx(&self, ev: RadioEvent) {
        self.quiet.mark_rx();
        // S9: a node that is not the pinned one is not used, for receiving either (F5). The radio is
        // told to hold its queue; anything it still hands over is neither archived nor delivered.
        if self.pin_problem.lock().unwrap().is_some() {
            self.metrics.rx_unpinned.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.metrics.rx_events.fetch_add(1, Ordering::Relaxed);
        let mut st = self.state.lock().unwrap();
        if let Some(meta) = event_meta(&ev) {
            if meta.snr_db.is_some() {
                st.last_snr = meta.snr_db;
            }
            if meta.rssi_dbm.is_some() {
                st.last_rssi = meta.rssi_dbm;
            }
        }
        // A repeated direct message is dropped before it gets a `receivedAt` (CRITIQUE: dedup DM).
        if let RadioEvent::DirectText { pubkey, text, sent_at_ms, .. } = &ev {
            let now = now_ms();
            while st.recent_dm.front().is_some_and(|d| now - d.3 > DM_DEDUP_MS) {
                st.recent_dm.pop_front();
            }
            let key = pubkey.to_lowercase();
            if st.recent_dm.iter().any(|d| d.0 == key && d.1 == *sent_at_ms && d.2 == *text) {
                st.dup_direct += 1;
                return;
            }
            st.recent_dm.push_back((key, *sent_at_ms, text.clone(), now));
            if st.recent_dm.len() > DM_DEDUP_MAX {
                st.recent_dm.pop_front();
            }
        }
        let at = self.next_received_at(&mut st);
        let api = match ev {
            RadioEvent::ChannelData { channel, channel_index, data_type, payload, meta } => {
                let fields = meta_fields(&meta, true);
                let frame = Frame {
                    received_at_ms: at,
                    channel: channel.clone(),
                    channel_index,
                    data_type,
                    payload: payload.clone(),
                    meta: Value::Object(fields.clone()),
                };
                if let Err(e) = self.store.record_frame(&frame, self.archive_max_entries, self.archive_max_age_ms, at) {
                    tracing::warn!("archive write failed: {e}");
                }
                data_event(&channel, channel_index, data_type, &payload, fields, false, at)
            }
            RadioEvent::ChannelText { channel, channel_index, sender_name, sender_key_hex, text, sent_at_ms, message_id, meta } => {
                let mut body = json!({
                    "type": "channel.text", "channel": channel, "channelIndex": channel_index,
                    "senderName": sender_name, "senderKeyHex": sender_key_hex, "text": text,
                    "sentAt": localapi::iso(sent_at_ms), "messageId": message_id, "outgoing": false,
                    "receivedAt": localapi::iso(at),
                });
                body.as_object_mut().unwrap().extend(meta_fields(&meta, false));
                self.keep_text("channel.text", Some((&channel, channel_index)), None, &body, at);
                ApiEvent { kind: Kind::ChannelText, channel: Some((channel, channel_index)), data_type: None, pubkey: None, payload_type: None, body }
            }
            RadioEvent::DirectText { pubkey, name, text, sent_at_ms, message_id, meta, .. } => {
                let mut body = json!({
                    "type": "direct.text", "pubkey": pubkey, "name": name, "text": text,
                    "sentAt": localapi::iso(sent_at_ms), "messageId": message_id, "outgoing": false,
                    "receivedAt": localapi::iso(at),
                });
                body.as_object_mut().unwrap().extend(meta_fields(&meta, false));
                self.keep_text("direct.text", None, Some(&pubkey.to_lowercase()), &body, at);
                ApiEvent { kind: Kind::DirectText, channel: None, data_type: None, pubkey: Some(pubkey.to_lowercase()), payload_type: None, body }
            }
            RadioEvent::Advert { pubkey, name, node_type, last_seen_ms } => ApiEvent {
                kind: Kind::Advert,
                channel: None,
                data_type: None,
                pubkey: Some(pubkey.to_lowercase()),
                payload_type: None,
                body: json!({"type":"advert","pubkey":pubkey,"name":name,"nodeType":node_type,
                             "lastSeen": last_seen_ms.map(localapi::iso), "receivedAt": localapi::iso(at)}),
            },
            RadioEvent::RawPacket { raw, payload_type, duplicate, meta } => {
                let mut body = json!({
                    "type": "packet.raw", "raw": hex::encode(&raw), "payloadType": payload_type,
                    "duplicate": duplicate, "receivedAt": localapi::iso(at),
                });
                body.as_object_mut().unwrap().extend(meta_fields(&meta, false));
                ApiEvent { kind: Kind::PacketRaw, channel: None, data_type: None, pubkey: None, payload_type: Some(payload_type), body }
            }
            RadioEvent::StateChanged | RadioEvent::ChannelsChanged => return,
        };
        Self::deliver(&mut st, &api);
    }

    /// Archives a received text so `since` can replay it (extension: LOCAL_API replays channel data only).
    fn keep_text(&self, kind: &str, channel: Option<(&str, u8)>, pubkey: Option<&str>, body: &Value, at: i64) {
        let row = TextRow {
            received_at_ms: at,
            kind: kind.into(),
            channel: channel.map(|c| c.0.to_string()),
            channel_index: channel.map(|c| c.1),
            pubkey: pubkey.map(String::from),
            body: body.clone(),
        };
        if let Err(e) = self.store.record_text(&row, self.archive_max_entries, self.archive_max_age_ms, at) {
            tracing::warn!("text archive write failed: {e}");
        }
    }

    fn deliver(st: &mut State, ev: &ApiEvent) {
        for c in st.conns.values() {
            for s in &c.subs {
                if s.matches(ev) {
                    c.outbox.send_json(&json!({"type":"event","subscriptionId":s.id,"event":ev.body}));
                }
            }
        }
    }

    fn emit_outgoing(&self, build: impl FnOnce(i64) -> ApiEvent) {
        let mut st = self.state.lock().unwrap();
        let at = self.next_received_at(&mut st);
        let ev = build(at);
        Self::deliver(&mut st, &ev);
    }

    // --- request dispatch

    pub fn handle(self: &Arc<Self>, conn: u64, id: &Value, method: &str, p: &Value) -> Handled {
        match method {
            "device.info" => Handled::Now(Ok(self.device_info())),
            "radio.stats" => Handled::Now(Ok(self.radio_stats())),
            "channels.list" => {
                let ch = self.device.read().unwrap().channels.iter().map(channel_json).collect::<Vec<_>>();
                Handled::Now(Ok(json!({"channels": ch})))
            }
            "regions.list" => Handled::Now(Ok(json!({"regions": self.regions.regions.iter().map(|r| r.to_json()).collect::<Vec<_>>()}))),
            "regions.resolve" => Handled::Now(self.regions_resolve(p)),
            "contacts.list" => {
                if self.device.read().unwrap().info.connected && !self.radio_caps().direct_text {
                    return Handled::Now(Err(ApiError::new("unsupported", "this radio has no contacts")));
                }
                let limit = match p.get("limit") {
                    None | Some(Value::Null) => Ok(200),
                    Some(v) => v.as_i64().ok_or_else(|| ApiError::bad("limit must be an integer")),
                };
                let limit = match limit {
                    Ok(l) => l.clamp(1, 500) as usize,
                    Err(e) => return Handled::Now(Err(e)),
                };
                let radio = self.radio.clone();
                Handled::Later(Box::pin(async move {
                    let c = radio.contacts(limit).await.map_err(map_radio_err)?;
                    let list: Vec<_> = c
                        .iter()
                        .map(|c| json!({"pubkey": c.pubkey, "name": c.name, "type": c.kind, "lastSeen": c.last_seen}))
                        .collect();
                    Ok(json!({"contacts": list}))
                }))
            }
            "events.subscribe" => match self.subscribe(conn, id, p) {
                Ok(()) => Handled::Done,
                Err(e) => Handled::Now(Err(e)),
            },
            "events.unsubscribe" => Handled::Now(self.unsubscribe(conn, p)),
            "channel.sendText" | "channel.sendData" | "direct.sendText" | "advert.send" | "packet.sendRaw" => {
                self.prepare_send(conn, method, p)
            }
            "channels.join" => {
                let hub = self.clone();
                let p = p.clone();
                Handled::Later(Box::pin(async move { hub.join(conn, &p).await }))
            }
            "radio.reboot" => match self.prepare_reboot(conn) {
                Ok(()) => {
                    let hub = self.clone();
                    Handled::Later(Box::pin(async move { hub.reboot(conn).await }))
                }
                Err(e) => Handled::Now(Err(e)),
            },
            _ => Handled::Now(Err(ApiError::new("unknown_method", format!("unknown method: {method}")))),
        }
    }

    /// `radio.stats` (DESIGN 5.6): link, noise floor, preset, airtime and counters. Unknown values are null.
    fn radio_stats(&self) -> Value {
        let d = self.live_device();
        let (snr, rssi, dup) = {
            let st = self.state.lock().unwrap();
            (st.last_snr, st.last_rssi, st.dup_direct)
        };
        let driver = self.radio.status().unwrap_or(Value::Null);
        let air = self.airtime.snapshot(d.info.radio.as_ref());
        let m = &self.metrics;
        json!({
            "mode": self.mode,
            "connected": d.info.connected,
            "link": self.radio.link().unwrap_or(Value::Null),
            "noiseFloorDbm": driver.get("noiseFloorDbm").cloned().unwrap_or(Value::Null),
            "lastRssiDbm": rssi.map(Value::from).or_else(|| driver.get("lastRssiDbm").cloned()).unwrap_or(Value::Null),
            "lastSnrDb": snr.map(round2),
            "preset": d.info.radio.as_ref().map(|r| json!({
                "freqHz": r.freq_hz, "bwHz": r.bw_hz, "sf": r.sf, "cr": r.cr, "txPowerDbm": r.tx_power_dbm})),
            "defaultRegion": Value::Null,
            "airtime": {
                "tx60sMs": air.tx60s_ms.round(),
                "tx1hMs": air.tx1h_ms.round(),
                "budgetMs": air.budget_ms.map(f64::round),
                "budgetRemainingMs": air.remaining_ms.map(f64::round),
            },
            "counters": {
                "rx": m.rx_events.load(Ordering::Relaxed),
                "tx": m.tx_ok.load(Ordering::Relaxed),
                "txErrors": m.tx_failed.load(Ordering::Relaxed),
                "duplicateDirect": dup,
                "lagged": m.lagged_events.load(Ordering::Relaxed),
            },
        })
    }

    /// `radio.reboot` (capability `radio_reboot`): only while the node answers, at most once a minute.
    fn prepare_reboot(&self, conn: u64) -> Result<(), ApiError> {
        if !self.radio_caps().reboot {
            return Err(ApiError::new("unsupported", "this radio cannot be rebooted by command"));
        }
        self.connected_channels()?;
        let mut last = self.last_reboot.lock().unwrap();
        if last.is_some_and(|t| t.elapsed() < REBOOT_GAP) {
            return Err(ApiError::new("rate_limited", "the node was rebooted less than a minute ago"));
        }
        *last = Some(Instant::now());
        let client = self.state.lock().unwrap().conns.get(&conn).map(|c| c.name.clone()).unwrap_or_default();
        tracing::warn!(client = %client, "radio.reboot: rebooting the node by command");
        Ok(())
    }

    async fn reboot(&self, conn: u64) -> Result<Value, ApiError> {
        match self.radio.reboot().await {
            Ok(()) => Ok(json!({"rebooting": true})),
            Err(e) => {
                // A refused reboot does not block the next try.
                *self.last_reboot.lock().unwrap() = None;
                tracing::warn!(conn, "radio.reboot failed: {e}");
                Err(map_radio_err(e))
            }
        }
    }

    fn device_info(&self) -> Value {
        let d = self.live_device();
        let i = &d.info;
        json!({
            "connected": i.connected, "name": non_empty(&i.name), "pubkey": non_empty(&i.pubkey), "firmwareVerCode": ver_code(i.firmware_ver_code),
            "batteryMv": i.battery_mv, "batteryPercent": i.battery_percent,
            "radio": i.radio.as_ref().map(|r| json!({"freqHz":r.freq_hz,"bwHz":r.bw_hz,"sf":r.sf,"cr":r.cr,"txPowerDbm":r.tx_power_dbm})),
            "channels": d.channels.iter().map(channel_json).collect::<Vec<_>>(),
        })
    }

    fn regions_resolve(&self, p: &Value) -> Result<Value, ApiError> {
        let (Some(lat), Some(lon)) = (p.get("lat").and_then(Value::as_f64), p.get("lon").and_then(Value::as_f64)) else {
            return Err(ApiError::bad("lat and lon are required"));
        };
        if lat.abs() > 90.0 || lon.abs() > 180.0 {
            return Err(ApiError::new("coordinate_range", "lat/lon out of range"));
        }
        Ok(match self.regions.resolve(lat, lon) {
            None => json!({"region": null}),
            Some((r, d)) => {
                let mut j = r.to_json();
                j["distanceKm"] = json!(d);
                json!({"region": j})
            }
        })
    }

    fn unsubscribe(&self, conn: u64, p: &Value) -> Result<Value, ApiError> {
        let mut st = self.state.lock().unwrap();
        let c = st.conns.get_mut(&conn).ok_or_else(|| ApiError::new("internal", "no such connection"))?;
        let id = p.get("subscriptionId").and_then(Value::as_str);
        match id.and_then(|id| c.subs.iter().position(|s| s.id == id)) {
            Some(i) => {
                c.subs.remove(i);
                Ok(json!({}))
            }
            None => Err(ApiError::bad("unknown subscription")),
        }
    }

    fn subscribe(&self, conn: u64, id: &Value, p: &Value) -> Result<(), ApiError> {
        let dev = self.device.read().unwrap().clone();
        let mut st = self.state.lock().unwrap();
        let now = now_ms();
        let c = st.conns.get_mut(&conn).ok_or_else(|| ApiError::new("internal", "no such connection"))?;
        if c.subs.len() >= self.limits.max_subscriptions {
            return Err(ApiError::new("rate_limited", "too many subscriptions"));
        }
        let caps = self.radio_caps();
        let may_raw = self.authorized(&c.public_key).is_some_and(|a| a.permissions.iter().any(|x| x == "raw"));
        let types: HashSet<String> = match p.get("events") {
            None | Some(Value::Null) => localapi::BASE_EVENT_TYPES.iter().map(|s| s.to_string()).collect(),
            Some(Value::Array(a)) => {
                let mut t = HashSet::new();
                for v in a {
                    let s = v.as_str().ok_or_else(|| ApiError::bad("events must be a list of strings"))?;
                    if localapi::FUTURE_EVENT_TYPES.contains(&s) || (s == localapi::RAW_EVENT_TYPE && !caps.raw_rx) {
                        return Err(ApiError::new("unsupported", format!("event type {s} is not available in this build")));
                    }
                    if s == localapi::RAW_EVENT_TYPE {
                        if !may_raw {
                            return Err(ApiError::new("forbidden", "this app has no permission for raw packets"));
                        }
                    } else if !localapi::BASE_EVENT_TYPES.contains(&s) {
                        return Err(ApiError::bad(format!("unknown event type: {s}")));
                    }
                    t.insert(s.to_string());
                }
                t
            }
            _ => return Err(ApiError::bad("events must be a list of strings")),
        };
        let (channel_index, channel_name) = match p.get("channel") {
            None | Some(Value::Null) => (None, None),
            Some(Value::Number(n)) => {
                let slot = n
                    .as_i64()
                    .and_then(|s| u8::try_from(s).ok())
                    .ok_or_else(|| ApiError::bad("channel index must be 0..255"))?;
                let found = dev.channels.iter().find(|c| c.index == slot);
                (Some(slot), found.map(|c| c.name.clone()))
            }
            Some(Value::String(s)) => {
                let ch = resolve_channel(&dev.channels, s)?;
                (Some(ch.index), Some(ch.name.clone()))
            }
            Some(_) => return Err(ApiError::bad("channel must be a name or an index")),
        };
        let max = self.limits.max_filter_entries;
        let data_types = list_param(p, "dataTypes", max, |v| v.as_i64())?;
        if data_types.iter().any(|t| *t <= 0 || *t > 0xFFFF) {
            return Err(ApiError::new("invalid_data_type", "dataTypes must be 1..65535"));
        }
        let data_types: Vec<u16> = data_types.into_iter().map(|t| t as u16).collect();
        let pubkeys = list_param(p, "pubkeys", max, |v| v.as_str().map(str::to_lowercase))?;
        let payload_types = list_param(p, "payloadTypes", max, |v| v.as_i64())?;
        if payload_types.iter().any(|t| !(0..=15).contains(t)) {
            return Err(ApiError::bad("payloadTypes must be 0..15"));
        }
        let since = match p.get("since") {
            None => None,
            Some(v) => Some(localapi::parse_since(v)?),
        };

        let sid = format!("s{}", c.next_sub);
        c.next_sub += 1;
        c.outbox.send_json(&ok_msg(id, json!({"subscriptionId": sid})));

        let sub = Sub {
            id: sid.clone(),
            types,
            channel_index,
            channel_name,
            data_types: data_types.iter().copied().collect(),
            pubkeys: pubkeys.into_iter().collect(),
            payload_types: payload_types.into_iter().map(|t| t as u8).collect(),
        };
        if sub.types.contains("channel.data") {
            if let Some(name) = sub.channel_name.as_deref().filter(|n| !n.is_empty()) {
                if let Err(e) = self.store.note_interest(&c.public_key, name, &data_types) {
                    tracing::warn!("store: interest not saved: {e}");
                }
            }
        }
        if let Some(since) = since {
            // Replayed events, oldest first across both archives.
            let mut replay: Vec<(i64, Value)> = vec![];
            if sub.types.contains("channel.data") {
                let q = ReplayQuery {
                    since_ms: since,
                    channel: sub.channel_name.as_deref(),
                    channel_index: sub.channel_index,
                    data_types: &data_types,
                    now_ms: now,
                    max_age_ms: self.archive_max_age_ms,
                };
                match self.store.replay(&c.public_key, &q) {
                    Ok(frames) => {
                        for f in frames {
                            let meta = f.meta.as_object().cloned().unwrap_or_default();
                            let ev = data_event(&f.channel, f.channel_index, f.data_type, &f.payload, meta, false, f.received_at_ms);
                            replay.push((f.received_at_ms, ev.body));
                        }
                    }
                    Err(e) => tracing::warn!("archive read failed: {e}"),
                }
            }
            if sub.types.contains("channel.text") || sub.types.contains("direct.text") {
                match self.store.replay_texts(since, now - self.archive_max_age_ms) {
                    Ok(rows) => {
                        for r in rows {
                            let kind = if r.kind == "channel.text" { Kind::ChannelText } else { Kind::DirectText };
                            let ev = ApiEvent {
                                kind,
                                channel: r.channel.clone().zip(r.channel_index),
                                data_type: None,
                                pubkey: r.pubkey.clone(),
                                payload_type: None,
                                body: r.body,
                            };
                            if sub.matches(&ev) {
                                replay.push((r.received_at_ms, ev.body));
                            }
                        }
                    }
                    Err(e) => tracing::warn!("text archive read failed: {e}"),
                }
            }
            replay.sort_by_key(|(t, _)| *t);
            for (_, body) in replay {
                c.outbox.send_replay_json(&json!({"type":"event","subscriptionId":sid,"event":body}));
            }
        }
        c.subs.push(sub);
        Ok(())
    }

    // --- sends

    fn region_param(&self, p: &Value) -> Result<Option<String>, ApiError> {
        let raw = match p.get("region") {
            None | Some(Value::Null) => return Ok(None),
            Some(Value::String(s)) if !s.is_empty() && !s.starts_with('!') => s,
            Some(_) => return Err(ApiError::bad("region must be a region name")),
        };
        if self.regions.contains(raw) {
            return Ok(Some(raw.clone()));
        }
        if !localapi::is_region_name(raw) {
            return Err(ApiError::bad("region must be a region name"));
        }
        Err(ApiError::new("unknown_region", format!("no region named {raw}")))
    }

    fn path_param(&self, p: &Value, supported: bool) -> Result<Option<PathSpec>, ApiError> {
        let raw = match p.get("path") {
            None | Some(Value::Null) => return Ok(None),
            Some(Value::String(s)) => s,
            Some(_) => return Err(ApiError::bad("path must be a hex string")),
        };
        if !supported {
            return Err(ApiError::new("unsupported", "this radio cannot send along an explicit path"));
        }
        let bytes = hex::decode(raw).map_err(|_| ApiError::bad("path must be a hex string"))?;
        let hash_size = match p.get("pathHashSize") {
            None | Some(Value::Null) => 1,
            Some(v) => match v.as_i64() {
                Some(n @ 1..=3) => n as u8,
                _ => return Err(ApiError::bad("pathHashSize must be 1, 2 or 3")),
            },
        };
        if bytes.len() % hash_size as usize != 0 {
            return Err(ApiError::bad("path length does not match pathHashSize"));
        }
        // The packet header keeps the hop count in 6 bits and the firmware takes at most 64 path
        // bytes; anything longer would be encoded wrong (64 hops as 0) or overrun into the payload.
        if bytes.len() / hash_size as usize > MAX_PATH_HOPS || bytes.len() > MAX_PATH_BYTES {
            return Err(ApiError::bad(format!(
                "path is too long: at most {MAX_PATH_HOPS} hops and {MAX_PATH_BYTES} bytes"
            )));
        }
        Ok(Some(PathSpec { bytes, hash_size }))
    }

    fn conns_public_key(&self, conn: u64) -> Result<String, ApiError> {
        let st = self.state.lock().unwrap();
        st.conns.get(&conn).map(|c| c.public_key.clone()).ok_or_else(|| ApiError::new("internal", "no such connection"))
    }

    fn connected_channels(&self) -> Result<DeviceCache, ApiError> {
        let d = self.live_device();
        if !d.info.connected {
            return Err(ApiError::new("not_connected", "the radio is not connected"));
        }
        Ok(d)
    }

    fn prepare_send(self: &Arc<Self>, conn: u64, method: &str, p: &Value) -> Handled {
        match self.prepare_send_inner(conn, method, p) {
            Ok(h) => h,
            Err(e) => Handled::Now(Err(e)),
        }
    }

    fn prepare_send_inner(self: &Arc<Self>, conn: u64, method: &str, p: &Value) -> Result<Handled, ApiError> {
        let caps = self.radio_caps();
        enum Announce {
            Data { name: String, index: u8, data_type: u16, payload: Vec<u8> },
            Text { name: String, index: u8, text: String },
            Direct { pubkey: String, text: String },
            None,
        }
        // tx_now (SPEC 8.16): `priority` on channel.sendData.
        let priority = match (method, p.get("priority")) {
            (_, None | Some(Value::Null)) => None,
            ("channel.sendData", Some(Value::String(v))) if v == "normal" || v == "now" => Some(v.clone()),
            ("channel.sendData", Some(_)) => return Err(ApiError::bad("priority must be \"normal\" or \"now\"")),
            (_, Some(_)) => return Err(ApiError::bad("priority is only for channel.sendData")),
        };
        let mut gap_exempt = false;
        let (action, out) = match method {
            "channel.sendData" => {
                let ch = p.get("channel").and_then(Value::as_str).ok_or_else(|| ApiError::bad("channel is required"))?;
                let dev = self.connected_channels()?;
                let ch = resolve_channel(&dev.channels, ch)?.clone();
                let data_type = int_param(p, "dataType")?;
                if data_type <= 0 || data_type > 0xFFFF {
                    return Err(ApiError::new("invalid_data_type", "dataType must be 1..65535"));
                }
                let raw = p.get("payload").and_then(Value::as_str).filter(|s| !s.is_empty());
                let payload = B64_LENIENT
                    .decode(raw.ok_or_else(|| ApiError::bad("payload (base64) is required"))?)
                    .map_err(|_| ApiError::bad("payload is not valid base64"))?;
                if payload.is_empty() {
                    return Err(ApiError::bad("payload (base64) is required"));
                }
                if payload.len() > caps.max_payload {
                    return Err(ApiError::new(
                        "payload_too_large",
                        format!("payload is {} bytes; the limit is {}", payload.len(), caps.max_payload),
                    ));
                }
                gap_exempt = self.limits.min_send_gap_exempt_bytes.is_some_and(|n| payload.len() <= n);
                let region = self.region_param(p)?;
                let path = self.path_param(p, caps.tx_path_data)?;
                if dev.info.firmware_ver_code < 11 {
                    return Err(ApiError::new("unsupported_firmware", "the radio firmware cannot send channel data"));
                }
                (
                    TxAction::ChannelData { channel: ch.index, data_type: data_type as u16, payload: payload.clone(), opts: SendOpts { path, region } },
                    Announce::Data { name: ch.name, index: ch.index, data_type: data_type as u16, payload },
                )
            }
            "channel.sendText" => {
                let ch = p.get("channel").and_then(Value::as_str).ok_or_else(|| ApiError::bad("channel is required"))?;
                let dev = self.connected_channels()?;
                let ch = resolve_channel(&dev.channels, ch)?.clone();
                let text = text_param(p, "text")?;
                let region = self.region_param(p)?;
                let path = self.path_param(p, caps.tx_path_text)?;
                (
                    TxAction::ChannelText { channel: ch.index, text: text.clone(), opts: SendOpts { path, region } },
                    Announce::Text { name: ch.name, index: ch.index, text },
                )
            }
            "direct.sendText" => {
                let pubkey = p.get("pubkey").and_then(Value::as_str).ok_or_else(|| ApiError::bad("pubkey is required"))?.to_lowercase();
                let text = text_param(p, "text")?;
                self.connected_channels()?;
                if !caps.direct_text {
                    return Err(ApiError::new("unsupported", "direct messages are not supported by this radio"));
                }
                (TxAction::DirectText { pubkey: pubkey.clone(), text: text.clone() }, Announce::Direct { pubkey, text })
            }
            "packet.sendRaw" => {
                if !caps.raw_tx {
                    return Err(ApiError::new("unsupported", "this radio cannot send raw packets"));
                }
                let key = self.conns_public_key(conn)?;
                if !self.authorized(&key).is_some_and(|a| a.permissions.iter().any(|x| x == "raw")) {
                    return Err(ApiError::new("forbidden", "this app has no permission for raw packets"));
                }
                let raw = p.get("raw").and_then(Value::as_str).ok_or_else(|| ApiError::bad("raw (hex) is required"))?;
                let raw = hex::decode(raw).map_err(|_| ApiError::bad("raw must be a hex string"))?;
                if raw.is_empty() || raw.len() > 255 {
                    return Err(ApiError::new("payload_too_large", "a packet is 1..255 bytes"));
                }
                self.connected_channels()?;
                (TxAction::Raw { raw }, Announce::None)
            }
            _ => {
                let flood = p.get("flood").and_then(Value::as_bool).unwrap_or(true);
                self.connected_channels()?;
                (TxAction::Advert { flood }, Announce::None)
            }
        };

        let seq = self.reserve_send(conn, gap_exempt)?;
        let hub = self.clone();
        let method = method.to_string();
        Ok(Handled::Later(Box::pin(async move {
            let started = Instant::now();
            let mut action = action;
            let mut out = out;
            if let (TxAction::DirectText { pubkey, .. }, Announce::Direct { pubkey: out_pk, .. }) = (&mut action, &mut out) {
                match hub.resolve_contact(pubkey).await {
                    Ok(full) => {
                        *pubkey = full.clone();
                        *out_pk = full;
                    }
                    Err(e) => {
                        hub.finish_send(conn, seq, false);
                        return Err(e);
                    }
                }
            }
            // Text is announced when it is queued (before the radio answers), like the chat screen.
            if let Announce::Text { name, index, text } = &out {
                hub.emit_outgoing_text(Some((name, *index)), None, text);
            }
            if let Announce::Direct { pubkey, text } = &out {
                hub.emit_outgoing_text(None, Some(pubkey), text);
            }
            let (client, channel, bytes, air_ms) = hub.send_summary(conn, &action);
            let r = hub.tx.submit_with(conn, action, priority.as_deref() == Some("now")).await;
            hub.finish_send(conn, seq, r.is_ok());
            // One line per send for the operator (F11); never the payload or the text.
            let outcome = match &r {
                Ok(_) => "ok".to_string(),
                Err(e) => map_radio_err(e.clone()).code.to_string(),
            };
            tracing::info!(
                client = %client,
                method = %method,
                channel = ?channel,
                bytes,
                airtime_ms = air_ms.round() as u64,
                outcome = %outcome,
                duration_ms = started.elapsed().as_millis() as u64,
                "send"
            );
            match r {
                Ok(sent_at) => {
                    hub.metrics.tx_ok.fetch_add(1, Ordering::Relaxed);
                    if let Announce::Data { name, index, data_type, payload } = out {
                        // Channel data is announced once the radio has accepted the command.
                        hub.emit_outgoing(|at| data_event(&name, index, data_type, &payload, meta_fields(&RxMeta::default(), true), true, at));
                    }
                    let mut res = json!({"queued": true, "sendId": format!("s{seq}"), "sentAt": localapi::iso(sent_at)});
                    if let Some(pr) = priority {
                        res["priority"] = json!(pr);
                    }
                    Ok(res)
                }
                Err(e) => {
                    hub.metrics.tx_failed.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!("send failed: {e}");
                    Err(map_radio_err(e))
                }
            }
        })))
    }

    /// Client name, channel slot, content bytes and estimated airtime of a send, for the log.
    fn send_summary(&self, conn: u64, action: &TxAction) -> (String, Option<u8>, usize, f64) {
        let client = self.state.lock().unwrap().conns.get(&conn).map(|c| c.name.clone()).unwrap_or_default();
        let (channel, bytes) = match action {
            TxAction::ChannelText { channel, text, .. } => (Some(*channel), text.len()),
            TxAction::ChannelData { channel, payload, .. } => (Some(*channel), payload.len()),
            TxAction::DirectText { text, .. } => (None, text.len()),
            TxAction::Advert { .. } => (None, 0),
            TxAction::Raw { raw } => (None, raw.len()),
        };
        let (radio, name_len) = {
            let d = self.device.read().unwrap();
            (d.info.radio.clone(), d.info.name.len())
        };
        let params = Airtime::params_or_fallback(radio);
        (client, channel, bytes, lora_airtime_ms(packet_len(action, name_len), &params))
    }

    async fn resolve_contact(&self, pubkey: &str) -> Result<String, ApiError> {
        let contacts = self.radio.contacts(500).await.map_err(map_radio_err)?;
        let matches: Vec<_> = contacts
            .iter()
            .filter(|c| c.pubkey.eq_ignore_ascii_case(pubkey) || (pubkey.len() >= 12 && c.pubkey.to_lowercase().starts_with(pubkey)))
            .collect();
        match matches.as_slice() {
            [c] => Ok(c.pubkey.to_lowercase()),
            [] => Err(ApiError::new("unknown_contact", "no contact with that pubkey")),
            _ => Err(ApiError::new("unknown_contact", "more than one contact matches that prefix")),
        }
    }

    fn emit_outgoing_text(&self, channel: Option<(&str, u8)>, pubkey: Option<&str>, text: &str) {
        let (name, key) = {
            let d = self.device.read().unwrap();
            (d.info.name.clone(), d.info.pubkey.clone())
        };
        let mut st = self.state.lock().unwrap();
        st.msg_seq += 1;
        let message_id = format!("out-{}", st.msg_seq);
        let at = self.next_received_at(&mut st);
        let sent = localapi::iso(at);
        let ev = match (channel, pubkey) {
            (Some((ch, idx)), _) => ApiEvent {
                kind: Kind::ChannelText,
                channel: Some((ch.into(), idx)),
                data_type: None,
                pubkey: None,
                payload_type: None,
                body: json!({"type":"channel.text","channel":ch,"channelIndex":idx,"senderName":name,
                             "senderKeyHex":key,"text":text,"sentAt":sent,"messageId":message_id,
                             "outgoing":true,"receivedAt":sent}),
            },
            (None, Some(pk)) => ApiEvent {
                kind: Kind::DirectText,
                channel: None,
                data_type: None,
                pubkey: Some(pk.to_string()),
                payload_type: None,
                body: json!({"type":"direct.text","pubkey":pk,"name":null,"text":text,"sentAt":sent,
                             "messageId":message_id,"outgoing":true,"receivedAt":sent}),
            },
            _ => return,
        };
        Self::deliver(&mut st, &ev);
    }

    /// Spends one send from the client's quota (30 per minute, one per 2 s, 8 waiting).
    /// `gap_exempt`: a small channel.sendData (`minSendGapExemptBytes`) may follow closer than the gap.
    fn reserve_send(&self, conn: u64, gap_exempt: bool) -> Result<u64, ApiError> {
        let mut st = self.state.lock().unwrap();
        st.send_seq += 1;
        let seq = st.send_seq;
        let c = st.conns.get_mut(&conn).ok_or_else(|| ApiError::new("internal", "no such connection"))?;
        let now = Instant::now();
        while c.sends.front().is_some_and(|(_, t)| now.duration_since(*t) >= Duration::from_secs(60)) {
            c.sends.pop_front();
        }
        if !gap_exempt && c.sends.back().is_some_and(|(_, t)| now.duration_since(*t) < Duration::from_millis(self.limits.min_send_gap_ms)) {
            return Err(ApiError::new("rate_limited", "sends are too close together"));
        }
        if c.sends.len() >= self.limits.sends_per_minute {
            return Err(ApiError::new("rate_limited", "too many sends in a minute"));
        }
        if c.pending_sends >= self.limits.max_pending_sends {
            return Err(ApiError::new("rate_limited", "too many sends waiting"));
        }
        c.sends.push_back((seq, now));
        c.pending_sends += 1;
        Ok(seq)
    }

    /// A send the radio refused does not count against the quota.
    fn finish_send(&self, conn: u64, seq: u64, accepted: bool) {
        let mut st = self.state.lock().unwrap();
        if let Some(c) = st.conns.get_mut(&conn) {
            c.pending_sends = c.pending_sends.saturating_sub(1);
            if !accepted {
                c.sends.retain(|(s, _)| *s != seq);
            }
        }
    }

    // --- channels.join

    async fn join(self: Arc<Self>, conn: u64, p: &Value) -> Result<Value, ApiError> {
        let name = match p.get("name").and_then(Value::as_str) {
            Some(n) if localapi::is_hashtag_name(n) => n.to_string(),
            _ => return Err(ApiError::new("invalid_params", "name must be a hashtag channel such as #roadstr")),
        };
        let dev = self.connected_channels()?;
        if let Some(c) = dev.channels.iter().find(|c| c.name == name) {
            // Same name, another key: not the hashtag channel the client asked for (SPEC 8.4).
            if c.key_matches_name == Some(false) {
                return Err(ApiError::new("channel_conflict", format!("{name} exists on the radio with another key")));
            }
            return Ok(json!({"index": c.index, "name": name, "created": false}));
        }
        let allowed = if self.join_policy == JoinPolicy::Allow || self.auto_join.contains(&name) {
            true
        } else if self.join_policy == JoinPolicy::Deny {
            false
        } else {
            let (pk, cname, fp) = {
                let st = self.state.lock().unwrap();
                let c = st.conns.get(&conn).ok_or_else(|| ApiError::new("internal", "no such connection"))?;
                (c.public_key.clone(), c.name.clone(), c.fingerprint.clone())
            };
            let kind = ReqKind::Join(name.clone());
            if let Some(code) = self.broker.refusal(&pk, &kind) {
                return Err(ApiError::new(code, "cannot ask the operator now"));
            }
            // Dropping this future (client disconnected) withdraws the request.
            self.broker.ask(kind, &cname, "", &pk, &fp).await.allow
        };
        if !allowed {
            return Err(ApiError::new("denied", format!("the operator did not add {name}")));
        }
        self.connected_channels()?;
        let joined = self.radio.add_hashtag_channel(&name).await.map_err(map_radio_err)?;
        self.refresh_device().await;
        Ok(json!({"index": joined.index, "name": name, "created": joined.created}))
    }

    // --- control (CLI) operations

    pub fn resolve_pairing(&self, fingerprint: &str, allow: bool, permissions: Vec<String>) -> Result<(), String> {
        self.broker.resolve(fingerprint, false, None, Decision { allow, permissions })
    }

    pub fn resolve_join(&self, fingerprint: &str, channel: Option<&str>, allow: bool) -> Result<(), String> {
        self.broker.resolve(fingerprint, true, channel, Decision { allow, permissions: vec![] })
    }

    /// Forgets a stored client, closes its connections (4003 `revoked`), drops its interests and
    /// the frames only it wanted. Returns the number of connections closed.
    pub fn revoke(&self, fingerprint: &str) -> Result<usize, String> {
        let want = localapi::crypto::normalize_fingerprint(fingerprint);
        let rows = self.store.list_clients().map_err(|e| e.to_string())?;
        let Some(row) = rows.iter().find(|r| localapi::crypto::normalize_fingerprint(&r.fingerprint) == want) else {
            let listed = self.allow.iter().any(|a| {
                localapi::crypto::decode_public_key(&a.public_key)
                    .is_some_and(|raw| localapi::crypto::normalize_fingerprint(&localapi::crypto::fingerprint(&raw)) == want)
            });
            return Err(if listed { "that client is in the config allowlist; remove it there".into() } else { "no such client".into() });
        };
        self.store.remove_client(&row.public_key).map_err(|e| e.to_string())?;
        let st = self.state.lock().unwrap();
        let mut n = 0;
        for c in st.conns.values().filter(|c| c.public_key == row.public_key) {
            c.outbox.close(localapi::close::REJECTED, "revoked");
            n += 1;
        }
        Ok(n)
    }

    pub fn clients_json(&self) -> Value {
        let st = self.state.lock().unwrap();
        let online = |pk: &str| st.conns.values().filter(|c| c.public_key == pk).count();
        let mut out = vec![];
        for a in &self.allow {
            let fp = localapi::crypto::decode_public_key(&a.public_key)
                .map(|r| localapi::crypto::fingerprint(&r))
                .unwrap_or_default();
            out.push(json!({"name":a.name,"fingerprint":fp,"permissions":a.permissions,"source":"config","connections":online(&a.public_key)}));
        }
        for r in self.store.list_clients().unwrap_or_default() {
            out.push(json!({"name":r.name,"fingerprint":r.fingerprint,"permissions":r.permissions,
                            "source":"paired","pairedAt":localapi::iso(r.paired_at_ms),"connections":online(&r.public_key)}));
        }
        Value::Array(out)
    }

    pub fn status_json(&self) -> Value {
        let d = self.device.read().unwrap().clone();
        let (connections, clients, dup_direct) = {
            let st = self.state.lock().unwrap();
            let mut clients: Vec<_> = st
                .conns
                .values()
                .map(|c| (c.connected_at, json!({"name": c.name, "fingerprint": c.fingerprint, "connectedSecs": c.connected_at.elapsed().as_secs()})))
                .collect();
            clients.sort_by_key(|(t, _)| *t);
            (st.conns.len(), clients.into_iter().map(|(_, v)| v).collect::<Vec<_>>(), st.dup_direct)
        };
        let m = &self.metrics;
        let pin = self.pin_problem.lock().unwrap().clone();
        let air = self.airtime.snapshot(d.info.radio.as_ref());
        let mut warnings = vec![];
        if self.airtime.mode() == BudgetMode::Off {
            warnings.push("transmit budget is off (tx.budget = \"off\"); the daemon does not limit airtime".to_string());
        }
        warnings.extend(self.extra_warnings.lock().unwrap().iter().cloned());
        let last_error = pin.clone().or_else(|| self.last_error.lock().unwrap().clone());
        json!({
            "state": if pin.is_some() { "pin_mismatch" } else if d.info.connected { "ready" } else { "disconnected" },
            "version": env!("CARGO_PKG_VERSION"),
            "build": BUILD,
            "schema": self.store.schema_version().unwrap_or(-1),
            "warnings": warnings,
            "airtime": {"tx60sMs": air.tx60s_ms.round(), "tx1hMs": air.tx1h_ms.round(),
                        "budgetMs": air.budget_ms.map(f64::round), "budgetRemainingMs": air.remaining_ms.map(f64::round)},
            "mode": self.mode,
            "connected": d.info.connected,
            "name": d.info.name,
            "pubkey": d.info.pubkey,
            "channels": d.channels.iter().map(|c| c.name.clone()).collect::<Vec<_>>(),
            "connections": connections,
            // Names of connected apps: CLI only (`statushttp::public_status` leaves this out).
            "clients": clients,
            "pendingRequests": self.broker.pending_count(),
            "counters": {
                "rxEvents": m.rx_events.load(Ordering::Relaxed),
                "txOk": m.tx_ok.load(Ordering::Relaxed),
                "txFailed": m.tx_failed.load(Ordering::Relaxed),
                "lagged": m.lagged_events.load(Ordering::Relaxed),
                "slowClosed": m.slow_closed.load(Ordering::Relaxed),
                "duplicateDirect": dup_direct,
                "rxUnpinned": m.rx_unpinned.load(Ordering::Relaxed),
            },
            "archiveFrames": self.store.archive_len().unwrap_or(-1),
            "archiveTexts": self.store.text_len().unwrap_or(-1),
            "uptimeSecs": self.started.elapsed().as_secs(),
            "lastError": last_error,
            "radio": self.radio.status(),
        })
    }
}
