//! `CompanionRadio`: the driver for a MeshCore companion firmware over a serial link (DESIGN 4, 9).
//!
//! One supervisor task owns the link. It opens the port, waits for the board to boot (the CP2102
//! resets an ESP32 when the port opens), probes with `DEVICE_QUERY` and `APP_START`, scans the
//! channel slots, mirrors the contacts and then serves API commands, pushes and the offline
//! message queue until the link fails; then it backs off and starts over. The protocol has no
//! request ids, so exactly one command is in flight and every request has a timeout. A command
//! whose answer is late stays in a queue of abandoned commands; the firmware answers in order, so
//! its late answer is recognised and never taken for the next command's (audit F2).
//!
//! Everything below the [`SerialOpener`] is replaceable: tests use `mc_testkit::FakeSerial`.

use async_trait::async_trait;
use mc_packet::{Packet, Route};
use mc_radio::*;
use mc_wire::companion::{self as c, Incoming};
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, WriteHalf};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;

#[derive(Clone, Debug)]
pub struct CompanionCfg {
    /// After opening the port: time for the board to reset and boot (output is discarded).
    pub startup_wait: Duration,
    /// How often `DEVICE_QUERY` is tried before the port is declared "unknown firmware".
    pub probe_attempts: u32,
    pub probe_timeout: Duration,
    /// Every other request.
    pub request_timeout: Duration,
    /// A command that transmits. Without an answer by then the send is `Unconfirmed` (audit F1).
    pub send_timeout: Duration,
    /// How long an abandoned command may still get its late answer (audit F2).
    pub late_reply_window: Duration,
    /// A frame that started but got no more bytes for this long is dropped (audit F14).
    pub frame_idle: Duration,
    /// Start with the offline queue read held until `set_rx_hold(false)` (audit F5): for a hub
    /// that checks the node's identity before anything is read from it.
    pub rx_hold_at_start: bool,
    /// Silence on the line after a timeout, so a late answer does not belong to the next command.
    pub quiet_after_timeout: Duration,
    /// Consecutive timeouts after which the port is closed and reopened.
    pub max_timeouts: u32,
    pub backoff_min: Duration,
    pub backoff_max: Duration,
    /// Heartbeat (`GET_DEVICE_TIME`) interval; a heartbeat without an answer is a wedge.
    pub liveness: Duration,
    /// `MSG_WAITING` without progress for this long is a wedge.
    pub sync_stall: Duration,
    /// Consecutive frames that do not parse before the link counts as wedged.
    pub max_unreadable: u32,
    /// Safety net in case a `MSG_WAITING` push was lost.
    pub queue_poll: Duration,
    /// Retry of a contact sync that stalled.
    pub contacts_retry: Duration,
    /// How long an API command may wait for its turn before it is dropped unsent.
    pub command_deadline: Duration,
    /// `SET_DEVICE_TIME` after the handshake. Changes the node's clock, so it can be switched off.
    pub sync_clock: bool,
    /// Read the node's offline message queue. The read is destructive, so `meshcored probe` leaves it.
    pub read_queue: bool,
    pub app_name: String,
    /// Opens in a row failing with EINVAL before the port counts as wedged (macOS: the USB serial
    /// adapter needs a power cycle).
    pub wedged_after_opens: u32,
    /// Hook run with `sh -c` while the port is wedged (e.g. uhubctl), with back-off.
    pub recover_cmd: Option<String>,
    /// Wait before each hook run; the last one repeats.
    pub recover_backoff: Vec<Duration>,
    pub recover_timeout: Duration,
}

impl Default for CompanionCfg {
    fn default() -> Self {
        CompanionCfg {
            startup_wait: Duration::from_secs(3),
            probe_attempts: 4,
            probe_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(5),
            send_timeout: Duration::from_secs(10),
            late_reply_window: Duration::from_secs(30),
            frame_idle: Duration::from_millis(500),
            rx_hold_at_start: false,
            quiet_after_timeout: Duration::from_millis(200),
            max_timeouts: 3,
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::from_secs(30),
            liveness: Duration::from_secs(30),
            sync_stall: Duration::from_secs(60),
            max_unreadable: 20,
            queue_poll: Duration::from_secs(20),
            contacts_retry: Duration::from_secs(60),
            command_deadline: Duration::from_secs(8),
            sync_clock: true,
            read_queue: true,
            app_name: "meshcored".into(),
            wedged_after_opens: 3,
            recover_cmd: None,
            recover_backoff: [0, 300, 900, 3600].into_iter().map(Duration::from_secs).collect(),
            recover_timeout: Duration::from_secs(60),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    Disconnected,
    Opening,
    Handshake,
    Syncing,
    Ready,
}

impl LinkState {
    pub fn as_str(self) -> &'static str {
        match self {
            LinkState::Disconnected => "disconnected",
            LinkState::Opening => "opening",
            LinkState::Handshake => "handshake",
            LinkState::Syncing => "syncing",
            LinkState::Ready => "ready",
        }
    }
}

/// Radio statistics from `GET_STATS` (ver code >= 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadioStats {
    pub noise_floor_dbm: i16,
    pub last_rssi_dbm: i8,
    pub tx_air_secs: u32,
    pub rx_air_secs: u32,
}

#[derive(Clone)]
struct Chan {
    index: u8,
    name: String,
    secret: [u8; 16],
}

#[derive(Clone)]
struct ContactEntry {
    pubkey: [u8; 32],
    kind: u8,
    name: String,
    last_advert: u32,
}

#[derive(Clone)]
struct NodeFacts {
    name: String,
    pubkey: [u8; 32],
    ver_code: u8,
    firmware: String,
    max_channels: u8,
    max_contacts: u16,
    /// `manual_add_contacts` from the last `SELF_INFO`.
    manual_add: u8,
    radio: RadioParams,
}

/// What the supervisor did about a wedged or failed link (DESIGN 9.2, escalation a to e).
#[derive(Clone, Debug, Default)]
pub struct Health {
    pub wedges: u64,
    pub app_start_retries: u64,
    pub reopens: u64,
    pub hard_resets: u64,
    pub reboots: u64,
    pub last_reason: Option<String>,
    pub last_escalation: Option<String>,
    pub last_escalation_ms: Option<i64>,
    pub last_heartbeat_ok_ms: Option<i64>,
    /// Link attempts in a row that did not reach `Ready`.
    pub failures_in_a_row: u32,
    /// Opens of the port in a row that failed (any reason).
    pub open_failures_in_a_row: u32,
    /// Of those, the last ones in a row that failed with EINVAL.
    pub einval_in_a_row: u32,
    /// The port cannot be opened (EINVAL again and again): the USB adapter needs a power cycle.
    pub port_wedged: bool,
    pub wedged_since_ms: Option<i64>,
    /// Runs of `recover_cmd` during the current wedge.
    pub recover_runs: u64,
    pub last_recover_ms: Option<i64>,
    pub last_recover_result: Option<String>,
}

/// Link diagnostics for `status` (audit F10).
#[derive(Clone, Debug, Default)]
pub struct LinkDiag {
    /// Frames that were late answers to commands that had timed out.
    pub late_replies: u64,
    /// Sends reported as unconfirmed that the node confirmed later.
    pub late_confirmations: u64,
    /// Answers that fit no command (neither the current one nor an abandoned one).
    pub stray_replies: u64,
    /// Pushes with a code the driver does not use.
    pub unknown_pushes: u64,
    /// Frames that do not decode.
    pub undecodable: u64,
    /// Half-read frames dropped after the line went quiet.
    pub partial_frames_dropped: u64,
    /// Queued messages of a text type other than plain (signed, CLI data), read and not published.
    pub dropped_non_plain_texts: u64,
    pub heartbeat_rtt_ms: Option<u64>,
    pub heartbeat_rtt_max_ms: Option<u64>,
    /// Heartbeats answered after more than 2 s.
    pub slow_heartbeats: u64,
    /// Heartbeats (`GET_DEVICE_TIME`) that got no answer in time.
    pub unanswered_heartbeats: u64,
    /// Node clock minus host clock, from the last heartbeat.
    pub clock_skew_secs: Option<i64>,
    /// `PUSH_NEW_ADVERT`: an advert from a node that is not (and did not become) a contact.
    pub new_adverts: u64,
    /// `PUSH_ADVERT`: an advert from a contact, or a node the firmware just added.
    pub known_adverts: u64,
    /// `PUSH_CONTACTS_FULL`: a new node could not be added, the table is full.
    pub contacts_full: u64,
    /// `PUSH_CONTACT_DELETED`: the node overwrote its oldest contact.
    pub contacts_deleted: u64,
}

struct Snapshot {
    health: Health,
    state: LinkState,
    node: Option<NodeFacts>,
    channels: Vec<Chan>,
    contacts: Vec<ContactEntry>,
    contacts_lastmod: u32,
    battery_mv: Option<u32>,
    stats: Option<RadioStats>,
    last_error: Option<String>,
    reconnects: u64,
    /// Sum of unknown pushes, stray replies and undecodable frames (kept for old readers).
    unreadable_frames: u64,
    diag: LinkDiag,
    /// A flood scope may still be set on the node (audit F8). Survives a reopen.
    scope_dirty: bool,
    /// Reading the offline queue is held (audit F5).
    rx_hold: bool,
    /// `GET_AUTOADD_CONFIG`: (type bits, max hops), when the node answered it.
    autoadd: Option<(u8, u8)>,
    /// Contacts on the node, from the last `CONTACTS_START`.
    node_contacts: Option<u32>,
    /// Flood-scope names and keys the hub knows, for `scope` on received packets.
    scope_keys: Vec<(String, [u8; 16])>,
}

struct Shared {
    snap: Mutex<Snapshot>,
    events: broadcast::Sender<RadioEvent>,
    /// Wakes the serving loop when the hold is lifted.
    hold_changed: tokio::sync::Notify,
}

impl Shared {
    fn g(&self) -> std::sync::MutexGuard<'_, Snapshot> {
        self.snap.lock().unwrap()
    }
    fn emit(&self, e: RadioEvent) {
        let _ = self.events.send(e);
    }
    fn set_state(&self, s: LinkState) {
        let changed = {
            let mut g = self.g();
            let changed = g.state != s;
            g.state = s;
            changed
        };
        if changed {
            if self.g().health.port_wedged {
                tracing::debug!("radio link: {}", s.as_str());
            } else {
                tracing::info!("radio link: {}", s.as_str());
            }
            self.emit(RadioEvent::StateChanged);
        }
    }
    fn escalate(&self, what: &str, why: &str) {
        tracing::warn!("radio escalation: {what} ({why})");
        let mut g = self.g();
        let h = &mut g.health;
        match what {
            "app_start" => h.app_start_retries += 1,
            "reopen" => h.reopens += 1,
            "hard_reset" => h.hard_resets += 1,
            "reboot" => h.reboots += 1,
            _ => {}
        }
        h.last_escalation = Some(what.into());
        h.last_escalation_ms = Some(now_ms());
        h.last_reason = Some(why.into());
    }
    fn fail(&self, why: String) {
        tracing::warn!("radio link: {why}");
        self.g().last_error = Some(why);
    }
}

enum Cmd {
    Data { channel: u8, data_type: u16, payload: Vec<u8>, opts: SendOpts },
    Text { channel: u8, text: String, opts: SendOpts },
    Direct { pubkey: String, text: String },
    Advert { flood: bool },
    Raw { raw: Vec<u8> },
    AddChannel { name: String },
    ContactAdd { set: Option<bool> },
    Reboot,
}

enum Done {
    Unit,
    Joined(JoinedChannel),
    Policy(ContactAddPolicy),
}

struct Job {
    cmd: Cmd,
    deadline: Instant,
    reply: oneshot::Sender<Result<Done, RadioError>>,
}

pub struct CompanionRadio {
    shared: Arc<Shared>,
    jobs: mpsc::Sender<Job>,
    cfg: CompanionCfg,
    task: JoinHandle<()>,
}

impl Drop for CompanionRadio {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl CompanionRadio {
    /// Starts the supervisor; the radio is usable (and reports `connected: false`) right away.
    pub fn start(opener: Arc<dyn SerialOpener>, cfg: CompanionCfg) -> CompanionRadio {
        let (events, _) = broadcast::channel(1024);
        let shared = Arc::new(Shared {
            snap: Mutex::new(Snapshot {
                health: Health::default(),
                state: LinkState::Disconnected,
                node: None,
                channels: vec![],
                contacts: vec![],
                contacts_lastmod: 0,
                battery_mv: None,
                stats: None,
                last_error: None,
                reconnects: 0,
                unreadable_frames: 0,
                diag: LinkDiag::default(),
                scope_dirty: false,
                rx_hold: cfg.rx_hold_at_start,
                autoadd: None,
                node_contacts: None,
                scope_keys: vec![],
            }),
            events,
            hold_changed: tokio::sync::Notify::new(),
        });
        let (jobs, rx) = mpsc::channel(64);
        let task = tokio::spawn(supervise(shared.clone(), opener, cfg.clone(), rx));
        CompanionRadio { shared, jobs, cfg, task }
    }

    pub fn state(&self) -> LinkState {
        self.shared.g().state
    }

    pub fn last_error(&self) -> Option<String> {
        self.shared.g().last_error.clone()
    }

    pub fn reconnects(&self) -> u64 {
        self.shared.g().reconnects
    }

    pub fn health(&self) -> Health {
        self.shared.g().health.clone()
    }

    pub fn diag(&self) -> LinkDiag {
        self.shared.g().diag.clone()
    }

    pub fn radio_stats(&self) -> Option<RadioStats> {
        self.shared.g().stats
    }

    /// Waits until the link is `Ready` (or the timeout passes).
    pub async fn wait_ready(&self, timeout: Duration) -> bool {
        let end = Instant::now() + timeout;
        while Instant::now() < end {
            if self.state() == LinkState::Ready {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.state() == LinkState::Ready
    }

    async fn submit(&self, cmd: Cmd) -> Result<Done, RadioError> {
        if self.state() != LinkState::Ready {
            return Err(RadioError::NotConnected);
        }
        let (reply, rx) = oneshot::channel();
        let job = Job { cmd, deadline: Instant::now() + self.cfg.command_deadline, reply };
        self.jobs.send(job).await.map_err(|_| RadioError::NotConnected)?;
        rx.await.unwrap_or(Err(RadioError::NotConnected))
    }

    fn facts_caps(ver: Option<u8>) -> Capabilities {
        let v = ver.unwrap_or(0);
        Capabilities {
            raw_rx: v >= 13,
            raw_tx: v >= 13,
            rx_path: v >= 13,
            rx_meta: v >= 3,
            // CMD_SEND_CHANNEL_DATA takes a path from the start (ver code 11, the same firmware
            // change), so a path is available wherever channel data is.
            tx_path_data: v >= 11,
            // Text along a path: the daemon builds the GRP_TXT packet itself and sends it with
            // CMD_SEND_RAW_PACKET (65), which the firmware has from ver code 13 on.
            tx_path_text: v >= 13,
            direct_text: v >= 3,
            tx_result: false,
            airtime: false,
            duty_cap: false,
            noise_floor: v >= 8,
            // The transport code is in the raw packet (push 0x88), like the receive path.
            rx_scope: v >= 13,
            rx_queued: true,
            reboot: true,
            max_payload: 163,
        }
    }
}

#[async_trait]
impl Radio for CompanionRadio {
    fn mode(&self) -> &'static str {
        "companion"
    }

    fn capabilities(&self) -> Capabilities {
        Self::facts_caps(self.shared.g().node.as_ref().map(|n| n.ver_code))
    }

    fn subscribe(&self) -> broadcast::Receiver<RadioEvent> {
        self.shared.events.subscribe()
    }

    async fn info(&self) -> Result<DeviceInfo, RadioError> {
        let g = self.shared.g();
        Ok(match &g.node {
            Some(n) => DeviceInfo {
                name: n.name.clone(),
                pubkey: hex::encode(n.pubkey),
                firmware_ver_code: n.ver_code as u32,
                connected: g.state == LinkState::Ready,
                battery_mv: g.battery_mv,
                battery_percent: None,
                radio: Some(n.radio.clone()),
            },
            None => DeviceInfo {
                name: String::new(),
                pubkey: String::new(),
                firmware_ver_code: 0,
                connected: false,
                battery_mv: None,
                battery_percent: None,
                radio: None,
            },
        })
    }

    async fn channels(&self) -> Result<Vec<ChannelInfo>, RadioError> {
        let g = self.shared.g();
        if g.state != LinkState::Ready {
            return Ok(vec![]);
        }
        Ok(g.channels.iter().map(channel_info).collect())
    }

    async fn contacts(&self, limit: usize) -> Result<Vec<Contact>, RadioError> {
        let g = self.shared.g();
        let mut v: Vec<&ContactEntry> = g.contacts.iter().collect();
        v.sort_by_key(|c| std::cmp::Reverse(c.last_advert));
        Ok(v.into_iter()
            .take(limit)
            .map(|c| Contact {
                pubkey: hex::encode(c.pubkey),
                name: (!c.name.is_empty()).then(|| c.name.clone()),
                kind: c.kind,
                last_seen: (c.last_advert > 0).then(|| localapi::iso(c.last_advert as i64 * 1000)),
            })
            .collect())
    }

    async fn add_hashtag_channel(&self, name: &str) -> Result<JoinedChannel, RadioError> {
        match self.submit(Cmd::AddChannel { name: name.into() }).await? {
            Done::Joined(j) => Ok(j),
            _ => Err(RadioError::Radio("unexpected reply".into())),
        }
    }

    async fn send_channel_text(&self, channel: u8, text: &str, opts: &SendOpts) -> Result<(), RadioError> {
        self.submit(Cmd::Text { channel, text: text.into(), opts: opts.clone() }).await.map(|_| ())
    }

    async fn send_channel_data(&self, channel: u8, data_type: u16, payload: &[u8], opts: &SendOpts) -> Result<(), RadioError> {
        self.submit(Cmd::Data { channel, data_type, payload: payload.to_vec(), opts: opts.clone() }).await.map(|_| ())
    }

    async fn send_direct_text(&self, pubkey: &str, text: &str) -> Result<(), RadioError> {
        self.submit(Cmd::Direct { pubkey: pubkey.into(), text: text.into() }).await.map(|_| ())
    }

    async fn send_advert(&self, flood: bool) -> Result<(), RadioError> {
        self.submit(Cmd::Advert { flood }).await.map(|_| ())
    }

    fn status(&self) -> Option<serde_json::Value> {
        let g = self.shared.g();
        let h = &g.health;
        Some(serde_json::json!({
            "link": g.state.as_str(),
            "firmware": g.node.as_ref().map(|n| n.firmware.clone()),
            "reconnects": g.reconnects,
            "unreadableFrames": g.unreadable_frames,
            "lateReplies": g.diag.late_replies,
            "lateConfirmations": g.diag.late_confirmations,
            "strayReplies": g.diag.stray_replies,
            "unknownPushes": g.diag.unknown_pushes,
            "undecodable": g.diag.undecodable,
            "partialFramesDropped": g.diag.partial_frames_dropped,
            "droppedNonPlainTexts": g.diag.dropped_non_plain_texts,
            "heartbeatRttMs": g.diag.heartbeat_rtt_ms,
            "heartbeatRttMaxMs": g.diag.heartbeat_rtt_max_ms,
            "slowHeartbeats": g.diag.slow_heartbeats,
            "unansweredHeartbeats": g.diag.unanswered_heartbeats,
            "clockSkewSecs": g.diag.clock_skew_secs,
            "manualAddContacts": g.node.as_ref().map(|n| n.manual_add & 1 != 0),
            "autoaddConfig": g.autoadd.map(|a| a.0),
            "autoaddMaxHops": g.autoadd.map(|a| a.1),
            "contactsOnNode": g.node_contacts,
            "maxContacts": g.node.as_ref().map(|n| n.max_contacts),
            "newAdverts": g.diag.new_adverts,
            "knownAdverts": g.diag.known_adverts,
            "contactsFull": g.diag.contacts_full,
            "contactsDeleted": g.diag.contacts_deleted,
            "scopeDirty": g.scope_dirty,
            "rxHold": g.rx_hold,
            "noiseFloorDbm": g.stats.map(|s| s.noise_floor_dbm),
            "lastRssiDbm": g.stats.map(|s| s.last_rssi_dbm),
            "txAirSecs": g.stats.map(|s| s.tx_air_secs),
            "rxAirSecs": g.stats.map(|s| s.rx_air_secs),
            "wedges": h.wedges,
            "appStartRetries": h.app_start_retries,
            "reopens": h.reopens,
            "hardResets": h.hard_resets,
            "reboots": h.reboots,
            "failuresInARow": h.failures_in_a_row,
            "openFailuresInARow": h.open_failures_in_a_row,
            "portWedged": h.port_wedged,
            "wedgedSince": h.wedged_since_ms.map(localapi::iso),
            "recoverRuns": h.recover_runs,
            "lastRecoverAt": h.last_recover_ms.map(localapi::iso),
            "lastRecoverResult": h.last_recover_result,
            "lastReason": h.last_reason,
            "lastEscalation": h.last_escalation,
            "lastEscalationAt": h.last_escalation_ms.map(localapi::iso),
            "lastHeartbeatOkAt": h.last_heartbeat_ok_ms.map(localapi::iso),
            "lastError": g.last_error,
        }))
    }

    async fn send_raw(&self, raw: &[u8]) -> Result<(), RadioError> {
        self.submit(Cmd::Raw { raw: raw.to_vec() }).await.map(|_| ())
    }

    async fn reboot(&self) -> Result<(), RadioError> {
        self.submit(Cmd::Reboot).await.map(|_| ())
    }

    fn link_up(&self) -> Option<bool> {
        Some(self.state() == LinkState::Ready)
    }

    fn link(&self) -> Option<serde_json::Value> {
        let g = self.shared.g();
        let h = &g.health;
        Some(serde_json::json!({
            "state": if h.port_wedged { "port_wedged" } else { g.state.as_str() },
            "lateReplies": g.diag.late_replies,
            "slowHeartbeats": g.diag.slow_heartbeats,
            "unansweredHeartbeats": g.diag.unanswered_heartbeats,
            "lastHeartbeatOkAt": h.last_heartbeat_ok_ms.map(localapi::iso),
            "heartbeatRttMs": g.diag.heartbeat_rtt_ms,
            "reconnects": g.reconnects,
            "openFailuresInARow": h.open_failures_in_a_row,
            "portWedged": h.port_wedged,
            "wedgedSince": h.wedged_since_ms.map(localapi::iso),
            "recoverRuns": h.recover_runs,
            "lastRecoverAt": h.last_recover_ms.map(localapi::iso),
            "lastRecoverResult": h.last_recover_result,
            "lastError": g.last_error,
        }))
    }

    fn set_scope_names(&self, names: Vec<String>) {
        let mut keys: Vec<(String, [u8; 16])> = vec![];
        for n in names {
            let n = n.trim_start_matches('#').to_string();
            if !n.is_empty() && !keys.iter().any(|(k, _)| *k == n) {
                let key = mc_packet::region_key(&n);
                keys.push((n, key));
            }
        }
        self.shared.g().scope_keys = keys;
    }

    async fn contact_add_policy(&self, set: Option<bool>) -> Result<ContactAddPolicy, RadioError> {
        match self.submit(Cmd::ContactAdd { set }).await? {
            Done::Policy(p) => Ok(p),
            _ => Err(RadioError::Radio("unexpected reply".into())),
        }
    }

    fn set_rx_hold(&self, hold: bool) {
        let changed = {
            let mut g = self.shared.g();
            let changed = g.rx_hold != hold;
            g.rx_hold = hold;
            changed
        };
        if changed {
            tracing::info!("offline queue read {}", if hold { "held" } else { "resumed" });
            self.shared.hold_changed.notify_one();
        }
    }
}

/// MeshCore's public channel key (`PUBLIC_GROUP_PSK` in the companion firmware, base64
/// `izOH6cXN6mrJ5e26oRXNcg==`). `isPublic` follows the key, not the name.
const PUBLIC_GROUP_PSK: [u8; 16] = [
    0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a, 0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72,
];

fn channel_info(c: &Chan) -> ChannelInfo {
    ChannelInfo {
        index: c.index,
        name: c.name.clone(),
        is_public: c.secret == PUBLIC_GROUP_PSK,
        storage_id: format!("companion-{}", c.index),
        key_matches_name: Some(c.secret == mc_packet::hashtag_secret(&c.name)),
    }
}

fn now_secs() -> u32 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(0)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// 0.8x to 1.2x, without a random-number crate (the exact distribution does not matter).
fn jitter(d: Duration) -> Duration {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    d.mul_f64(0.8 + (n % 400) as f64 / 1000.0)
}

// --- supervisor

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Plain open (first start, or a clean restart).
    Plain,
    /// (b) Close and reopen the port.
    Reopen,
    /// (c) RTS/DTR pulse, then wait for the boot.
    HardReset,
    /// (d) `CMD_REBOOT` if the node still answers.
    Reboot,
}

/// Escalation ladder (DESIGN 9.2): a wedge inside a link is first tried with APP_START (a, in the
/// session); a link that fails then gets a reopen (b), a hard reset (c), a reboot command (d), and
/// after that (c) and (d) alternate with exponential back-off. It never gives up.
fn stage_for(failures: u32) -> Stage {
    match failures {
        0 => Stage::Plain,
        1 => Stage::Reopen,
        n if n % 2 == 0 => Stage::HardReset,
        _ => Stage::Reboot,
    }
}

/// macOS answers `open()` with EINVAL ("Invalid argument") for a CP2102 that hung after the node
/// stalled; only a USB power cycle brings it back (incident 2026-11-23).
pub fn is_einval(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(22) || e.kind() == std::io::ErrorKind::InvalidInput || e.to_string().contains("Invalid argument")
}

/// Runs `cmd` with `sh -c`; "ok", "exit N", "timeout" or "failed: ...".
async fn run_recover_cmd(cmd: &str, port: &str, reason: &str, timeout: Duration) -> String {
    let child = tokio::process::Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .env("MESHCORED_PORT", port)
        .env("MESHCORED_REASON", reason)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn();
    let child = match child {
        Ok(c) => c,
        Err(e) => return format!("failed: {e}"),
    };
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Err(_) => "timeout".into(),
        Ok(Err(e)) => format!("failed: {e}"),
        Ok(Ok(out)) if out.status.success() => "ok".into(),
        Ok(Ok(out)) => {
            let err = String::from_utf8_lossy(&out.stderr);
            let tail: String = err.trim().chars().rev().take(200).collect::<Vec<_>>().into_iter().rev().collect();
            if !tail.is_empty() {
                tracing::warn!("recover_cmd stderr: {tail}");
            }
            match out.status.code() {
                Some(c) => format!("exit {c}"),
                None => "killed by a signal".into(),
            }
        }
    }
}

/// The port could not be opened. Counts EINVAL in a row; after `wedged_after_opens` the port is
/// declared wedged (logged once, plainly), and `recover_cmd` runs with back-off.
async fn note_open_failure(shared: &Shared, cfg: &CompanionCfg, port: &str, e: &std::io::Error, next_hook: &mut Option<Instant>) {
    let einval = is_einval(e);
    let newly_wedged = {
        let mut g = shared.g();
        let h = &mut g.health;
        h.open_failures_in_a_row = h.open_failures_in_a_row.saturating_add(1);
        h.einval_in_a_row = if einval { h.einval_in_a_row.saturating_add(1) } else { 0 };
        if !h.port_wedged && einval && h.einval_in_a_row >= cfg.wedged_after_opens.max(1) {
            h.port_wedged = true;
            h.wedged_since_ms = Some(now_ms());
            h.recover_runs = 0;
            true
        } else {
            false
        }
    };
    if newly_wedged {
        tracing::error!(
            "radio port wedged: {port} cannot be opened ({e}) {} times in a row; the USB serial adapter needs a power cycle (unplug the node or switch its USB port off and on){}",
            cfg.wedged_after_opens.max(1),
            if cfg.recover_cmd.is_some() { "; running recover_cmd" } else { "; no recover_cmd configured" }
        );
        shared.emit(RadioEvent::StateChanged);
        *next_hook = Some(Instant::now() + cfg.recover_backoff.first().copied().unwrap_or_default());
    }
    let wedged = shared.g().health.port_wedged;
    let (Some(cmd), true) = (cfg.recover_cmd.as_deref(), wedged) else { return };
    if next_hook.is_some_and(|t| Instant::now() < t) {
        return;
    }
    let runs = shared.g().health.recover_runs;
    tracing::warn!("radio port wedged: running recover_cmd (run {})", runs + 1);
    let res = run_recover_cmd(cmd, port, "port_wedged", cfg.recover_timeout).await;
    tracing::warn!("recover_cmd: {res}");
    let runs = {
        let mut g = shared.g();
        g.health.recover_runs += 1;
        g.health.last_recover_ms = Some(now_ms());
        g.health.last_recover_result = Some(res);
        g.health.recover_runs
    };
    let bo = &cfg.recover_backoff;
    let wait = bo.get(runs as usize).or(bo.last()).copied().unwrap_or(Duration::from_secs(3600));
    *next_hook = Some(Instant::now() + wait);
}

fn note_open_ok(shared: &Shared, port: &str) {
    let mut g = shared.g();
    let h = &mut g.health;
    if h.port_wedged {
        let mins = h.wedged_since_ms.map_or(0, |t| (now_ms() - t) / 60_000);
        tracing::warn!("radio port {port} opens again after {mins} min wedged ({} recover_cmd runs)", h.recover_runs);
    }
    h.open_failures_in_a_row = 0;
    h.einval_in_a_row = 0;
    h.port_wedged = false;
    h.wedged_since_ms = None;
}

async fn supervise(shared: Arc<Shared>, opener: Arc<dyn SerialOpener>, cfg: CompanionCfg, mut jobs: mpsc::Receiver<Job>) {
    let mut backoff = cfg.backoff_min;
    let mut failures: u32 = 0;
    let mut next_hook: Option<Instant> = None;
    let mut last_reminder = Instant::now();
    loop {
        let stage = stage_for(failures);
        let last = shared.g().last_error.clone().unwrap_or_default();
        let wedged = shared.g().health.port_wedged;
        // A wedged port does not open at all: no reopen or reset happens, so none is counted.
        match stage {
            _ if wedged => {}
            Stage::Plain => {}
            Stage::Reopen => shared.escalate("reopen", &last),
            Stage::HardReset => shared.escalate("hard_reset", &last),
            Stage::Reboot => {} // counted when the command is actually sent
        }
        shared.set_state(LinkState::Opening);
        let mut reached = false;
        let outcome = match opener.open(stage == Stage::HardReset).await {
            Err(e) => {
                note_open_failure(&shared, &cfg, &opener.describe(), &e, &mut next_hook).await;
                Err(format!("cannot open {}: {e}", opener.describe()))
            }
            Ok(port) => {
                note_open_ok(&shared, &opener.describe());
                next_hook = None;
                run_link(&shared, port, &cfg, &mut jobs, &mut backoff, stage, &mut reached).await
            }
        };
        // Whatever was waiting for this link cannot be sent now.
        while let Ok(j) = jobs.try_recv() {
            let _ = j.reply.send(Err(RadioError::NotConnected));
        }
        {
            let mut g = shared.g();
            g.channels.clear();
            g.reconnects += 1;
        }
        shared.set_state(LinkState::Disconnected);
        shared.emit(RadioEvent::ChannelsChanged);
        failures = if reached { 0 } else { failures.saturating_add(1) };
        if let Err(why) = outcome {
            if reached {
                failures = 1;
            }
            if shared.g().health.port_wedged {
                // Logged once when the wedge was found; a reminder every 10 minutes after that.
                if last_reminder.elapsed() >= Duration::from_secs(600) {
                    last_reminder = Instant::now();
                    let h = shared.g().health.clone();
                    tracing::warn!(
                        "radio port still wedged since {} ({} opens failed); it needs a USB power cycle",
                        h.wedged_since_ms.map(localapi::iso).unwrap_or_default(),
                        h.open_failures_in_a_row
                    );
                } else {
                    tracing::debug!("radio link: {why}");
                }
                shared.g().last_error = Some(why);
            } else {
                last_reminder = Instant::now();
                shared.fail(why);
            }
        } else if reached {
            failures = 0;
        }
        shared.g().health.failures_in_a_row = failures;
        let wait = jitter(backoff);
        if shared.g().health.port_wedged {
            tracing::debug!("radio link: next attempt in {:.1} s", wait.as_secs_f32());
        } else {
            tracing::info!("radio link: next attempt in {:.1} s", wait.as_secs_f32());
        }
        tokio::time::sleep(wait).await;
        backoff = (backoff * 2).min(cfg.backoff_max);
    }
}

type Reader = mpsc::Receiver<Vec<u8>>;

struct Link {
    wr: WriteHalf<Box<dyn SerialLink>>,
    rx: Reader,
    reader: JoinHandle<()>,
    /// First bytes seen after the open, for the "unknown firmware" message.
    first_bytes: Arc<Mutex<Vec<u8>>>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

async fn run_link(
    shared: &Arc<Shared>,
    port: Box<dyn SerialLink>,
    cfg: &CompanionCfg,
    jobs: &mut mpsc::Receiver<Job>,
    backoff: &mut Duration,
    stage: Stage,
    reached: &mut bool,
) -> Result<(), String> {
    let (mut rd, wr) = tokio::io::split(port);
    let (ftx, frx) = mpsc::channel::<Vec<u8>>(512);
    let first_bytes = Arc::new(Mutex::new(Vec::new()));
    let fb = first_bytes.clone();
    let sh = shared.clone();
    let idle = cfg.frame_idle;
    let reader = tokio::spawn(async move {
        let mut dec = mc_wire::Decoder::new();
        let mut buf = [0u8; 1024];
        loop {
            let read = if dec.has_partial() {
                match tokio::time::timeout(idle, rd.read(&mut buf)).await {
                    Ok(r) => r,
                    Err(_) => {
                        // Audit F14: half a frame and then silence was noise; do not let it eat the next frame.
                        if dec.drop_partial() {
                            sh.g().diag.partial_frames_dropped += 1;
                            tracing::debug!("dropped a partial frame after {} ms of silence", idle.as_millis());
                        }
                        continue;
                    }
                }
            } else {
                rd.read(&mut buf).await
            };
            match read {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    {
                        let mut f = fb.lock().unwrap();
                        let room = 64usize.saturating_sub(f.len());
                        f.extend_from_slice(&buf[..n.min(room)]);
                    }
                    for frame in dec.push(&buf[..n]) {
                        if ftx.send(frame).await.is_err() {
                            return;
                        }
                    }
                }
            }
        }
    });
    let link = Link { wr, rx: frx, reader, first_bytes };
    let mut s = Session {
        shared: shared.clone(),
        cfg: cfg.clone(),
        link,
        timeouts: 0,
        queue_dirty: true,
        dead: None,
        reboot_first: stage == Stage::Reboot,
        unreadable_run: 0,
        sync_stalled_since: None,
        recent_rx: VecDeque::new(),
        seen: VecDeque::new(),
        seen_set: HashSet::new(),
        abandoned: VecDeque::new(),
        late_messages: VecDeque::new(),
        written: false,
        last_rtt: Duration::ZERO,
        backlog: true,
        reboot_pending: false,
    };
    shared.set_state(LinkState::Handshake);
    s.handshake().await?;
    shared.set_state(LinkState::Syncing);
    s.scan_channels().await.map_err(|e| format!("channel scan: {e}"))?;
    shared.emit(RadioEvent::ChannelsChanged);
    shared.set_state(LinkState::Ready);
    *reached = true;
    shared.g().health.failures_in_a_row = 0;
    *backoff = cfg.backoff_min;
    s.serve(jobs).await
}

#[derive(Debug)]
enum ReqErr {
    Timeout,
    /// The link is gone or no longer trustworthy.
    Dead(String),
}

impl std::fmt::Display for ReqErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReqErr::Timeout => write!(f, "the radio did not answer"),
            ReqErr::Dead(w) => write!(f, "{w}"),
        }
    }
}

/// What the answer to a command looks like. Every command may also be answered with `ERR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// `OK` or `SENT`: the `SET_*` and `SEND_*` commands.
    Generic,
    DeviceInfo,
    SelfInfo,
    DeviceTime,
    AutoaddConfig,
    Battery,
    RadioStats,
    /// `GET_CHANNEL` of this slot.
    Channel(u8),
    /// `SYNC_NEXT_MESSAGE`: one queued message or "no more".
    Message,
    /// `GET_CONTACTS`: several frames; `started` once `CONTACTS_START` was seen.
    Contacts { started: bool },
}

impl Expect {
    fn fits(self, i: &Incoming) -> bool {
        use Incoming as I;
        match (self, i) {
            (Expect::Contacts { started: true }, I::Err(_)) => false,
            (_, I::Err(_)) => true,
            (Expect::Generic, I::Ok | I::Sent) => true,
            (Expect::DeviceInfo, I::DeviceInfo(_)) => true,
            (Expect::SelfInfo, I::SelfInfo(_)) => true,
            (Expect::DeviceTime, I::DeviceTime(_)) => true,
            (Expect::AutoaddConfig, I::AutoaddConfig { .. }) => true,
            (Expect::Battery, I::Battery { .. }) => true,
            (Expect::RadioStats, I::RadioStats { .. }) => true,
            (Expect::Channel(n), I::ChannelInfo { idx, .. }) => *idx == n,
            (Expect::Message, I::NoMoreMessages | I::ChannelMsg { .. } | I::ContactMsg { .. } | I::ChannelData { .. }) => true,
            (Expect::Contacts { started: false }, I::ContactsStart(_)) => true,
            (Expect::Contacts { .. }, I::Contact(_) | I::EndOfContacts(_)) => true,
            _ => false,
        }
    }
}

/// What a late answer means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Late {
    Plain,
    /// A command that transmits: a late `OK` means it did go out (it was reported as unconfirmed).
    Send,
    /// `SET_FLOOD_SCOPE` back to none: a late `OK` means the scope is clean again.
    ScopeReset,
}

/// A command whose answer did not come in time (audit F2). The protocol has no request ids, but
/// the firmware answers in order, so its answer, when it comes, is the next frame that fits it.
/// Until then it stays in the line, so that answer is not taken for the next command's.
struct Abandoned {
    code: u8,
    expect: Expect,
    late: Late,
    /// When the command was written.
    sent: Instant,
    /// A late frame for it was seen (the stall is logged once).
    heard: bool,
}

/// More abandoned commands than this and the oldest is forgotten.
const MAX_ABANDONED: usize = 16;

#[derive(Hash, PartialEq, Eq, Clone)]
enum Key {
    Text { idx: u8, timestamp: u32, text: Vec<u8> },
    Data { idx: u8, data_type: u16, data: Vec<u8> },
}

struct ServeState {
    liveness: tokio::time::Interval,
    poll: tokio::time::Interval,
    contacts_due: Option<Instant>,
}

struct Session {
    shared: Arc<Shared>,
    cfg: CompanionCfg,
    link: Link,
    timeouts: u32,
    queue_dirty: bool,
    dead: Option<String>,
    /// Escalation stage (d): ask the node to reboot before the handshake.
    reboot_first: bool,
    /// Frames in a row that did not parse.
    unreadable_run: u32,
    /// Since when queued messages have been announced but cannot be fetched.
    sync_stalled_since: Option<Instant>,
    /// Receive metadata of packets heard (push 0x88), waiting for the queued message that came from them.
    recent_rx: VecDeque<(Key, RxMeta)>,
    seen: VecDeque<[u8; 8]>,
    seen_set: HashSet<[u8; 8]>,
    /// Commands written whose answer is overdue, oldest first (audit F2).
    abandoned: VecDeque<Abandoned>,
    /// Queued messages that came as late answers to `SYNC_NEXT_MESSAGE`; the node has already
    /// removed them from its queue, so they must still be handled.
    late_messages: VecDeque<Incoming>,
    /// The last command reached the serial port (a send that fails after this may be on air).
    written: bool,
    /// Round trip of the last answered request.
    last_rtt: Duration,
    /// The node's offline queue is being drained after a (re)connect and has not been reported
    /// empty yet: what comes out of it now was held, not heard live (`rx_queued`).
    backlog: bool,
    /// `radio.reboot` was written; the session waits for the boot and handshakes again.
    reboot_pending: bool,
}

fn meta_from_len(snr_q: i8, path_len: u8) -> RxMeta {
    let mut m = RxMeta { snr_db: Some(snr_q as f32 / 4.0), ..Default::default() };
    if path_len == c::PATH_FLOOD {
        // Not a flood: it came direct. How far it was routed is not in the frame.
        m.route_type = Some(RouteType::Direct);
    } else if let Some((size, count)) = mc_packet::decode_path_len(path_len) {
        m.route_type = Some(RouteType::Flood);
        m.hops = Some(count as u32);
        m.path_hash_size = Some(size);
    }
    m
}

fn route_type(r: Route) -> RouteType {
    match r {
        Route::TFlood => RouteType::TFlood,
        Route::Flood => RouteType::Flood,
        Route::Direct => RouteType::Direct,
        Route::TDirect => RouteType::TDirect,
    }
}

/// The node's `ERR` answer as an API error.
fn refusal(code: u8) -> RadioError {
    match code {
        c::ERR_NOT_FOUND => RadioError::Radio("the radio does not know that channel or contact".into()),
        c::ERR_TABLE_FULL => RadioError::Radio("the radio's send queue is full".into()),
        c::ERR_ILLEGAL_ARG => RadioError::Radio("the radio rejected the arguments".into()),
        c::ERR_UNSUPPORTED_CMD => RadioError::Unsupported("the firmware does not know this command".into()),
        other => RadioError::Radio(format!("the radio answered error {other}")),
    }
}

/// A failure before anything was transmitted, with the reason the send did not go out.
fn not_sent(e: RadioError, what: &str) -> RadioError {
    match e {
        RadioError::NotConnected => RadioError::NotConnected,
        e => RadioError::Radio(format!("{what} ({e}); not sent")),
    }
}

impl Session {
    fn ver(&self) -> u8 {
        self.shared.g().node.as_ref().map_or(0, |n| n.ver_code)
    }

    async fn write(&mut self, payload: &[u8]) -> Result<(), ReqErr> {
        let w = mc_wire::encode(payload).map_err(|_| ReqErr::Dead("frame too long".into()))?;
        self.link.wr.write_all(&w).await.map_err(|e| ReqErr::Dead(format!("write failed: {e}")))?;
        self.link.wr.flush().await.map_err(|e| ReqErr::Dead(format!("write failed: {e}")))
    }

    /// Waits `quiet` for the line to settle. Pushes are handled, late answers go to their command.
    async fn drain(&mut self, quiet: Duration) {
        loop {
            match tokio::time::timeout(quiet, self.link.rx.recv()).await {
                Ok(Some(f)) => {
                    let inc = c::decode(&f);
                    if inc.is_push() {
                        self.on_push(inc);
                    } else if let Some(inc) = self.route(inc, None) {
                        let _ = self.note_unexpected(&inc, None, false);
                    }
                }
                _ => return,
            }
        }
    }

    /// Next frame within `timeout`, with pushes handled on the way.
    async fn next_non_push(&mut self, end: Instant) -> Result<Incoming, ReqErr> {
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, self.link.rx.recv()).await {
                Err(_) => return Err(ReqErr::Timeout),
                Ok(None) => return Err(ReqErr::Dead("the serial port closed".into())),
                Ok(Some(f)) => {
                    let inc = c::decode(&f);
                    if inc.is_push() {
                        self.on_push(inc);
                    } else {
                        return Ok(inc);
                    }
                }
            }
        }
    }

    fn note_timeout(&mut self) -> ReqErr {
        self.timeouts += 1;
        if self.timeouts >= self.cfg.max_timeouts {
            ReqErr::Dead(format!("{} timeouts in a row", self.timeouts))
        } else {
            ReqErr::Timeout
        }
    }

    /// A non-push frame that belongs to nothing. `toward_wedge`: a long run of them means the
    /// stream is garbage.
    fn note_unexpected(&mut self, inc: &Incoming, during: Option<u8>, toward_wedge: bool) -> Result<(), ReqErr> {
        {
            let mut g = self.shared.g();
            g.unreadable_frames += 1;
            if matches!(inc, Incoming::Unknown { .. }) {
                g.diag.undecodable += 1;
            } else {
                g.diag.stray_replies += 1;
            }
        }
        match (inc, during) {
            (Incoming::Unknown { code, len }, _) => tracing::debug!("skipping a frame that does not decode: code {code}, {len} bytes"),
            (other, Some(cmd)) => tracing::debug!("skipping an unexpected reply during command {cmd}: {:?}", std::mem::discriminant(other)),
            (other, None) => tracing::debug!("unsolicited reply, ignored: {:?}", std::mem::discriminant(other)),
        }
        if !toward_wedge {
            return Ok(());
        }
        self.unreadable_run += 1;
        if self.unreadable_run >= self.cfg.max_unreadable {
            return Err(ReqErr::Dead(format!("{} unreadable frames in a row", self.unreadable_run)));
        }
        Ok(())
    }

    // --- outstanding commands (audit F2)

    fn abandon(&mut self, code: u8, expect: Expect, late: Late, sent: Instant) {
        if self.abandoned.len() >= MAX_ABANDONED {
            self.abandoned.pop_front();
        }
        self.abandoned.push_back(Abandoned { code, expect, late, sent, heard: false });
    }

    fn expire_abandoned(&mut self) {
        let window = self.cfg.late_reply_window;
        while self.abandoned.front().is_some_and(|a| a.sent.elapsed() >= window) {
            let a = self.abandoned.pop_front().unwrap();
            tracing::info!("command {:#04x} never got its answer; given up after {} s", a.code, a.sent.elapsed().as_secs());
        }
    }

    /// Routes a non-push frame. A late answer to an abandoned command is handled here and `None`
    /// returned; anything else comes back for the command in flight (`current`) or as a stray.
    fn route(&mut self, inc: Incoming, current: Option<Expect>) -> Option<Incoming> {
        self.expire_abandoned();
        if self.abandoned.is_empty() {
            return Some(inc);
        }
        match self.abandoned.iter().position(|a| a.expect.fits(&inc)) {
            Some(pos) => {
                // The node answers in order: the commands before this one will not be answered.
                for a in self.abandoned.drain(..pos) {
                    tracing::debug!("command {:#04x} lost its answer", a.code);
                }
                self.consume_late(inc);
                None
            }
            None => {
                if current.is_some_and(|c| c.fits(&inc)) {
                    for a in self.abandoned.drain(..) {
                        tracing::debug!("command {:#04x} lost its answer", a.code);
                    }
                }
                Some(inc)
            }
        }
    }

    /// `inc` is the (or a) late answer to the oldest abandoned command.
    fn consume_late(&mut self, inc: Incoming) {
        let a = self.abandoned.front_mut().expect("an abandoned command");
        let (code, late, waited) = (a.code, a.late, a.sent.elapsed());
        let first = !a.heard;
        a.heard = true;
        let done = match (&mut a.expect, &inc) {
            (Expect::Contacts { started }, Incoming::ContactsStart(_)) => {
                *started = true;
                false
            }
            (Expect::Contacts { .. }, Incoming::Contact(_)) => false,
            _ => true,
        };
        if done {
            self.abandoned.pop_front();
        }
        self.shared.g().diag.late_replies += 1;
        if first {
            tracing::warn!("late answer to command {code:#04x} after {} ms (the node stalled)", waited.as_millis());
        }
        match inc {
            Incoming::Contact(r) => self.upsert_contact(&r),
            Incoming::EndOfContacts(lastmod) => {
                let mut g = self.shared.g();
                g.contacts_lastmod = g.contacts_lastmod.max(lastmod);
            }
            m @ (Incoming::ChannelMsg { .. } | Incoming::ContactMsg { .. } | Incoming::ChannelData { .. }) => self.late_messages.push_back(m),
            Incoming::DeviceTime(t) => self.shared.g().diag.clock_skew_secs = Some(t as i64 - now_secs() as i64),
            Incoming::Ok | Incoming::Sent if late == Late::Send => {
                self.shared.g().diag.late_confirmations += 1;
                tracing::warn!("command {code:#04x} was confirmed late: it was transmitted although it was reported as unconfirmed");
            }
            Incoming::Err(e) if late == Late::Send => {
                tracing::warn!("command {code:#04x} was refused late (error {e}): it was not transmitted")
            }
            Incoming::Ok if late == Late::ScopeReset => self.set_scope_dirty(false),
            _ => {}
        }
    }

    fn scope_dirty(&self) -> bool {
        self.shared.g().scope_dirty
    }

    fn set_scope_dirty(&self, dirty: bool) {
        self.shared.g().scope_dirty = dirty;
    }

    /// One command, one answer, tracked if it times out.
    async fn request(&mut self, cmd: &[u8], timeout: Duration, expect: Expect) -> Result<Incoming, ReqErr> {
        self.request_with(cmd, timeout, expect, Some(Late::Plain)).await
    }

    /// One command, one answer. Frames that are not an answer to it (and not a push, and not a
    /// late answer to an earlier command) are logged and skipped. `late`: what the answer means if
    /// it comes after the timeout; `None` forgets the command (probes while the board boots and
    /// may not have read it at all).
    async fn request_with(&mut self, cmd: &[u8], timeout: Duration, expect: Expect, late: Option<Late>) -> Result<Incoming, ReqErr> {
        self.expire_abandoned();
        self.written = false;
        self.write(cmd).await?;
        self.written = true;
        let sent = Instant::now();
        let end = sent + timeout;
        loop {
            match self.next_non_push(end).await {
                Ok(inc) => {
                    let Some(inc) = self.route(inc, Some(expect)) else { continue };
                    if expect.fits(&inc) {
                        self.timeouts = 0;
                        self.unreadable_run = 0;
                        self.last_rtt = sent.elapsed();
                        return Ok(inc);
                    }
                    let garbage = matches!(inc, Incoming::Unknown { .. });
                    self.note_unexpected(&inc, Some(cmd[0]), garbage)?;
                }
                Err(ReqErr::Timeout) => {
                    if let Some(late) = late {
                        self.abandon(cmd[0], expect, late, sent);
                    }
                    let e = self.note_timeout();
                    if matches!(e, ReqErr::Timeout) {
                        self.drain(self.cfg.quiet_after_timeout).await;
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }
    }

    // --- connection set-up

    async fn handshake(&mut self) -> Result<(), String> {
        // The board is resetting; whatever it prints is not for us.
        tokio::time::sleep(self.cfg.startup_wait).await;
        self.drain(Duration::from_millis(1)).await;
        if self.reboot_first {
            // Escalation (d): a reopen and a hard reset did not help. The firmware sends no answer to
            // CMD_REBOOT, so it is simply sent; if the node ignores it, the next attempt escalates on.
            self.shared.escalate("reboot", "link did not recover with a reopen or a hard reset");
            let _ = self.write(&c::reboot()).await;
            tokio::time::sleep(self.cfg.startup_wait).await;
            self.drain(Duration::from_millis(1)).await;
        }
        let mut info = None;
        for attempt in 1..=self.cfg.probe_attempts.max(1) {
            match self.request_with(&c::device_query(), self.cfg.probe_timeout, Expect::DeviceInfo, None).await {
                Ok(Incoming::DeviceInfo(d)) => {
                    info = Some(d);
                    break;
                }
                Ok(Incoming::Err(code)) => return Err(format!("the firmware refuses DEVICE_QUERY (error {code}); not a companion radio?")),
                Ok(_) => {}
                Err(ReqErr::Timeout) => tracing::debug!("probe {attempt}: no answer"),
                Err(ReqErr::Dead(w)) => return Err(w),
            }
            // Dead only counts in-session timeouts; a probe that failed three times is "unknown".
            self.timeouts = 0;
        }
        let Some(info) = info else {
            let first = hex::encode(&*self.link.first_bytes.lock().unwrap());
            return Err(format!(
                "unknown firmware on the port: no companion answer to DEVICE_QUERY after {} tries (first bytes seen: {})",
                self.cfg.probe_attempts, if first.is_empty() { "none".into() } else { first }
            ));
        };
        let me = match self.request(&c::app_start(&self.cfg.app_name), self.cfg.request_timeout, Expect::SelfInfo).await {
            Ok(Incoming::SelfInfo(s)) => s,
            Ok(other) => return Err(format!("APP_START was refused: {other:?}")),
            Err(e) => return Err(format!("APP_START: {e}")),
        };
        tracing::info!(
            "companion firmware {} (ver code {}) on node '{}', radio {} kHz BW {} Hz SF{} CR{}",
            info.version, info.ver_code, me.name, me.freq_khz, me.bw_hz, me.sf, me.cr
        );
        if info.ver_code < 13 {
            tracing::warn!("firmware ver code {} < 13: no raw packets, no receive path, no channel text along a path", info.ver_code);
        }
        {
            let mut g = self.shared.g();
            g.node = Some(NodeFacts {
                name: me.name.clone(),
                pubkey: me.pubkey,
                ver_code: info.ver_code,
                firmware: info.version.clone(),
                max_channels: info.max_channels,
                max_contacts: info.max_contacts,
                manual_add: me.manual_add_contacts,
                radio: RadioParams {
                    freq_hz: me.freq_khz.saturating_mul(1000),
                    bw_hz: me.bw_hz,
                    sf: me.sf,
                    cr: me.cr,
                    tx_power_dbm: me.tx_power_dbm as i32,
                },
            });
            g.last_error = None;
        }
        if self.cfg.sync_clock {
            // The firmware refuses a time in the past; that is fine, its clock is already ahead.
            let _ = self.request(&c::set_device_time(now_secs()), self.cfg.request_timeout, Expect::Generic).await;
        }
        if let Err(ReqErr::Dead(w)) = self.read_autoadd().await {
            return Err(w);
        }
        tracing::info!(
            "contact auto-add on the node: {}{}",
            if me.manual_add_contacts & 1 != 0 { "off (manual add)" } else { "on" },
            self.shared.g().autoadd.map(|(c, h)| format!(", auto-add config {c:#04x}, max hops {h}")).unwrap_or_default()
        );
        Ok(())
    }

    /// `GET_AUTOADD_CONFIG`, kept for `status`. A firmware without it answers `ERR`; that is fine.
    async fn read_autoadd(&mut self) -> Result<(), ReqErr> {
        match self.request(&c::get_autoadd_config(), self.cfg.request_timeout, Expect::AutoaddConfig).await {
            Ok(Incoming::AutoaddConfig { config, max_hops }) => self.shared.g().autoadd = Some((config, max_hops)),
            Ok(_) | Err(ReqErr::Timeout) => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }

    fn note_self_info(&self, s: &c::SelfInfo) {
        if let Some(n) = self.shared.g().node.as_mut() {
            n.manual_add = s.manual_add_contacts;
        }
    }

    /// `meshcored radio manual-add`: change only `manual_add_contacts` (a 2-byte
    /// `SET_OTHER_PARAMS`), then read the flag back from a fresh `SELF_INFO`.
    async fn contact_add(&mut self, set: Option<bool>) -> Result<Done, RadioError> {
        if let Some(manual) = set {
            self.expect_ok(&c::set_manual_add_contacts(manual)).await?;
            tracing::info!("contact auto-add on the node set {}", if manual { "off (manual add)" } else { "on" });
            match self.request(&c::app_start(&self.cfg.app_name), self.cfg.request_timeout, Expect::SelfInfo).await {
                Ok(Incoming::SelfInfo(s)) => self.note_self_info(&s),
                Ok(Incoming::Err(code)) => return Err(refusal(code)),
                Ok(_) => {}
                Err(e) => return Err(self.map_req_err(e)),
            }
        }
        if let Err(e) = self.read_autoadd().await {
            return Err(self.map_req_err(e));
        }
        let g = self.shared.g();
        let manual = g.node.as_ref().map(|n| n.manual_add & 1 != 0).ok_or(RadioError::NotConnected)?;
        if set.is_some_and(|want| want != manual) {
            return Err(RadioError::Radio(format!("the node answered OK but reports manual add {}", if manual { "on" } else { "off" })));
        }
        Ok(Done::Policy(ContactAddPolicy {
            manual_add: manual,
            autoadd_config: g.autoadd.map(|a| a.0),
            autoadd_max_hops: g.autoadd.map(|a| a.1),
        }))
    }

    /// Reads every channel slot; empty slots (no name, zero key) are skipped. Stops at the first slot
    /// the node does not have. A slot that does not answer is asked twice more; if it still does not,
    /// the scan fails rather than publish a list with channels missing (audit F3), and the mirror
    /// keeps what it had.
    async fn scan_channels(&mut self) -> Result<(), String> {
        let max = self.shared.g().node.as_ref().map_or(0, |n| n.max_channels);
        let mut found = vec![];
        'slots: for idx in 0..max {
            let mut tries = 0;
            loop {
                tries += 1;
                match self.request(&c::get_channel(idx), self.cfg.request_timeout, Expect::Channel(idx)).await {
                    Ok(Incoming::ChannelInfo { idx, name, secret }) => {
                        if !name.is_empty() || secret != [0; 16] {
                            found.push(Chan { index: idx, name, secret });
                        }
                        continue 'slots;
                    }
                    // ERR: the node has no such slot.
                    Ok(_) => break 'slots,
                    Err(ReqErr::Timeout) if tries < 3 => tracing::warn!("channel slot {idx}: no answer, asking again"),
                    Err(ReqErr::Timeout) => return Err(format!("channel slot {idx} did not answer {tries} times; the list would be incomplete")),
                    Err(ReqErr::Dead(w)) => return Err(w),
                }
            }
        }
        self.shared.g().channels = found;
        Ok(())
    }

    /// Mirrors the contacts (incrementally after the first run). A stalled list leaves the mirror
    /// partial and is retried later.
    async fn sync_contacts(&mut self) -> Result<bool, ReqErr> {
        let since = self.shared.g().contacts_lastmod;
        let cmd = c::get_contacts((since > 0).then_some(since));
        self.write(&cmd).await?;
        let sent = Instant::now();
        let mut expect = Expect::Contacts { started: false };
        loop {
            let end = Instant::now() + self.cfg.request_timeout;
            match self.next_non_push(end).await {
                Ok(inc) => {
                    let Some(inc) = self.route(inc, Some(expect)) else { continue };
                    if !expect.fits(&inc) {
                        let garbage = matches!(inc, Incoming::Unknown { .. });
                        self.note_unexpected(&inc, Some(cmd[0]), garbage)?;
                        continue;
                    }
                    match inc {
                        Incoming::Contact(r) => self.upsert_contact(&r),
                        Incoming::ContactsStart(n) => {
                            self.shared.g().node_contacts = Some(n);
                            expect = Expect::Contacts { started: true };
                        }
                        Incoming::EndOfContacts(lastmod) => {
                            let mut g = self.shared.g();
                            g.contacts_lastmod = g.contacts_lastmod.max(lastmod);
                            self.timeouts = 0;
                            return Ok(true);
                        }
                        Incoming::Err(code) => {
                            tracing::warn!("contact list refused (error {code})");
                            return Ok(false);
                        }
                        _ => {}
                    }
                }
                Err(ReqErr::Timeout) => {
                    // The rest of the list may still come; it is then mirrored as a late answer.
                    self.abandon(cmd[0], expect, Late::Plain, sent);
                    let e = self.note_timeout();
                    if matches!(e, ReqErr::Timeout) {
                        tracing::warn!("contact list stalled; the mirror stays partial");
                        self.drain(self.cfg.quiet_after_timeout).await;
                        return Ok(false);
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn upsert_contact(&self, r: &c::ContactRecord) {
        let mut g = self.shared.g();
        let e = ContactEntry { pubkey: r.pubkey, kind: r.kind, name: r.name.clone(), last_advert: r.last_advert };
        match g.contacts.iter_mut().find(|c| c.pubkey == r.pubkey) {
            Some(x) => *x = e,
            None => g.contacts.push(e),
        }
        if let Some(m) = r.lastmod {
            g.contacts_lastmod = g.contacts_lastmod.max(m);
        }
    }

    // --- pushes and received messages

    fn on_push(&mut self, inc: Incoming) {
        match inc {
            Incoming::PushMsgWaiting => self.queue_dirty = true,
            Incoming::PushLogRxData { snr_q, rssi, raw } => self.on_heard(snr_q, rssi, &raw),
            Incoming::PushNewAdvert(r) => {
                self.shared.g().diag.new_adverts += 1;
                self.upsert_contact(&r);
                self.shared.emit(RadioEvent::Advert {
                    pubkey: hex::encode(r.pubkey),
                    name: (!r.name.is_empty()).then(|| r.name.clone()),
                    node_type: r.kind,
                    last_seen_ms: (r.last_advert > 0).then_some(r.last_advert as i64 * 1000),
                });
            }
            Incoming::PushAdvert { pubkey } => {
                let known = {
                    let mut g = self.shared.g();
                    g.diag.known_adverts += 1;
                    g.contacts.iter_mut().find(|c| c.pubkey == pubkey).map(|c| {
                        c.last_advert = now_secs();
                        (c.name.clone(), c.kind)
                    })
                };
                let (name, kind) = known.unwrap_or_default();
                self.shared.emit(RadioEvent::Advert {
                    pubkey: hex::encode(pubkey),
                    name: (!name.is_empty()).then_some(name),
                    node_type: kind,
                    last_seen_ms: Some(now_ms()),
                });
            }
            Incoming::PushContactsFull => self.shared.g().diag.contacts_full += 1,
            Incoming::PushContactDeleted { pubkey } => {
                let mut g = self.shared.g();
                g.diag.contacts_deleted += 1;
                g.contacts.retain(|c| c.pubkey != pubkey);
            }
            Incoming::Unknown { code, len } => {
                let mut g = self.shared.g();
                g.unreadable_frames += 1;
                g.diag.unknown_pushes += 1;
                tracing::debug!("ignoring push {code:#04x} ({len} bytes)");
            }
            _ => {}
        }
    }

    /// A packet the radio heard (0x88): publish it, remember its path for the matching queued message.
    fn on_heard(&mut self, snr_q: i8, rssi: i8, raw: &[u8]) {
        let Ok(pkt) = Packet::parse(raw) else {
            tracing::debug!("heard a packet that does not parse ({} bytes)", raw.len());
            return;
        };
        let hash = pkt.hash();
        let duplicate = !self.seen_set.insert(hash);
        if !duplicate {
            self.seen.push_back(hash);
            if self.seen.len() > 512 {
                if let Some(old) = self.seen.pop_front() {
                    self.seen_set.remove(&old);
                }
            }
        }
        let rt = route_type(pkt.route);
        let transport_code = pkt.transport_codes.map(|c| c[0]);
        let scope = transport_code.and_then(|code| {
            let g = self.shared.g();
            let mut hit = g.scope_keys.iter().filter(|(_, k)| mc_packet::transport_code(k, pkt.payload_type, &pkt.payload) == code);
            match (hit.next(), hit.next()) {
                (Some((name, _)), None) => Some(name.clone()),
                _ => None,
            }
        });
        let meta = RxMeta {
            snr_db: Some(snr_q as f32 / 4.0),
            rssi_dbm: Some(rssi as i32),
            // A direct packet loses a hash per hop: its hop count is unknown (null).
            hops: pkt.route.is_flood().then_some(pkt.hop_count as u32),
            path: Some(pkt.path.clone()),
            path_hash_size: Some(pkt.path_hash_size),
            route_type: Some(rt),
            transport_code,
            scope,
            queued: false,
        };
        if !duplicate && matches!(pkt.payload_type, mc_packet::PAYLOAD_GRP_TXT | mc_packet::PAYLOAD_GRP_DATA) {
            let channels = self.shared.g().channels.clone();
            for ch in channels.iter().filter(|c| mc_packet::channel_hash(&c.secret) == pkt.payload[0]) {
                let Some(plain) = mc_packet::decrypt_group(pkt.payload_type, &pkt.payload, &ch.secret) else { continue };
                let key = match plain {
                    mc_packet::GroupPlain::Text { timestamp, text, .. } => Key::Text { idx: ch.index, timestamp, text },
                    mc_packet::GroupPlain::Data { data_type, data } => Key::Data { idx: ch.index, data_type, data },
                };
                self.recent_rx.push_back((key, meta.clone()));
                if self.recent_rx.len() > 128 {
                    self.recent_rx.pop_front();
                }
                break;
            }
        }
        self.shared.emit(RadioEvent::RawPacket { raw: raw.to_vec(), payload_type: pkt.payload_type, duplicate, meta });
    }

    /// Merges what the queued frame says (SNR, hop count) with what the packet log knows (RSSI, path).
    /// A frame that was not heard live (no 0x88 for it) while the backlog is drained is `queued`.
    fn merged_meta(&mut self, key: &Key, frame_meta: RxMeta) -> RxMeta {
        let Some(pos) = self.recent_rx.iter().position(|(k, _)| k == key) else {
            return RxMeta { queued: self.backlog, ..frame_meta };
        };
        let (_, heard) = self.recent_rx.remove(pos).unwrap();
        RxMeta { snr_db: frame_meta.snr_db.or(heard.snr_db), queued: false, ..heard }
    }

    fn channel_name(&self, idx: u8) -> Option<String> {
        self.shared.g().channels.iter().find(|c| c.index == idx).map(|c| c.name.clone())
    }

    async fn on_queued(&mut self, inc: Incoming) {
        let idx = match &inc {
            Incoming::ChannelMsg { idx, .. } | Incoming::ChannelData { idx, .. } => Some(*idx),
            _ => None,
        };
        if let Some(i) = idx {
            if self.channel_name(i).is_none() {
                // Someone (the phone, the node's own UI) changed the slots while we ran.
                if self.scan_channels().await.is_ok() {
                    self.shared.emit(RadioEvent::ChannelsChanged);
                }
            }
        }
        match inc {
            Incoming::ChannelMsg { snr_q, idx, path_len, txt_type, timestamp, text } => {
                let Some(channel) = self.channel_name(idx) else {
                    tracing::warn!("message for unknown channel slot {idx}, dropped");
                    return;
                };
                if txt_type != 0 {
                    self.note_non_plain(txt_type);
                    return;
                }
                let meta = self.merged_meta(&Key::Text { idx, timestamp, text: text.clone() }, meta_from_len(snr_q, path_len));
                let full = String::from_utf8_lossy(&text).into_owned();
                let (sender, body) = match full.split_once(": ") {
                    Some((s, b)) => (s.to_string(), b.to_string()),
                    None => (String::new(), full.clone()),
                };
                let mut h = Sha256::new();
                h.update([idx]);
                h.update(timestamp.to_le_bytes());
                h.update(&text);
                self.shared.emit(RadioEvent::ChannelText {
                    channel,
                    channel_index: idx,
                    sender_name: sender,
                    sender_key_hex: None,
                    text: body,
                    sent_at_ms: timestamp as i64 * 1000,
                    message_id: hex::encode(&h.finalize()[..8]),
                    meta,
                });
            }
            Incoming::ChannelData { snr_q, idx, path_len, data_type, data } => {
                let Some(channel) = self.channel_name(idx) else {
                    tracing::warn!("data for unknown channel slot {idx}, dropped");
                    return;
                };
                let meta = self.merged_meta(&Key::Data { idx, data_type, data: data.clone() }, meta_from_len(snr_q, path_len));
                self.shared.emit(RadioEvent::ChannelData { channel, channel_index: idx, data_type, payload: data, meta });
            }
            Incoming::ContactMsg { snr_q, prefix, path_len, txt_type, timestamp, text } => {
                if txt_type != 0 {
                    self.note_non_plain(txt_type);
                    return;
                }
                // The frame carries only a 6-byte prefix of the sender's key. A full key is named
                // only when exactly one contact has that prefix (audit F7).
                let known: Vec<([u8; 32], String)> = {
                    let g = self.shared.g();
                    g.contacts.iter().filter(|c| c.pubkey[..6] == prefix).map(|c| (c.pubkey, c.name.clone())).collect()
                };
                let ambiguous = known.len() > 1;
                if ambiguous {
                    tracing::warn!(
                        "direct message from key prefix {} matches {} contacts; the sender is reported as ambiguous",
                        hex::encode(prefix),
                        known.len()
                    );
                }
                // A sender that is not in the mirror, or not unique, is reported by its 6-byte prefix only.
                let (pubkey, name) = match known.as_slice() {
                    [(key, name)] => (hex::encode(key), name.clone()),
                    _ => (hex::encode(prefix), String::new()),
                };
                let mut h = Sha256::new();
                h.update(prefix);
                h.update(timestamp.to_le_bytes());
                h.update(&text);
                self.shared.emit(RadioEvent::DirectText {
                    pubkey,
                    name: (!name.is_empty()).then_some(name),
                    sender_ambiguous: ambiguous,
                    text: String::from_utf8_lossy(&text).into_owned(),
                    sent_at_ms: timestamp as i64 * 1000,
                    message_id: hex::encode(&h.finalize()[..8]),
                    meta: RxMeta { queued: self.backlog, ..meta_from_len(snr_q, path_len) },
                });
            }
            _ => {}
        }
    }

    /// Audit F24: a queued text that is not plain (signed, CLI data) is consumed and not published.
    fn note_non_plain(&self, txt_type: u8) {
        self.shared.g().diag.dropped_non_plain_texts += 1;
        tracing::debug!("queued message of text type {txt_type} dropped (only plain text is published)");
    }

    /// Handles queued messages that arrived as late answers.
    async fn handle_late_messages(&mut self) {
        while let Some(m) = self.late_messages.pop_front() {
            self.on_queued(m).await;
        }
    }

    fn rx_held(&self) -> bool {
        self.shared.g().rx_hold
    }

    /// Empties the node's offline queue (destructive on the node, so each message is handled at once).
    /// Client commands that arrive in between go first.
    async fn drain_queue(&mut self, jobs: &mut mpsc::Receiver<Job>) -> Result<(), ReqErr> {
        if !self.cfg.read_queue {
            self.queue_dirty = false;
            return Ok(());
        }
        for _ in 0..256 {
            if self.rx_held() {
                // `queue_dirty` stays set: the read resumes when the hold is lifted.
                return Ok(());
            }
            self.queue_dirty = false;
            match self.request(&c::sync_next_message(), self.cfg.request_timeout, Expect::Message).await {
                Ok(Incoming::NoMoreMessages) => {
                    self.sync_stalled_since = None;
                    self.backlog = false;
                    if !self.queue_dirty {
                        return Ok(());
                    }
                }
                Ok(Incoming::Err(code)) => {
                    tracing::warn!("SYNC_NEXT_MESSAGE refused (error {code})");
                    return Ok(());
                }
                Ok(inc) => {
                    self.sync_stalled_since = None;
                    self.on_queued(inc).await
                }
                Err(ReqErr::Timeout) => {
                    // A message that comes late is still handled (`late_messages`); ask again later.
                    self.queue_dirty = true;
                    let since = *self.sync_stalled_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= self.cfg.sync_stall {
                        return Err(ReqErr::Dead(format!("message sync stalled for {} s", since.elapsed().as_secs())));
                    }
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
            self.handle_late_messages().await;
            while let Ok(job) = jobs.try_recv() {
                self.run_job(job).await;
                if let Some(w) = &self.dead {
                    return Err(ReqErr::Dead(w.clone()));
                }
            }
        }
        // More than 256 in one go: pick up the rest on the next turn.
        self.queue_dirty = true;
        Ok(())
    }

    // --- serving

    async fn serve(&mut self, jobs: &mut mpsc::Receiver<Job>) -> Result<(), String> {
        let mut st = ServeState {
            liveness: tokio::time::interval(self.cfg.liveness),
            poll: tokio::time::interval(self.cfg.queue_poll),
            contacts_due: Some(Instant::now()),
        };
        st.liveness.reset();
        st.poll.reset();
        loop {
            match self.step(jobs, &mut st).await {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(reason) => {
                    // Escalation (a): same port, new APP_START and a fresh sync.
                    if !self.recover(&reason).await {
                        return Err(reason);
                    }
                    st.contacts_due = Some(Instant::now());
                }
            }
        }
    }

    /// Stage (a). The link looks wedged (commands time out, frames do not parse, sync is stuck):
    /// say APP_START again and re-read the channels. `connected` is false while this runs.
    async fn recover(&mut self, reason: &str) -> bool {
        {
            let mut g = self.shared.g();
            g.health.wedges += 1;
        }
        self.shared.escalate("app_start", reason);
        self.shared.set_state(LinkState::Syncing);
        self.timeouts = 0;
        self.unreadable_run = 0;
        self.dead = None;
        self.drain(self.cfg.quiet_after_timeout).await;
        let ok = match self.request(&c::app_start(&self.cfg.app_name), self.cfg.request_timeout, Expect::SelfInfo).await {
            Ok(Incoming::SelfInfo(s)) => {
                self.note_self_info(&s);
                true
            }
            _ => false,
        };
        if ok && self.scan_channels().await.is_ok() {
            if self.scope_dirty() {
                // Audit F8: a region-scoped send left the scope set; put it back before serving.
                if let Err(e) = self.reset_scope().await {
                    tracing::warn!("flood scope still not reset ({e}); the next send tries again");
                }
            }
            self.sync_stalled_since = None;
            self.queue_dirty = true;
            self.backlog = true;
            self.shared.emit(RadioEvent::ChannelsChanged);
            self.shared.set_state(LinkState::Ready);
            true
        } else {
            false
        }
    }

    /// One pass of the serving loop. `Ok(false)` = stop (the daemon is shutting down).
    async fn step(&mut self, jobs: &mut mpsc::Receiver<Job>, st: &mut ServeState) -> Result<bool, String> {
        if let Some(w) = self.dead.take() {
            return Err(w);
        }
        if !self.late_messages.is_empty() {
            self.handle_late_messages().await;
            return Ok(true);
        }
        if self.queue_dirty && !self.rx_held() {
            self.drain_queue(jobs).await.map_err(|e| e.to_string())?;
            return Ok(true);
        }
        if st.contacts_due.is_some_and(|t| t <= Instant::now()) {
            st.contacts_due = match self.sync_contacts().await {
                Ok(true) => None,
                Ok(false) => Some(Instant::now() + self.cfg.contacts_retry),
                Err(e) => return Err(e.to_string()),
            };
            return Ok(true);
        }
        let retry_in = st.contacts_due.map(|t| t.saturating_duration_since(Instant::now())).unwrap_or(Duration::from_secs(3600));
        let due = st.contacts_due.is_some();
        let shared = self.shared.clone();
        tokio::select! {
            biased;
            job = jobs.recv() => match job {
                Some(job) => self.run_job(job).await,
                None => return Ok(false),
            },
            frame = self.link.rx.recv() => match frame {
                None => return Err("the serial port closed".into()),
                Some(f) => {
                    let inc = c::decode(&f);
                    if inc.is_push() {
                        self.on_push(inc);
                    } else if let Some(inc) = self.route(inc, None) {
                        // Noise or an answer nobody asked for; a long run of them means the stream is garbage.
                        self.note_unexpected(&inc, None, true).map_err(|e| e.to_string())?;
                    }
                }
            },
            _ = st.liveness.tick() => self.check_alive().await.map_err(|e| e.to_string())?,
            _ = st.poll.tick() => self.queue_dirty = true,
            _ = shared.hold_changed.notified() => {}
            _ = tokio::time::sleep(retry_in), if due => {}
        }
        Ok(true)
    }

    /// A heartbeat answer: record the round trip and the node's clock (audit F10).
    fn note_heartbeat(&mut self, node_time: u32) {
        let rtt = self.last_rtt.as_millis() as u64;
        let mut g = self.shared.g();
        g.health.last_heartbeat_ok_ms = Some(now_ms());
        let d = &mut g.diag;
        d.heartbeat_rtt_ms = Some(rtt);
        d.heartbeat_rtt_max_ms = Some(d.heartbeat_rtt_max_ms.unwrap_or(0).max(rtt));
        if rtt > 2000 {
            d.slow_heartbeats += 1;
        }
        d.clock_skew_secs = Some(node_time as i64 - now_secs() as i64);
    }

    /// Heartbeat every `liveness`: `GET_DEVICE_TIME` must be answered; battery and (ver >= 8) radio
    /// stats ride along. No answer to the heartbeat is a wedge.
    async fn check_alive(&mut self) -> Result<(), ReqErr> {
        match self.request(&c::get_device_time(), self.cfg.request_timeout, Expect::DeviceTime).await {
            Ok(Incoming::DeviceTime(t)) => self.note_heartbeat(t),
            Ok(_) => {}
            Err(ReqErr::Timeout) => {
                self.shared.g().diag.unanswered_heartbeats += 1;
                // One silent heartbeat is not yet a wedge: ask once more. If that answers, the first
                // answer was lost or late (a late one is logged with the stall) and nothing needs resetting.
                tracing::warn!("heartbeat unanswered after {:?}; asking once more", self.cfg.request_timeout);
                match self.request(&c::get_device_time(), self.cfg.request_timeout, Expect::DeviceTime).await {
                    Ok(Incoming::DeviceTime(t)) => {
                        self.note_heartbeat(t);
                        tracing::warn!("the second heartbeat was answered; the node is alive, no escalation");
                    }
                    Ok(_) => {}
                    Err(ReqErr::Timeout) => {
                        self.shared.g().diag.unanswered_heartbeats += 1;
                        return Err(ReqErr::Dead("heartbeat without an answer (twice)".into()));
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
        match self.request(&c::get_battery(), self.cfg.request_timeout, Expect::Battery).await {
            Ok(Incoming::Battery { millivolts }) => self.shared.g().battery_mv = Some(millivolts as u32),
            Ok(_) | Err(ReqErr::Timeout) => {}
            Err(e) => return Err(e),
        }
        if self.ver() >= 8 {
            match self.request(&c::get_radio_stats(), self.cfg.request_timeout, Expect::RadioStats).await {
                Ok(Incoming::RadioStats { noise_floor_dbm, last_rssi_dbm, tx_air_secs, rx_air_secs, .. }) => {
                    self.shared.g().stats = Some(RadioStats { noise_floor_dbm, last_rssi_dbm, tx_air_secs, rx_air_secs });
                }
                Ok(_) | Err(ReqErr::Timeout) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    async fn run_job(&mut self, job: Job) {
        if Instant::now() > job.deadline {
            // The caller gave up already; sending now would transmit something it believes failed.
            tracing::warn!("a command waited too long for the radio and was dropped unsent");
            let _ = job.reply.send(Err(RadioError::Radio("waited too long for the radio; not sent".into())));
            return;
        }
        let r = self.exec(job.cmd).await;
        let _ = job.reply.send(r);
        if self.reboot_pending {
            self.reboot_pending = false;
            self.after_reboot().await;
        }
    }

    /// After `radio.reboot`: not connected while the node boots, then the handshake and channel
    /// scan again on the same port. A node that does not come back ends the link (the supervisor
    /// reopens it).
    async fn after_reboot(&mut self) {
        {
            let mut g = self.shared.g();
            g.health.reboots += 1;
            g.health.last_escalation = Some("reboot".into());
            g.health.last_escalation_ms = Some(now_ms());
            g.health.last_reason = Some("radio.reboot".into());
        }
        tracing::warn!("node rebooted by command (radio.reboot); waiting for it to boot");
        self.shared.set_state(LinkState::Handshake);
        // The node forgot every command it had not answered, and its flood scope.
        self.abandoned.clear();
        self.late_messages.clear();
        self.timeouts = 0;
        self.unreadable_run = 0;
        self.set_scope_dirty(false);
        self.reboot_first = false;
        let r = match self.handshake().await {
            Ok(()) => {
                self.shared.set_state(LinkState::Syncing);
                self.scan_channels().await.map_err(|e| format!("channel scan: {e}"))
            }
            Err(e) => Err(e),
        };
        match r {
            Ok(()) => {
                self.sync_stalled_since = None;
                self.queue_dirty = true;
                self.backlog = true;
                self.shared.emit(RadioEvent::ChannelsChanged);
                self.shared.set_state(LinkState::Ready);
                tracing::info!("node back after the reboot");
            }
            Err(e) => self.dead = Some(format!("the node did not come back after radio.reboot: {e}")),
        }
    }

    fn map_req_err(&mut self, e: ReqErr) -> RadioError {
        match e {
            ReqErr::Timeout => RadioError::Radio("the radio did not answer".into()),
            ReqErr::Dead(w) => {
                self.dead = Some(w);
                RadioError::NotConnected
            }
        }
    }

    /// Sends one command that does not transmit and expects `OK`.
    async fn expect_ok(&mut self, cmd: &[u8]) -> Result<(), RadioError> {
        match self.request(cmd, self.cfg.request_timeout, Expect::Generic).await {
            Ok(Incoming::Ok | Incoming::Sent) => Ok(()),
            Ok(Incoming::Err(code)) => Err(refusal(code)),
            Ok(other) => Err(RadioError::Radio(format!("unexpected answer: {other:?}"))),
            Err(e) => Err(self.map_req_err(e)),
        }
    }

    /// A command that transmits (audit F1). Its answer confirms it; without one, once it was
    /// written, it may be on air: that is `Unconfirmed`, not a plain failure. A late answer is
    /// still recognised (`Late::Send`) and logged.
    async fn expect_sent(&mut self, cmd: &[u8]) -> Result<(), RadioError> {
        match self.request_with(cmd, self.cfg.send_timeout, Expect::Generic, Some(Late::Send)).await {
            Ok(Incoming::Ok | Incoming::Sent) => Ok(()),
            Ok(Incoming::Err(code)) => Err(refusal(code)),
            Ok(other) => Err(RadioError::Radio(format!("unexpected answer: {other:?}"))),
            Err(e) => {
                let written = self.written;
                let why = e.to_string();
                if let ReqErr::Dead(w) = e {
                    self.dead = Some(w);
                }
                if written {
                    tracing::warn!("send written, no answer within {} ms ({why}); it may have been transmitted", self.cfg.send_timeout.as_millis());
                    Err(RadioError::Unconfirmed(format!("the radio did not confirm the send ({why}); it may have been transmitted")))
                } else {
                    tracing::warn!("send not written: {why}");
                    Err(RadioError::NotConnected)
                }
            }
        }
    }

    /// `SET_FLOOD_SCOPE` back to none; clears `scope_dirty` once confirmed.
    async fn reset_scope(&mut self) -> Result<(), RadioError> {
        match self.request_with(&c::set_flood_scope(None), self.cfg.request_timeout, Expect::Generic, Some(Late::ScopeReset)).await {
            Ok(Incoming::Ok | Incoming::Sent) => {
                self.set_scope_dirty(false);
                Ok(())
            }
            Ok(Incoming::Err(code)) => Err(refusal(code)),
            Ok(other) => Err(RadioError::Radio(format!("unexpected answer: {other:?}"))),
            Err(e) => Err(self.map_req_err(e)),
        }
    }

    /// Runs a transmitting command, with the region's flood scope set if there is one, and puts
    /// the scope back afterwards. A scope that could not be put back is reset before the next
    /// send; if that fails, the send is refused rather than flooded into the old region (audit F8).
    async fn transmit(&mut self, region: &Option<String>, cmd: Vec<u8>) -> Result<(), RadioError> {
        if self.scope_dirty() {
            self.reset_scope().await.map_err(|e| not_sent(e, "the flood scope of an earlier send could not be reset"))?;
        }
        let Some(name) = region else { return self.expect_sent(&cmd).await };
        let key = mc_packet::region_key(name);
        match self.request(&c::set_flood_scope(Some(&key)), self.cfg.request_timeout, Expect::Generic).await {
            Ok(Incoming::Err(code)) => return Err(refusal(code)),
            Ok(_) => self.set_scope_dirty(true),
            Err(e) => {
                // It may have been set; the next send puts it back first.
                self.set_scope_dirty(true);
                let e = self.map_req_err(e);
                return Err(not_sent(e, "setting the flood scope was not confirmed"));
            }
        }
        let r = self.expect_sent(&cmd).await;
        if self.dead.is_none() {
            if let Err(e) = self.reset_scope().await {
                tracing::warn!("could not reset the flood scope ({e}); the next send resets it first");
            }
        }
        r
    }

    /// `channel.sendText` with an explicit path (DESIGN 5.5): the firmware cannot do it, so the
    /// daemon builds the GRP_TXT packet with the channel secret and sends it with `CMD_SEND_RAW_PACKET`.
    async fn text_along_path(&mut self, channel: u8, text: &str, path: &mc_radio::PathSpec, region: &Option<String>) -> Result<Done, RadioError> {
        if self.ver() < 13 {
            return Err(RadioError::Unsupported("this firmware cannot send raw packets (needs ver code 13)".into()));
        }
        if region.is_some() {
            return Err(RadioError::Unsupported("a region together with a path is not supported for text".into()));
        }
        let (secret, name) = {
            let g = self.shared.g();
            let secret = g.channels.iter().find(|c| c.index == channel).map(|c| c.secret);
            (secret, g.node.as_ref().map(|n| n.name.clone()).unwrap_or_default())
        };
        let secret = secret.ok_or_else(|| RadioError::Radio("the radio does not know that channel".into()))?;
        let full = format!("{name}: {text}");
        // MAX_TEXT_LEN is 160 for the whole "name: text".
        if full.len() > 160 {
            return Err(RadioError::TooLarge(format!("text is {} bytes; with the sender name the limit is {}", text.len(), 160 - name.len() - 2)));
        }
        let raw = mc_packet::build_group_text_packet(&secret, now_secs(), &full, Some((&path.bytes, path.hash_size)))
            .map_err(|e| RadioError::Radio(format!("cannot build the packet: {e:?}")))?;
        self.transmit(&None, c::send_raw_packet(1, &raw)).await.map(|_| Done::Unit)
    }

    /// `channels.join`: the hashtag channel in the first free slot. The mirror may be stale (a
    /// partial scan, the phone changed a slot), so the slot is read before it is written and an
    /// occupied one is never overwritten (audit F3).
    async fn add_channel(&mut self, name: String) -> Result<Done, RadioError> {
        let secret = mc_packet::hashtag_secret(&name);
        let max = self.shared.g().node.as_ref().map_or(0, |n| n.max_channels);
        loop {
            let existing = self.shared.g().channels.clone();
            if let Some(ch) = existing.iter().find(|c| c.name == name) {
                return if ch.secret == secret {
                    Ok(Done::Joined(JoinedChannel { index: ch.index, created: false }))
                } else {
                    Err(RadioError::ChannelConflict)
                };
            }
            let free = (0..max).find(|i| !existing.iter().any(|c| c.index == *i)).ok_or(RadioError::NoFreeSlot)?;
            match self.request(&c::get_channel(free), self.cfg.request_timeout, Expect::Channel(free)).await {
                Ok(Incoming::ChannelInfo { name: n, secret: s, .. }) if n.is_empty() && s == [0; 16] => {
                    self.expect_ok(&c::set_channel(free, &name, &secret)).await?;
                    let mut g = self.shared.g();
                    g.channels.push(Chan { index: free, name, secret });
                    g.channels.sort_by_key(|c| c.index);
                    drop(g);
                    self.shared.emit(RadioEvent::ChannelsChanged);
                    return Ok(Done::Joined(JoinedChannel { index: free, created: true }));
                }
                Ok(Incoming::ChannelInfo { idx, name: n, secret: s }) => {
                    // The mirror missed this one: learn it and look further.
                    tracing::warn!("channel slot {idx} is in use ('{n}') although the mirror had it free; not overwritten");
                    let mut g = self.shared.g();
                    g.channels.push(Chan { index: idx, name: n, secret: s });
                    g.channels.sort_by_key(|c| c.index);
                    drop(g);
                    self.shared.emit(RadioEvent::ChannelsChanged);
                }
                Ok(Incoming::Err(code)) => return Err(refusal(code)),
                Ok(other) => return Err(RadioError::Radio(format!("unexpected answer: {other:?}"))),
                Err(e) => {
                    let e = self.map_req_err(e);
                    return Err(not_sent(e, "the free slot could not be checked"));
                }
            }
        }
    }

    async fn exec(&mut self, cmd: Cmd) -> Result<Done, RadioError> {
        let ver = self.ver();
        match cmd {
            Cmd::Data { channel, data_type, payload, opts } => {
                if ver < 11 {
                    return Err(RadioError::UnsupportedFirmware);
                }
                if payload.len() > 163 {
                    return Err(RadioError::TooLarge(format!("payload is {} bytes; the limit is 163", payload.len())));
                }
                let (path_len, path) = match &opts.path {
                    None => (c::PATH_FLOOD, vec![]),
                    Some(p) if p.bytes.is_empty() => (0, vec![]),
                    Some(p) => {
                        let size = p.hash_size.max(1) as usize;
                        let count = u8::try_from(p.bytes.len() / size).ok().filter(|_| p.bytes.len() % size == 0);
                        let len = count.and_then(|n| mc_packet::encode_path_len(p.hash_size, n)).ok_or_else(|| {
                            RadioError::TooLarge(format!("path of {} bytes with {}-byte hashes: at most 63 hops and 64 bytes", p.bytes.len(), p.hash_size))
                        })?;
                        (len, p.bytes.clone())
                    }
                };
                let frame = c::send_channel_data(channel, path_len, &path, data_type, &payload);
                self.transmit(&opts.region, frame).await.map(|_| Done::Unit)
            }
            Cmd::Text { channel, text, opts } => {
                let name_len = self.shared.g().node.as_ref().map_or(0, |n| n.name.len());
                if let Some(path) = &opts.path {
                    return self.text_along_path(channel, &text, path, &opts.region).await;
                }
                // MAX_TEXT_LEN is 160 and the firmware prepends "name: ".
                if name_len + 2 + text.len() > 160 {
                    return Err(RadioError::TooLarge(format!("text is {} bytes; with the sender name the limit is {}", text.len(), 160 - name_len - 2)));
                }
                let frame = c::send_channel_text(channel, now_secs(), &text);
                self.transmit(&opts.region, frame).await.map(|_| Done::Unit)
            }
            Cmd::Direct { pubkey, text } => {
                let key = hex::decode(&pubkey).ok().filter(|k| k.len() >= 6).ok_or_else(|| RadioError::Radio("not a public key".into()))?;
                if text.len() > 160 {
                    return Err(RadioError::TooLarge(format!("text is {} bytes; the limit is 160", text.len())));
                }
                let prefix: [u8; 6] = key[..6].try_into().unwrap();
                self.transmit(&None, c::send_direct_text(&prefix, now_secs(), &text)).await.map(|_| Done::Unit)
            }
            Cmd::Advert { flood } => self.transmit(&None, c::send_self_advert(flood)).await.map(|_| Done::Unit),
            Cmd::Raw { raw } => {
                if ver < 13 {
                    return Err(RadioError::Unsupported("this firmware cannot send raw packets (needs ver code 13)".into()));
                }
                let pkt = Packet::parse(&raw).map_err(|e| RadioError::Radio(format!("not a valid packet: {e:?}")))?;
                // Do not speak for another identity under this radio.
                if let Some(pk) = pkt.advert_pubkey() {
                    let mine = self.shared.g().node.as_ref().map(|n| n.pubkey);
                    if mine.as_ref().map(|m| &m[..]) != Some(pk) {
                        return Err(RadioError::Unsupported("an ADVERT for another identity is not sent".into()));
                    }
                }
                self.transmit(&None, c::send_raw_packet(1, &raw)).await.map(|_| Done::Unit)
            }
            Cmd::AddChannel { name } => self.add_channel(name).await,
            Cmd::ContactAdd { set } => self.contact_add(set).await,
            Cmd::Reboot => {
                // The firmware answers CMD_REBOOT with nothing; written is all there is to confirm.
                self.write(&c::reboot()).await.map_err(|e| self.map_req_err(e))?;
                self.reboot_pending = true;
                Ok(Done::Unit)
            }
        }
    }
}

impl CompanionCfg {
    pub fn from_radio(r: &crate::config::RadioCfg) -> CompanionCfg {
        let ms = Duration::from_millis;
        CompanionCfg {
            startup_wait: ms(r.startup_wait_ms),
            request_timeout: ms(r.request_timeout_ms),
            send_timeout: ms(r.send_timeout_ms),
            liveness: ms(r.heartbeat_ms),
            max_timeouts: r.max_timeouts.max(1),
            sync_stall: ms(r.sync_stall_ms),
            max_unreadable: r.max_unreadable_frames.max(1),
            backoff_min: ms(r.backoff_min_ms),
            backoff_max: ms(r.backoff_max_ms),
            sync_clock: r.sync_clock,
            wedged_after_opens: r.wedged_after_opens.max(1),
            recover_cmd: r.recover_cmd.clone().filter(|c| !c.trim().is_empty()),
            recover_backoff: r.recover_backoff_secs.iter().map(|s| Duration::from_secs(*s)).collect(),
            recover_timeout: Duration::from_secs(r.recover_timeout_secs.max(1)),
            ..CompanionCfg::default()
        }
    }
}

/// The real serial port (`/dev/cu.*`, 8N1). The path is resolved on every open, so a USB adapter
/// that comes back under another name is found again.
pub struct SerialPortOpener {
    pub port: String,
    pub baud: u32,
}

impl SerialPortOpener {
    fn resolve(&self) -> std::io::Result<String> {
        if self.port != "auto" {
            return Ok(self.port.clone());
        }
        let ports = tokio_serial::available_ports().map_err(|e| std::io::Error::other(e.to_string()))?;
        let cands: Vec<String> = ports
            .into_iter()
            .filter(|p| matches!(p.port_type, tokio_serial::SerialPortType::UsbPort(_)) && !p.port_name.contains("/tty."))
            .map(|p| p.port_name)
            .collect();
        match cands.len() {
            1 => Ok(cands[0].clone()),
            0 => Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no USB serial adapter found")),
            _ => Err(std::io::Error::other(format!("several USB serial adapters ({}); set [radio] port", cands.join(", ")))),
        }
    }
}

#[async_trait]
impl SerialOpener for SerialPortOpener {
    async fn open(&self, hard_reset: bool) -> std::io::Result<Box<dyn SerialLink>> {
        use tokio_serial::{SerialPort, SerialPortBuilderExt};
        let path = self.resolve()?;
        // Keep the kind (EINVAL is InvalidInput): a port that keeps failing with it is wedged.
        let mut port = tokio_serial::new(&path, self.baud).open_native_async().map_err(|e| {
            let kind = match e.kind {
                tokio_serial::ErrorKind::Io(k) => k,
                _ => std::io::ErrorKind::Other,
            };
            std::io::Error::new(kind, format!("{path}: {e}"))
        })?;
        // macOS asserts DTR and RTS inside open(), which resets the board; release them at once.
        // Audit F9: so every open (start, deploy, reopen) reboots the node, and the companion
        // firmware keeps its offline queue in RAM: messages that arrived while the daemon was down
        // are lost with that reset, and the node is deaf for about 8 s. Kept on purpose for now (a
        // known clean state); whether releasing RTS first avoids the reset needs a bench test.
        let _ = port.write_data_terminal_ready(false);
        let _ = port.write_request_to_send(false);
        if hard_reset {
            // What esptool calls "Hard resetting via RTS pin": EN low for 100 ms with IO0 high.
            let _ = port.write_request_to_send(true);
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = port.write_request_to_send(false);
        }
        Ok(Box::new(port))
    }

    fn describe(&self) -> String {
        self.port.clone()
    }
}
