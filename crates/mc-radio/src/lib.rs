//! The `Radio` interface (DESIGN 1.3): what the daemon core needs from a radio driver, at the
//! level of meaning (channel, message), not bytes. Drivers: companion (M1), KISS (M3), fake.

use async_trait::async_trait;
use tokio::sync::broadcast;

/// What a driver can do. The hub answers `unsupported` from this, never by asking "which mode".
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Capabilities {
    pub raw_rx: bool,
    pub raw_tx: bool,
    pub rx_path: bool,
    /// SNR (and RSSI) on received frames.
    pub rx_meta: bool,
    pub tx_path_data: bool,
    pub tx_path_text: bool,
    /// Internal: `direct.sendText` works. Not part of the published list.
    pub direct_text: bool,
    /// A `send.result` with the real departure time (KISS only).
    pub tx_result: bool,
    pub airtime: bool,
    /// The daemon enforces a duty-cycle cap for this driver.
    pub duty_cap: bool,
    pub noise_floor: bool,
    /// `transportCode` and `scope` on received events (needs the raw packet).
    #[serde(default)]
    pub rx_scope: bool,
    /// `queued` on received events the node held in its offline queue.
    #[serde(default)]
    pub rx_queued: bool,
    /// `radio.reboot`: the node can be rebooted by command.
    #[serde(default)]
    pub reboot: bool,
    /// Largest `channel.sendData` payload the driver accepts (the API limit is 163).
    pub max_payload: usize,
}

impl Capabilities {
    /// Names of the enabled capabilities, as published in `hello.capabilities` (DESIGN 1.3; the
    /// names are already known to clients and do not change).
    pub fn names(&self) -> Vec<&'static str> {
        [
            (self.tx_path_data, "tx_path_data"),
            (self.tx_path_text, "tx_path_text"),
            (self.rx_path, "rx_path"),
            (self.rx_meta, "rx_meta"),
            (self.raw_rx, "raw_rx"),
            (self.raw_tx, "raw_tx"),
            (self.tx_result, "tx_result"),
            (self.airtime, "airtime"),
            (self.duty_cap, "duty_cap"),
            (self.noise_floor, "noise_floor"),
            (self.rx_scope, "rx_scope"),
            (self.rx_queued, "rx_queued"),
            (self.reboot, "radio_reboot"),
        ]
        .into_iter()
        .filter_map(|(on, n)| on.then_some(n))
        .collect()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RadioParams {
    pub freq_hz: u32,
    pub bw_hz: u32,
    pub sf: u8,
    pub cr: u8,
    pub tx_power_dbm: i32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DeviceInfo {
    pub name: String,
    /// 64 lowercase hex characters.
    pub pubkey: String,
    pub firmware_ver_code: u32,
    /// Usable: connected with channels loaded, so names resolve.
    pub connected: bool,
    pub battery_mv: Option<u32>,
    pub battery_percent: Option<u8>,
    pub radio: Option<RadioParams>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelInfo {
    pub index: u8,
    pub name: String,
    pub is_public: bool,
    pub storage_id: String,
    /// Whether the channel key is the hashtag key derived from the name (first 16 bytes of
    /// SHA-256 of the name); `None` when the driver does not know the key. `channels.join`
    /// answers `channel_conflict` for `Some(false)`.
    pub key_matches_name: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    pub pubkey: String,
    pub name: Option<String>,
    pub kind: u8,
    pub last_seen: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteType {
    Flood,
    Direct,
    TFlood,
    TDirect,
}

impl RouteType {
    pub fn as_str(self) -> &'static str {
        match self {
            RouteType::Flood => "flood",
            RouteType::Direct => "direct",
            RouteType::TFlood => "tflood",
            RouteType::TDirect => "tdirect",
        }
    }
}

/// Receive metadata. `None` = unknown (DESIGN 5.4; field names `snrDb`, `rssiDbm`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RxMeta {
    pub snr_db: Option<f32>,
    pub rssi_dbm: Option<i32>,
    pub hops: Option<u32>,
    pub path: Option<Vec<u8>>,
    pub path_hash_size: Option<u8>,
    pub route_type: Option<RouteType>,
    /// The packet's first transport code (`tflood`, `tdirect`), from the raw packet.
    pub transport_code: Option<u16>,
    /// The flood-scope name (no `#`) whose key gives `transport_code`, when exactly one known name does.
    pub scope: Option<String>,
    /// Drained from the node's offline queue after a (re)connect, not heard live.
    pub queued: bool,
}

/// Explicit route for a send (DESIGN 5.5). Empty `bytes` = zero-hop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathSpec {
    pub bytes: Vec<u8>,
    pub hash_size: u8,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendOpts {
    pub path: Option<PathSpec>,
    /// Region name already validated by the hub.
    pub region: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum RadioEvent {
    ChannelText {
        channel: String,
        channel_index: u8,
        sender_name: String,
        sender_key_hex: Option<String>,
        text: String,
        sent_at_ms: i64,
        message_id: String,
        meta: RxMeta,
    },
    ChannelData {
        channel: String,
        channel_index: u8,
        data_type: u16,
        payload: Vec<u8>,
        meta: RxMeta,
    },
    DirectText {
        /// The sender's full key when exactly one contact has the 6-byte prefix that was on the
        /// wire; otherwise the 12-hex prefix. The first 12 hex characters are always that prefix.
        pubkey: String,
        name: Option<String>,
        /// Several contacts share the prefix, so the sender cannot be named (audit F7). `pubkey`
        /// is then the prefix only and `name` is `None`.
        sender_ambiguous: bool,
        text: String,
        sent_at_ms: i64,
        message_id: String,
        meta: RxMeta,
    },
    Advert {
        pubkey: String,
        name: Option<String>,
        node_type: u8,
        last_seen_ms: Option<i64>,
    },
    /// Connection state or identity changed; the hub re-reads `info()`.
    StateChanged,
    /// The channel list changed; the hub re-reads `channels()`.
    ChannelsChanged,
    /// Any frame the radio heard, before it is decrypted (`packet.raw`).
    RawPacket {
        raw: Vec<u8>,
        payload_type: u8,
        /// The packet hash was already seen (same packet over another path).
        duplicate: bool,
        meta: RxMeta,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RadioError {
    #[error("the radio is not connected")]
    NotConnected,
    #[error("the radio firmware cannot send channel data")]
    UnsupportedFirmware,
    #[error("not supported by this radio: {0}")]
    Unsupported(String),
    #[error("the radio has no free channel slot")]
    NoFreeSlot,
    #[error("a channel with that name but another key exists")]
    ChannelConflict,
    #[error("payload too large: {0}")]
    TooLarge(String),
    /// The daemon's airtime budget (duty cycle) does not allow this send now.
    #[error("{0}")]
    Budget(String),
    #[error("radio error: {0}")]
    Radio(String),
    /// The command was written to the radio but its answer did not come: it may have been
    /// transmitted (audit F1). Not safe to retry blindly; airtime is charged.
    #[error("radio error: {0}")]
    Unconfirmed(String),
}

/// How the node handles adverts from nodes it does not know (companion `manual_add_contacts` and
/// the auto-add config). Read by the operator through the control socket, never by API clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactAddPolicy {
    /// `true` = the node does not add a new contact by itself (auto-add off), except for the
    /// node types whose bit is set in `autoadd_config`.
    pub manual_add: bool,
    /// Bit 0: overwrite the oldest non-favourite contact when full; bits 1-4: chat, repeater,
    /// room, sensor are still added in manual mode. `None` = the node did not say.
    pub autoadd_config: Option<u8>,
    pub autoadd_max_hops: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinedChannel {
    pub index: u8,
    pub created: bool,
}

#[async_trait]
pub trait Radio: Send + Sync + 'static {
    /// `fake`, `companion`, `kiss`.
    fn mode(&self) -> &'static str;
    fn capabilities(&self) -> Capabilities;
    /// Events from the radio. Lagging receivers lose events (counted by the hub).
    fn subscribe(&self) -> broadcast::Receiver<RadioEvent>;

    async fn info(&self) -> Result<DeviceInfo, RadioError>;
    async fn channels(&self) -> Result<Vec<ChannelInfo>, RadioError>;
    /// Served from a local mirror; does not wait for the radio.
    async fn contacts(&self, limit: usize) -> Result<Vec<Contact>, RadioError>;
    /// Adds the hashtag channel in the first free slot, or reports it exists.
    async fn add_hashtag_channel(&self, name: &str) -> Result<JoinedChannel, RadioError>;

    async fn send_channel_text(&self, channel: u8, text: &str, opts: &SendOpts) -> Result<(), RadioError>;
    async fn send_channel_data(
        &self,
        channel: u8,
        data_type: u16,
        payload: &[u8],
        opts: &SendOpts,
    ) -> Result<(), RadioError>;
    async fn send_direct_text(&self, pubkey: &str, text: &str) -> Result<(), RadioError>;
    async fn send_advert(&self, flood: bool) -> Result<(), RadioError>;
    /// `packet.sendRaw`: transmits a complete packet. Drivers without `raw_tx` keep the default.
    /// Driver health for `meshcored status` (link state, wedge and reset counters). `None` = nothing to add.
    fn status(&self) -> Option<serde_json::Value> {
        None
    }
    /// Hold (`true`) or resume (`false`) reading the node's offline message queue. The hub sets it
    /// while the node is not the pinned one (S9, audit F5) and on shutdown (F24), so messages stay
    /// on the node instead of being read and dropped. Default: no-op.
    fn set_rx_hold(&self, _hold: bool) {}
    /// Reads (`set: None`) or changes the node's contact auto-add setting. Operator only: the
    /// control socket uses it, the Local API does not. Default: unsupported.
    async fn contact_add_policy(&self, _set: Option<bool>) -> Result<ContactAddPolicy, RadioError> {
        Err(RadioError::Unsupported("this radio has no contact auto-add setting".into()))
    }
    async fn send_raw(&self, _raw: &[u8]) -> Result<(), RadioError> {
        Err(RadioError::Unsupported("this radio cannot send raw packets".into()))
    }
    /// `radio.reboot`: reboots the node by command while it answers. Default: unsupported.
    async fn reboot(&self) -> Result<(), RadioError> {
        Err(RadioError::Unsupported("this radio cannot be rebooted by command".into()))
    }
    /// The link state right now, without waiting for an event: `Some(false)` while the port is
    /// closed, cannot be opened, or the link is not ready. `None` = the driver does not know.
    fn link_up(&self) -> Option<bool> {
        None
    }
    /// The `link` object of `radio.stats`: late answers, heartbeats and port state, read live.
    fn link(&self) -> Option<serde_json::Value> {
        None
    }
    /// Flood-scope names the hub knows (its region catalogue), for `scope` on received events.
    fn set_scope_names(&self, _names: Vec<String>) {}
}

/// A byte stream to the radio (a serial port, or a fake in tests).
pub trait SerialLink: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static> SerialLink for T {}

/// Opens the link. Called again after every failure, so a path that changes (USB re-enumeration)
/// or a board that resets on open is just another attempt.
#[async_trait]
pub trait SerialOpener: Send + Sync + 'static {
    /// `hard_reset`: also reset the board with an RTS/DTR pulse (esptool's "Hard resetting via RTS
    /// pin"). Opening the port may reset it anyway; callers always wait for the boot.
    async fn open(&self, hard_reset: bool) -> std::io::Result<Box<dyn SerialLink>>;
    /// For logs only.
    fn describe(&self) -> String;
}
