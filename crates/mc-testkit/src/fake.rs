use async_trait::async_trait;
use mc_radio::*;
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::broadcast;

/// What a client asked the radio to transmit.
#[derive(Clone, Debug, PartialEq)]
pub enum Sent {
    ChannelData { channel: u8, data_type: u16, payload: Vec<u8>, opts: SendOpts },
    ChannelText { channel: u8, text: String, opts: SendOpts },
    DirectText { pubkey: String, text: String },
    Advert { flood: bool },
}

struct Inner {
    connected: bool,
    name: String,
    pubkey: String,
    firmware_ver_code: u32,
    max_slots: usize,
    channels: Vec<ChannelInfo>,
    contacts: Vec<Contact>,
    sent: Vec<Sent>,
    fail_next: Option<RadioError>,
    loopback: bool,
    delay: Duration,
    caps: Capabilities,
    reboots: usize,
    link: Option<serde_json::Value>,
}

/// In-memory radio. `loopback` makes every send come back as a received frame, which lets two
/// real clients talk through the daemon without hardware.
pub struct FakeRadio {
    inner: Mutex<Inner>,
    events: broadcast::Sender<RadioEvent>,
}

impl Default for FakeRadio {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeRadio {
    pub fn new() -> Self {
        let (events, _) = broadcast::channel(256);
        FakeRadio {
            inner: Mutex::new(Inner {
                connected: true,
                name: "fake-node".into(),
                pubkey: "ab".repeat(32),
                firmware_ver_code: 11,
                max_slots: 8,
                channels: vec![ChannelInfo {
                    index: 0,
                    name: "Public".into(),
                    is_public: true,
                    storage_id: "fake-0".into(),
                    key_matches_name: Some(false),
                }],
                contacts: vec![],
                sent: vec![],
                fail_next: None,
                loopback: false,
                delay: Duration::ZERO,
                caps: Capabilities {
                    raw_rx: false,
                    raw_tx: false,
                    rx_path: true,
                    rx_meta: true,
                    tx_path_data: true,
                    tx_path_text: false,
                    direct_text: true,
                    tx_result: false,
                    airtime: false,
                    duty_cap: false,
                    noise_floor: false,
                    rx_scope: false,
                    rx_queued: false,
                    reboot: false,
                    max_payload: 163,
                },
                reboots: 0,
                link: None,
            }),
            events,
        }
    }

    fn g(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap()
    }

    pub fn with_channels(self, names: &[&str]) -> Self {
        {
            let mut g = self.g();
            g.channels.clear();
            for (i, n) in names.iter().enumerate() {
                g.channels.push(ChannelInfo {
                    index: i as u8,
                    name: (*n).into(),
                    is_public: *n == "Public",
                    storage_id: format!("fake-{i}"),
                    // Hashtag channels carry the key derived from the name.
                    key_matches_name: Some(n.starts_with('#')),
                });
            }
        }
        self
    }

    /// Gives an existing channel a key that is not the one derived from its name.
    pub fn with_foreign_key(self, name: &str) -> Self {
        for c in self.g().channels.iter_mut().filter(|c| c.name == name) {
            c.key_matches_name = Some(false);
        }
        self
    }

    pub fn with_max_slots(self, n: usize) -> Self {
        self.g().max_slots = n;
        self
    }

    pub fn with_loopback(self, on: bool) -> Self {
        self.g().loopback = on;
        self
    }

    pub fn with_capabilities(self, caps: Capabilities) -> Self {
        self.g().caps = caps;
        self
    }

    pub fn with_firmware(self, ver: u32) -> Self {
        self.g().firmware_ver_code = ver;
        self
    }

    pub fn set_send_delay(&self, d: Duration) {
        self.g().delay = d;
    }

    pub fn add_contact(&self, c: Contact) {
        self.g().contacts.push(c);
    }

    pub fn set_connected(&self, connected: bool) {
        self.g().connected = connected;
        let _ = self.events.send(RadioEvent::StateChanged);
    }

    /// Changes the link state without telling the hub (a lost event): what is read live must follow.
    pub fn set_connected_quietly(&self, connected: bool) {
        self.g().connected = connected;
    }

    /// What `link()` reports (the `link` object of `radio.stats`).
    pub fn set_link(&self, link: serde_json::Value) {
        self.g().link = Some(link);
    }

    pub fn reboot_count(&self) -> usize {
        self.g().reboots
    }

    /// The next send fails with this error.
    pub fn fail_next(&self, e: RadioError) {
        self.g().fail_next = Some(e);
    }

    pub fn sent(&self) -> Vec<Sent> {
        self.g().sent.clone()
    }

    /// Delivers a received frame as if it came over the air.
    pub fn inject(&self, e: RadioEvent) {
        let _ = self.events.send(e);
    }

    pub fn inject_channel_data(&self, channel: &str, data_type: u16, payload: &[u8], meta: RxMeta) {
        let index = self.g().channels.iter().find(|c| c.name == channel).map(|c| c.index).unwrap_or(0);
        self.inject(RadioEvent::ChannelData {
            channel: channel.into(),
            channel_index: index,
            data_type,
            payload: payload.to_vec(),
            meta,
        });
    }

    async fn begin_send(&self) -> Result<(), RadioError> {
        let delay = self.g().delay;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let mut g = self.g();
        if !g.connected {
            return Err(RadioError::NotConnected);
        }
        if let Some(e) = g.fail_next.take() {
            return Err(e);
        }
        Ok(())
    }
}

#[async_trait]
impl Radio for FakeRadio {
    fn mode(&self) -> &'static str {
        "fake"
    }

    fn capabilities(&self) -> Capabilities {
        self.g().caps.clone()
    }

    fn link_up(&self) -> Option<bool> {
        Some(self.g().connected)
    }

    fn link(&self) -> Option<serde_json::Value> {
        self.g().link.clone()
    }

    async fn reboot(&self) -> Result<(), RadioError> {
        let mut g = self.g();
        if !g.caps.reboot {
            return Err(RadioError::Unsupported("this radio cannot be rebooted by command".into()));
        }
        if !g.connected {
            return Err(RadioError::NotConnected);
        }
        g.reboots += 1;
        Ok(())
    }

    fn subscribe(&self) -> broadcast::Receiver<RadioEvent> {
        self.events.subscribe()
    }

    async fn info(&self) -> Result<DeviceInfo, RadioError> {
        let g = self.g();
        Ok(DeviceInfo {
            name: g.name.clone(),
            pubkey: g.pubkey.clone(),
            firmware_ver_code: g.firmware_ver_code,
            connected: g.connected,
            battery_mv: Some(4012),
            battery_percent: Some(87),
            radio: Some(RadioParams { freq_hz: 869_525_000, bw_hz: 250_000, sf: 11, cr: 5, tx_power_dbm: 22 }),
        })
    }

    async fn channels(&self) -> Result<Vec<ChannelInfo>, RadioError> {
        let g = self.g();
        Ok(if g.connected { g.channels.clone() } else { vec![] })
    }

    async fn contacts(&self, limit: usize) -> Result<Vec<Contact>, RadioError> {
        Ok(self.g().contacts.iter().take(limit).cloned().collect())
    }

    async fn add_hashtag_channel(&self, name: &str) -> Result<JoinedChannel, RadioError> {
        let r = {
            let mut g = self.g();
            if !g.connected {
                return Err(RadioError::NotConnected);
            }
            if let Some(c) = g.channels.iter().find(|c| c.name == name) {
                if c.key_matches_name == Some(false) {
                    return Err(RadioError::ChannelConflict);
                }
                return Ok(JoinedChannel { index: c.index, created: false });
            }
            let used: Vec<u8> = g.channels.iter().map(|c| c.index).collect();
            let free = (0..g.max_slots as u8).find(|i| !used.contains(i));
            let Some(index) = free else { return Err(RadioError::NoFreeSlot) };
            g.channels.push(ChannelInfo {
                index,
                name: name.into(),
                is_public: false,
                storage_id: format!("fake-{index}"),
                key_matches_name: Some(true),
            });
            g.channels.sort_by_key(|c| c.index);
            JoinedChannel { index, created: true }
        };
        let _ = self.events.send(RadioEvent::ChannelsChanged);
        Ok(r)
    }

    async fn send_channel_text(&self, channel: u8, text: &str, opts: &SendOpts) -> Result<(), RadioError> {
        self.begin_send().await?;
        let mut g = self.g();
        g.sent.push(Sent::ChannelText { channel, text: text.into(), opts: opts.clone() });
        Ok(())
    }

    async fn send_channel_data(
        &self,
        channel: u8,
        data_type: u16,
        payload: &[u8],
        opts: &SendOpts,
    ) -> Result<(), RadioError> {
        self.begin_send().await?;
        let ev = {
            let mut g = self.g();
            if g.firmware_ver_code < 11 {
                return Err(RadioError::UnsupportedFirmware);
            }
            g.sent.push(Sent::ChannelData { channel, data_type, payload: payload.to_vec(), opts: opts.clone() });
            let name = g.channels.iter().find(|c| c.index == channel).map(|c| c.name.clone());
            match (g.loopback, name) {
                (true, Some(name)) => Some(RadioEvent::ChannelData {
                    channel: name,
                    channel_index: channel,
                    data_type,
                    payload: payload.to_vec(),
                    meta: RxMeta { snr_db: Some(-7.25), hops: Some(0), ..Default::default() },
                }),
                _ => None,
            }
        };
        if let Some(ev) = ev {
            let _ = self.events.send(ev);
        }
        Ok(())
    }

    async fn send_direct_text(&self, pubkey: &str, text: &str) -> Result<(), RadioError> {
        self.begin_send().await?;
        self.g().sent.push(Sent::DirectText { pubkey: pubkey.into(), text: text.into() });
        Ok(())
    }

    async fn send_advert(&self, flood: bool) -> Result<(), RadioError> {
        self.begin_send().await?;
        self.g().sent.push(Sent::Advert { flood });
        Ok(())
    }
}
