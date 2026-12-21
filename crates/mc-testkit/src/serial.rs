//! `FakeSerial`: a simulated companion node behind a [`SerialOpener`], so `CompanionRadio` runs
//! without hardware. It speaks the real framing (`<` in, `>` out) and answers the commands the
//! driver uses with frames built by `mc_wire::companion::build`. Failure modes are switches:
//! silence, boot delay with noise (an ESP32 that resets when the port opens), refused opens,
//! disconnects, stalled contact lists, rejected sends, and late or missing answers to chosen
//! commands ([`FakeSerial::plan_replies`]). A late answer keeps the firmware's order: the node is
//! busy until it is out, so the answers to later commands come after it.

use async_trait::async_trait;
use mc_radio::{SerialLink, SerialOpener};
use mc_wire::companion::{self as c, build};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// What the simulated node is.
#[derive(Clone, Debug)]
pub struct NodeSpec {
    pub ver_code: u8,
    pub name: String,
    pub pubkey: [u8; 32],
    pub max_channels: u8,
    pub freq_khz: u32,
    pub bw_hz: u32,
    pub sf: u8,
    pub cr: u8,
    pub tx_power: u8,
}

impl Default for NodeSpec {
    fn default() -> Self {
        NodeSpec {
            ver_code: 14,
            name: "sim-node".into(),
            pubkey: [0xAB; 32],
            max_channels: 8,
            freq_khz: 869_618,
            bw_hz: 62_500,
            sf: 8,
            cr: 8,
            tx_power: 22,
        }
    }
}

/// What makes a wedged node answer again (a node that takes frames but never replies).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unwedge {
    /// Only a new `APP_START` (escalation stage a).
    AppStart,
    /// Closing and reopening the port (stage b).
    Reopen,
    /// An RTS/DTR hard reset (stage c).
    HardReset,
    /// `CMD_REBOOT` (stage d); everything else is ignored.
    Reboot,
    /// Never.
    Never,
}

/// How the node answers one command (see [`FakeSerial::plan_replies`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// As usual.
    Now,
    /// The node is busy: the answer (and every answer after it) comes this much later.
    After(Duration),
    /// The command is carried out but never answered (a lost answer).
    Never,
}

enum Out {
    Frame(Vec<u8>),
    Raw(Vec<u8>),
    Close,
}

struct Contact {
    pubkey: [u8; 32],
    kind: u8,
    name: String,
    last_advert: u32,
    lastmod: u32,
}

struct Node {
    spec: NodeSpec,
    channels: Vec<Option<(String, [u8; 16])>>,
    contacts: Vec<Contact>,
    queue: VecDeque<Vec<u8>>,
    commands: Vec<Vec<u8>>,
    opens: usize,
    fail_opens: usize,
    /// The failing opens answer EINVAL (macOS: a wedged USB serial adapter).
    fail_opens_einval: bool,
    silent: bool,
    boot_delay: Duration,
    boot_noise: Vec<u8>,
    reject_next_send: Option<u8>,
    wedged: Option<Unwedge>,
    hard_resets: usize,
    reboots: usize,
    last_open_was_hard: bool,
    contacts_stall_after: Option<usize>,
    /// `manual_add_contacts`, as in `SELF_INFO` byte 47.
    manual_add: u8,
    /// The other prefs `SET_OTHER_PARAMS` can change: telemetry modes, advert_loc_policy, multi_acks.
    other_params: [u8; 3],
    /// `GET_AUTOADD_CONFIG` answer; `None` = the firmware does not know the command.
    autoadd: Option<(u8, u8)>,
    /// (command prefix, what to do with the next commands that start with it)
    plans: Vec<(Vec<u8>, VecDeque<Reply>)>,
    out: Option<mpsc::UnboundedSender<Out>>,
}

impl Node {
    fn next_plan(&mut self, f: &[u8]) -> Reply {
        let Some(i) = self.plans.iter().position(|(p, _)| f.starts_with(p)) else { return Reply::Now };
        let r = self.plans[i].1.pop_front().unwrap_or(Reply::Now);
        if self.plans[i].1.is_empty() {
            self.plans.remove(i);
        }
        r
    }
}

/// Shared handle; clone it freely. It is also the [`SerialOpener`].
#[derive(Clone)]
pub struct FakeSerial {
    node: Arc<Mutex<Node>>,
}

impl Default for FakeSerial {
    fn default() -> Self {
        Self::new(NodeSpec::default())
    }
}

impl FakeSerial {
    pub fn new(spec: NodeSpec) -> Self {
        let slots = spec.max_channels as usize;
        FakeSerial {
            node: Arc::new(Mutex::new(Node {
                spec,
                channels: vec![None; slots],
                contacts: vec![],
                queue: VecDeque::new(),
                commands: vec![],
                opens: 0,
                fail_opens: 0,
                fail_opens_einval: false,
                silent: false,
                boot_delay: Duration::ZERO,
                boot_noise: vec![],
                reject_next_send: None,
                wedged: None,
                hard_resets: 0,
                reboots: 0,
                last_open_was_hard: false,
                contacts_stall_after: None,
                manual_add: 0,
                other_params: [0x05, 1, 2],
                autoadd: Some((0, 0)),
                plans: vec![],
                out: None,
            })),
        }
    }

    fn g(&self) -> std::sync::MutexGuard<'_, Node> {
        self.node.lock().unwrap()
    }

    pub fn with_channel(self, idx: u8, name: &str, secret: [u8; 16]) -> Self {
        self.g().channels[idx as usize] = Some((name.into(), secret));
        self
    }

    pub fn with_contact(self, pubkey: [u8; 32], name: &str, last_advert: u32, lastmod: u32) -> Self {
        self.g().contacts.push(Contact { pubkey, kind: 1, name: name.into(), last_advert, lastmod });
        self
    }

    pub fn with_autoadd(self, config: Option<(u8, u8)>) -> Self {
        self.g().autoadd = config;
        self
    }

    /// `manual_add_contacts` as the node has it now.
    pub fn manual_add(&self) -> u8 {
        self.g().manual_add
    }

    /// Telemetry modes, advert_loc_policy and multi_acks, which a short `SET_OTHER_PARAMS` keeps.
    pub fn other_params(&self) -> [u8; 3] {
        self.g().other_params
    }

    pub fn with_boot(self, delay: Duration, noise: &[u8]) -> Self {
        {
            let mut g = self.g();
            g.boot_delay = delay;
            g.boot_noise = noise.to_vec();
        }
        self
    }

    /// Changes a slot on the node behind the host's back (the phone app, the node's own UI).
    pub fn put_channel(&self, idx: u8, name: &str, secret: [u8; 16]) {
        self.g().channels[idx as usize] = Some((name.into(), secret));
    }

    /// What the node has in a slot (`None` = empty or no such slot).
    pub fn channel(&self, idx: u8) -> Option<(String, [u8; 16])> {
        self.g().channels.get(idx as usize).cloned().flatten()
    }

    /// The next commands whose payload starts with `prefix` are answered as `plan` says, one entry
    /// per command; after that, normally. `&[CMD_GET_CHANNEL, 3]` picks slot 3 only.
    pub fn plan_replies(&self, prefix: &[u8], plan: &[Reply]) {
        let mut g = self.g();
        g.plans.retain(|(p, _)| p != prefix);
        g.plans.push((prefix.to_vec(), plan.iter().copied().collect()));
    }

    /// Drops every reply plan.
    pub fn clear_plans(&self) {
        self.g().plans.clear();
    }

    /// Commands the node received (payloads, in order), across all connections.
    pub fn commands(&self) -> Vec<Vec<u8>> {
        self.g().commands.clone()
    }

    /// Commands with the given first byte.
    pub fn commands_of(&self, code: u8) -> Vec<Vec<u8>> {
        self.g().commands.iter().filter(|c| c.first() == Some(&code)).cloned().collect()
    }

    pub fn open_count(&self) -> usize {
        self.g().opens
    }

    pub fn fail_next_opens(&self, n: usize) {
        let mut g = self.g();
        g.fail_opens = n;
        g.fail_opens_einval = false;
    }

    /// The next `n` opens fail with EINVAL ("Invalid argument"), as a wedged CP2102 does on macOS.
    pub fn fail_next_opens_einval(&self, n: usize) {
        let mut g = self.g();
        g.fail_opens = n;
        g.fail_opens_einval = true;
    }

    /// The node stops answering (the port stays open).
    pub fn set_silent(&self, silent: bool) {
        self.g().silent = silent;
    }

    /// The node keeps reading frames but stops answering until `how` happens.
    pub fn wedge(&self, how: Unwedge) {
        self.g().wedged = Some(how);
    }

    /// The node answers again (a power cycle by hand).
    pub fn unwedge(&self) {
        self.g().wedged = None;
    }

    pub fn is_wedged(&self) -> bool {
        self.g().wedged.is_some()
    }

    pub fn hard_reset_count(&self) -> usize {
        self.g().hard_resets
    }

    pub fn reboot_count(&self) -> usize {
        self.g().reboots
    }

    pub fn reject_next_send(&self, err: u8) {
        self.g().reject_next_send = Some(err);
    }

    /// The contact list stops after this many contact frames (no `END_OF_CONTACTS`).
    pub fn stall_contacts_after(&self, n: Option<usize>) {
        self.g().contacts_stall_after = n;
    }

    /// Unplugs the cable: the host sees EOF on the current connection.
    pub fn disconnect(&self) {
        if let Some(o) = self.g().out.take() {
            let _ = o.send(Out::Close);
        }
    }

    /// An unsolicited frame (push) now.
    pub fn push(&self, frame: Vec<u8>) {
        if let Some(o) = &self.g().out {
            let _ = o.send(Out::Frame(frame));
        }
    }

    /// Bytes on the wire that are not a frame (boot output, line noise).
    pub fn push_raw(&self, bytes: &[u8]) {
        if let Some(o) = &self.g().out {
            let _ = o.send(Out::Raw(bytes.to_vec()));
        }
    }

    /// Adds to the offline queue and tickles the host with `MSG_WAITING`, like the firmware.
    pub fn queue_message(&self, frame: Vec<u8>) {
        let mut g = self.g();
        g.queue.push_back(frame);
        if let Some(o) = &g.out {
            let _ = o.send(Out::Frame(vec![c::PUSH_MSG_WAITING]));
        }
    }

    /// Adds to the offline queue without the tickle (a message that arrived while nobody listened).
    pub fn queue_silently(&self, frame: Vec<u8>) {
        self.g().queue.push_back(frame);
    }

    /// A heard packet: push 0x88 with SNR (dB) and RSSI.
    pub fn hear(&self, raw: &[u8], snr_db: f32, rssi: i8) {
        self.push(build::log_rx((snr_db * 4.0) as i8, rssi, raw));
    }

    pub fn queue_len(&self) -> usize {
        self.g().queue.len()
    }
}

fn respond(n: &mut Node, f: &[u8]) -> Vec<Vec<u8>> {
    let ver = n.spec.ver_code;
    let ok = || vec![vec![c::RESP_OK]];
    let err = |e: u8| vec![vec![c::RESP_ERR, e]];
    match f[0] {
        c::CMD_DEVICE_QUERY => vec![build::device_info(ver, 100, n.spec.max_channels, "Heltec V3", "v1.18.0")],
        c::CMD_APP_START => {
            let mut v = build::self_info(&n.spec.name, &n.spec.pubkey, n.spec.tx_power, n.spec.freq_khz, n.spec.bw_hz, n.spec.sf, n.spec.cr);
            v[44] = n.other_params[2];
            v[45] = n.other_params[1];
            v[46] = n.other_params[0];
            v[47] = n.manual_add;
            vec![v]
        }
        // As the firmware: byte 1 always, the rest only when the frame is long enough.
        c::CMD_SET_OTHER_PARAMS if f.len() >= 2 => {
            n.manual_add = f[1];
            for (i, b) in f.iter().skip(2).take(3).enumerate() {
                n.other_params[i] = *b;
            }
            ok()
        }
        c::CMD_GET_AUTOADD_CONFIG => match n.autoadd {
            Some((cfg, hops)) => vec![vec![c::RESP_AUTOADD_CONFIG, cfg, hops]],
            None => err(c::ERR_UNSUPPORTED_CMD),
        },
        c::CMD_SET_DEVICE_TIME => ok(),
        c::CMD_GET_DEVICE_TIME => {
            let mut v = vec![c::RESP_CURR_TIME];
            v.extend_from_slice(&1_800_000_000u32.to_le_bytes());
            vec![v]
        }
        c::CMD_GET_CHANNEL if f.len() >= 2 => match n.channels.get(f[1] as usize) {
            Some(Some((name, secret))) => vec![build::channel_info(f[1], name, secret)],
            Some(None) => vec![build::channel_info(f[1], "", &[0; 16])],
            None => err(c::ERR_NOT_FOUND),
        },
        c::CMD_SET_CHANNEL if f.len() >= 2 + 32 + 16 => match n.channels.get_mut(f[1] as usize) {
            Some(slot) => {
                let end = f[2..34].iter().position(|&b| b == 0).unwrap_or(32);
                *slot = Some((String::from_utf8_lossy(&f[2..2 + end]).into_owned(), f[34..50].try_into().unwrap()));
                ok()
            }
            None => err(c::ERR_NOT_FOUND),
        },
        c::CMD_GET_CONTACTS => {
            let since = if f.len() >= 5 { u32::from_le_bytes(f[1..5].try_into().unwrap()) } else { 0 };
            let mut out = vec![{
                let mut v = vec![c::RESP_CONTACTS_START];
                v.extend_from_slice(&(n.contacts.len() as u32).to_le_bytes());
                v
            }];
            let mut most = 0;
            for (sent, k) in n.contacts.iter().filter(|k| k.lastmod > since).enumerate() {
                if n.contacts_stall_after.is_some_and(|m| sent >= m) {
                    return out;
                }
                out.push(build::contact(c::RESP_CONTACT, &k.pubkey, k.kind, &k.name, k.last_advert, k.lastmod));
                most = most.max(k.lastmod);
            }
            let mut end = vec![c::RESP_END_OF_CONTACTS];
            end.extend_from_slice(&most.to_le_bytes());
            out.push(end);
            out
        }
        c::CMD_SYNC_NEXT_MESSAGE => vec![n.queue.pop_front().unwrap_or_else(|| vec![c::RESP_NO_MORE_MESSAGES])],
        c::CMD_GET_BATT_AND_STORAGE => {
            let mut v = vec![c::RESP_BATT_AND_STORAGE];
            v.extend_from_slice(&4012u16.to_le_bytes());
            v.extend_from_slice(&[0; 8]);
            vec![v]
        }
        c::CMD_GET_STATS if f.len() >= 2 && f[1] == c::STATS_RADIO && ver >= 8 => vec![build::radio_stats(-104, -92, 22, 12, 345)],
        c::CMD_SEND_CHANNEL_DATA if ver >= 11 && f.len() >= 4 => match n.reject_next_send.take() {
            Some(e) => err(e),
            None => ok(),
        },
        c::CMD_SEND_CHANNEL_TXT_MSG | c::CMD_SEND_SELF_ADVERT | c::CMD_SET_FLOOD_SCOPE_KEY => match n.reject_next_send.take() {
            Some(e) => err(e),
            None => ok(),
        },
        c::CMD_SEND_TXT_MSG => match n.reject_next_send.take() {
            Some(e) => err(e),
            None => vec![vec![c::RESP_SENT, 1, 0, 0, 0, 0, 0, 0, 0, 0]],
        },
        c::CMD_SEND_RAW_PACKET if ver >= 13 && f.len() >= 4 => match n.reject_next_send.take() {
            Some(e) => err(e),
            None if mc_packet::Packet::parse(&f[2..]).is_ok() => ok(),
            None => err(c::ERR_ILLEGAL_ARG),
        },
        _ => err(c::ERR_UNSUPPORTED_CMD),
    }
}

#[async_trait]
impl SerialOpener for FakeSerial {
    async fn open(&self, hard_reset: bool) -> std::io::Result<Box<dyn SerialLink>> {
        let (host, node_end) = tokio::io::duplex(64 * 1024);
        let (tx, mut rx) = mpsc::unbounded_channel::<Out>();
        let booted_at;
        {
            let mut g = self.g();
            g.opens += 1;
            if g.fail_opens > 0 {
                g.fail_opens -= 1;
                if g.fail_opens_einval {
                    return Err(std::io::Error::from_raw_os_error(22));
                }
                return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no such device (simulated)"));
            }
            if let Some(old) = g.out.take() {
                let _ = old.send(Out::Close);
            }
            if hard_reset {
                g.hard_resets += 1;
            }
            match g.wedged {
                Some(Unwedge::Reopen) => g.wedged = None,
                Some(Unwedge::HardReset) if hard_reset => g.wedged = None,
                _ => {}
            }
            g.last_open_was_hard = hard_reset;
            g.out = Some(tx);
            booted_at = Instant::now() + g.boot_delay;
            let noise = g.boot_noise.clone();
            if !noise.is_empty() {
                if let Some(o) = &g.out {
                    let _ = o.send(Out::Raw(noise));
                }
            }
        }
        let me = self.clone();
        tokio::spawn(async move {
            let (mut rd, mut wr) = tokio::io::split(node_end);
            let mut dec = mc_wire::Decoder::with_marker(mc_wire::FRAME_TO_RADIO);
            let mut buf = [0u8; 512];
            // Answers held back by a busy node, in order, with the time each may go out.
            let mut pending: VecDeque<(tokio::time::Instant, Vec<Vec<u8>>)> = VecDeque::new();
            let mut busy_until = tokio::time::Instant::now();
            loop {
                let next_at = pending.front().map(|p| p.0);
                tokio::select! {
                    n = rd.read(&mut buf) => {
                        let Ok(n) = n else { break };
                        if n == 0 { break }
                        for f in dec.push(&buf[..n]) {
                            if f.is_empty() || Instant::now() < booted_at { continue }
                            let (replies, plan) = {
                                let mut g = me.g();
                                g.commands.push(f.clone());
                                match (g.wedged, f[0]) {
                                    (Some(Unwedge::AppStart), c::CMD_APP_START) => g.wedged = None,
                                    (Some(Unwedge::Reboot), c::CMD_REBOOT) => {
                                        g.wedged = None;
                                        g.reboots += 1;
                                        continue;
                                    }
                                    (Some(_), _) => continue,
                                    _ => {}
                                }
                                if f[0] == c::CMD_REBOOT {
                                    g.reboots += 1;
                                    continue;
                                }
                                if g.silent { continue }
                                let plan = g.next_plan(&f);
                                (respond(&mut g, &f), plan)
                            };
                            let now = tokio::time::Instant::now();
                            let at = match plan {
                                Reply::Never => continue,
                                Reply::Now => busy_until.max(now),
                                Reply::After(d) => busy_until.max(now) + d,
                            };
                            busy_until = at;
                            if at <= now && pending.is_empty() {
                                for r in replies {
                                    let w = mc_wire::encode_with(mc_wire::FRAME_FROM_RADIO, &r).unwrap();
                                    if wr.write_all(&w).await.is_err() { return }
                                }
                            } else {
                                pending.push_back((at, replies));
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(next_at.unwrap_or_else(tokio::time::Instant::now)), if next_at.is_some() => {
                        let (_, replies) = pending.pop_front().unwrap();
                        for r in replies {
                            let w = mc_wire::encode_with(mc_wire::FRAME_FROM_RADIO, &r).unwrap();
                            if wr.write_all(&w).await.is_err() { return }
                        }
                    }
                    o = rx.recv() => match o {
                        Some(Out::Frame(f)) => {
                            let w = mc_wire::encode_with(mc_wire::FRAME_FROM_RADIO, &f).unwrap();
                            if wr.write_all(&w).await.is_err() { break }
                        }
                        Some(Out::Raw(b)) => { if wr.write_all(&b).await.is_err() { break } }
                        Some(Out::Close) | None => break,
                    }
                }
            }
        });
        Ok(Box::new(host))
    }

    fn describe(&self) -> String {
        "fake-serial".into()
    }
}
