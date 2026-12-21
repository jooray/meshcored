//! Configuration (`config.toml`) and default locations (DESIGN 8, R6).

use localapi::{regions::Region, Limits};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: ListenCfg,
    /// Overrides the default state directory.
    pub state_dir: Option<PathBuf>,
    /// Unix socket for the CLI (default: `control.sock` in the state directory). macOS limits socket
    /// paths to 103 bytes, so a deep state directory needs this set.
    pub control_socket: Option<PathBuf>,
    pub radio: RadioCfg,
    pub pairing: PairingCfg,
    pub join: JoinCfg,
    pub archive: ArchiveCfg,
    pub limits: LimitsCfg,
    pub tx: TxCfg,
    pub status_http: StatusHttpCfg,
    pub log: LogCfg,
    /// Extra regions on top of the bundled catalogue.
    pub regions: Vec<Region>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ListenCfg {
    /// The bind address is always 127.0.0.1; only the port is configurable (0 = any, for tests).
    pub port: u16,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RadioCfg {
    /// `fake` (tests), `auto` or `companion`. `kiss` arrives with v2. `auto` detects the firmware
    /// by probing the port (DESIGN 15.4).
    pub mode: String,
    /// Serial port path, or `auto` for the only USB serial adapter (CP2102). Several matches is an error.
    pub port: String,
    pub baud: u32,
    /// Set the node's clock from the host after the handshake.
    pub sync_clock: bool,
    /// Wait after opening the port: the board resets and boots (CP2102 + ESP32).
    pub startup_wait_ms: u64,
    pub request_timeout_ms: u64,
    /// How long a transmitting command may take to be confirmed. After that the send is reported
    /// as `radio_error` with `maybeSent` (audit F1).
    pub send_timeout_ms: u64,
    /// Heartbeat interval; a heartbeat without an answer starts the escalation.
    pub heartbeat_ms: u64,
    pub max_timeouts: u32,
    /// `MSG_WAITING` without progress for this long counts as a wedge.
    pub sync_stall_ms: u64,
    pub max_unreadable_frames: u32,
    pub backoff_min_ms: u64,
    pub backoff_max_ms: u64,
    /// Opens in a row that fail with EINVAL ("Invalid argument", macOS: the USB serial adapter is
    /// wedged and only a power cycle helps) before the port counts as wedged.
    pub wedged_after_opens: u32,
    /// Run (with `sh -c`) while the port is wedged, e.g. `uhubctl -l 1-1 -p 2 -a cycle`. Gets
    /// `MESHCORED_PORT` and `MESHCORED_REASON` in the environment. Unset: only logged.
    pub recover_cmd: Option<String>,
    /// Waits before each run of `recover_cmd` while the port stays wedged; the last one repeats.
    pub recover_backoff_secs: Vec<u64>,
    /// `recover_cmd` is killed after this long.
    pub recover_timeout_secs: u64,
    /// Fake radio only: every send comes back as a received frame.
    pub loopback: bool,
    pub fake_channels: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PairingCfg {
    pub timeout_secs: u64,
    pub max_pending: usize,
    pub key_interval_secs: u64,
    pub per_minute: usize,
    /// Run when a request is waiting. Gets `MESHCORED_CLIENT_NAME`, `MESHCORED_FINGERPRINT`,
    /// `MESHCORED_REQUEST` (`pair` or `join`) and `MESHCORED_CHANNEL` in the environment.
    pub notify_command: Option<String>,
    pub allow: Vec<AllowedClient>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedClient {
    pub name: String,
    /// base64 of the raw 64-byte `X||Y` point.
    pub public_key: String,
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum JoinPolicy {
    Ask,
    Allow,
    Deny,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JoinCfg {
    pub policy: JoinPolicy,
    pub auto_join: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ArchiveCfg {
    pub max_entries: usize,
    pub max_age_hours: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsCfg {
    pub max_clients: Option<usize>,
    pub max_pending_clients: Option<usize>,
    pub max_subscriptions: Option<usize>,
    pub max_queued_bytes: Option<usize>,
    pub sends_per_minute: Option<usize>,
    pub min_send_gap_ms: Option<u64>,
    /// `minSendGapExemptBytes` (default 32); 0 switches the exemption off.
    pub min_send_gap_exempt_bytes: Option<usize>,
    pub hello_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TxCfg {
    /// Quiet-wait (DESIGN 4.4): wait for this much silence after the last receive...
    pub quiet_ms: u64,
    /// ...but never longer than this.
    pub quiet_max_wait_ms: u64,
    /// A send waiting in the scheduler longer than this fails with `radio_error`.
    pub queue_timeout_ms: u64,
    /// Safety net around one send in the scheduler. It must not fire while the driver can still
    /// be working on the command, so a value below [`Config::min_radio_timeout_ms`] is raised at
    /// start (audit F1). When it fires the send counts as unconfirmed.
    pub radio_timeout_ms: u64,
    /// Transmit budget over a rolling hour: `auto` (80 % of the legal duty cycle of the preset's
    /// sub-band, DESIGN 5.6), `off` (reported as a warning in `status`) or a share such as `"5%"`.
    pub budget: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StatusHttpCfg {
    /// Read-only `GET /status` and `/healthz` on 127.0.0.1 (Host header checked, Origin refused).
    pub enabled: bool,
    pub port: u16,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogCfg {
    /// Log file with size-based rotation; unset = stderr (launchd captures it).
    pub file: Option<PathBuf>,
    pub max_bytes: u64,
    /// Rotated files to keep (`meshcored.log.1` ... `.N`).
    pub keep: usize,
}

impl Default for StatusHttpCfg {
    fn default() -> Self {
        StatusHttpCfg { enabled: false, port: 8788 }
    }
}

impl Default for LogCfg {
    fn default() -> Self {
        LogCfg { file: None, max_bytes: 5 * 1024 * 1024, keep: 5 }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: ListenCfg { port: localapi::DEFAULT_PORT },
            state_dir: None,
            control_socket: None,
            radio: RadioCfg {
                mode: "fake".into(),
                port: "auto".into(),
                baud: 115_200,
                sync_clock: true,
                startup_wait_ms: 3000,
                request_timeout_ms: 5000,
                send_timeout_ms: 10_000,
                heartbeat_ms: 30_000,
                max_timeouts: 3,
                sync_stall_ms: 60_000,
                max_unreadable_frames: 20,
                backoff_min_ms: 1000,
                backoff_max_ms: 30_000,
                wedged_after_opens: 3,
                recover_cmd: None,
                recover_backoff_secs: vec![0, 300, 900, 3600],
                recover_timeout_secs: 60,
                loopback: false,
                fake_channels: vec!["Public".into()],
            },
            pairing: PairingCfg {
                timeout_secs: 120,
                max_pending: 3,
                key_interval_secs: 30,
                per_minute: 4,
                notify_command: None,
                allow: vec![],
            },
            join: JoinCfg {
                policy: JoinPolicy::Ask,
                auto_join: vec!["#nostr".into(), "#roadstr".into(), "#libretag".into()],
            },
            archive: ArchiveCfg { max_entries: 200, max_age_hours: 24 },
            limits: LimitsCfg::default(),
            tx: TxCfg {
                quiet_ms: 3000,
                quiet_max_wait_ms: 3000,
                queue_timeout_ms: 10_000,
                radio_timeout_ms: 30_000,
                budget: "auto".into(),
            },
            status_http: StatusHttpCfg::default(),
            log: LogCfg::default(),
            regions: vec![],
        }
    }
}
impl Default for ListenCfg {
    fn default() -> Self {
        Config::default().listen
    }
}
impl Default for RadioCfg {
    fn default() -> Self {
        Config::default().radio
    }
}
impl Default for PairingCfg {
    fn default() -> Self {
        Config::default().pairing
    }
}
impl Default for JoinCfg {
    fn default() -> Self {
        Config::default().join
    }
}
impl Default for ArchiveCfg {
    fn default() -> Self {
        Config::default().archive
    }
}
impl Default for TxCfg {
    fn default() -> Self {
        Config::default().tx
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Config> {
        let text = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&text)?)
    }

    /// The file if it exists, defaults otherwise.
    pub fn load_or_default(path: Option<&Path>) -> anyhow::Result<Config> {
        match path {
            Some(p) => Self::load(p),
            None => {
                let p = default_config_path();
                if p.exists() {
                    Self::load(&p)
                } else {
                    Ok(Config::default())
                }
            }
        }
    }

    pub fn state_dir(&self) -> PathBuf {
        self.state_dir.clone().unwrap_or_else(default_state_dir)
    }

    pub fn control_socket(&self) -> PathBuf {
        self.control_socket.clone().unwrap_or_else(|| control_socket_path(&self.state_dir()))
    }

    /// The longest the companion driver can work on one send: the wait for its turn, setting the
    /// flood scope, the send itself and putting the scope back, plus a margin (audit F1).
    pub fn min_radio_timeout_ms(&self) -> u64 {
        let deadline = crate::companion::CompanionCfg::default().command_deadline.as_millis() as u64;
        deadline + 2 * self.radio.request_timeout_ms + self.radio.send_timeout_ms + 1000
    }

    /// Raises `tx.radio_timeout_ms` to [`Self::min_radio_timeout_ms`]; returns a warning if it did.
    pub fn fix_timeouts(&mut self) -> Option<String> {
        let min = self.min_radio_timeout_ms();
        if self.tx.radio_timeout_ms >= min {
            return None;
        }
        let was = self.tx.radio_timeout_ms;
        self.tx.radio_timeout_ms = min;
        Some(format!(
            "tx.radio_timeout_ms = {was} would cut off sends the radio may still transmit; using {min} \
             (command deadline + 2 x radio.request_timeout_ms + radio.send_timeout_ms + 1 s)"
        ))
    }

    /// Parsed `tx.budget`.
    pub fn budget_mode(&self) -> anyhow::Result<crate::airtime::BudgetMode> {
        use crate::airtime::BudgetMode;
        match self.tx.budget.trim() {
            "auto" => Ok(BudgetMode::On(None)),
            "off" => Ok(BudgetMode::Off),
            s => {
                let pct = s.strip_suffix('%').and_then(|n| n.trim().parse::<f64>().ok()).filter(|p| *p > 0.0 && *p <= 100.0);
                pct.map(|p| BudgetMode::On(Some(p / 100.0)))
                    .ok_or_else(|| anyhow::anyhow!("tx.budget must be \"auto\", \"off\" or a share such as \"5%\", got \"{s}\""))
            }
        }
    }

    pub fn limits(&self) -> Limits {
        let mut l = Limits::default();
        let c = &self.limits;
        if let Some(v) = c.max_clients {
            l.max_clients = v;
        }
        if let Some(v) = c.max_pending_clients {
            l.max_pending_clients = v;
        }
        if let Some(v) = c.max_subscriptions {
            l.max_subscriptions = v;
        }
        if let Some(v) = c.max_queued_bytes {
            l.max_queued_bytes = v;
        }
        if let Some(v) = c.sends_per_minute {
            l.sends_per_minute = v;
        }
        if let Some(v) = c.min_send_gap_ms {
            l.min_send_gap_ms = v;
        }
        if let Some(v) = c.min_send_gap_exempt_bytes {
            l.min_send_gap_exempt_bytes = (v > 0).then_some(v);
        }
        if let Some(v) = c.hello_timeout_ms {
            l.hello_timeout_ms = v;
        }
        l
    }
}

/// Largest event a replay can carry, in bytes (a 163-byte payload in base64 with a 64-byte path in
/// hex and every metadata field, or a received text with its JSON envelope), rounded up.
pub const MAX_EVENT_BYTES: usize = 1024;
/// Upper bound on what one replay may queue for a client: both archives full of the largest events.
pub const MAX_REPLAY_BYTES: usize = 32 * 1024 * 1024;

impl Config {
    /// Checks `[archive]` and `[limits]` (audit F4): a replay is not metered against the slow-consumer
    /// limit, so the archive size is what bounds the memory one replay can take.
    pub fn check_archive_and_limits(&self) -> anyhow::Result<()> {
        let a = &self.archive;
        if a.max_entries == 0 {
            anyhow::bail!("archive.max_entries must be at least 1");
        }
        // Two archives (channel data and texts) of `max_entries` each.
        let worst = a.max_entries.saturating_mul(2).saturating_mul(MAX_EVENT_BYTES);
        if worst > MAX_REPLAY_BYTES {
            anyhow::bail!(
                "archive.max_entries = {} is too large: a full replay could queue {} MiB for one client (limit {} MiB)",
                a.max_entries,
                worst / (1024 * 1024),
                MAX_REPLAY_BYTES / (1024 * 1024)
            );
        }
        if a.max_age_hours == 0 {
            anyhow::bail!("archive.max_age_hours must be at least 1");
        }
        let l = self.limits();
        if l.max_clients == 0 {
            anyhow::bail!("limits.max_clients must be at least 1");
        }
        Ok(())
    }
}

fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}

pub fn default_config_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".config"));
    base.join("meshcored").join("config.toml")
}

pub fn default_state_dir() -> PathBuf {
    if cfg!(target_os = "macos") {
        home().join("Library/Application Support/meshcored")
    } else {
        std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home().join(".local/state"))
            .join("meshcored")
    }
}

pub fn control_socket_path(state_dir: &Path) -> PathBuf {
    state_dir.join("control.sock")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_defaults() {
        let c: Config = toml::from_str(
            r#"
            [listen]
            port = 9000
            [join]
            policy = "allow"
            [[pairing.allow]]
            name = "bridge"
            public_key = "AAAA"
            permissions = ["raw"]
            [limits]
            min_send_gap_ms = 0
        "#,
        )
        .unwrap();
        assert_eq!(c.listen.port, 9000);
        assert_eq!(c.join.policy, JoinPolicy::Allow);
        assert_eq!(c.archive.max_entries, 200);
        assert_eq!(c.limits().min_send_gap_ms, 0);
        assert_eq!(c.limits().sends_per_minute, 30);
        assert!(toml::from_str::<Config>("bogus = 1").is_err());
        assert_eq!(c.budget_mode().unwrap(), crate::airtime::BudgetMode::On(None));
        let off: Config = toml::from_str("[tx]\nbudget = \"off\"").unwrap();
        assert_eq!(off.budget_mode().unwrap(), crate::airtime::BudgetMode::Off);
        let pct: Config = toml::from_str("[tx]\nbudget = \"5%\"").unwrap();
        assert_eq!(pct.budget_mode().unwrap(), crate::airtime::BudgetMode::On(Some(0.05)));
        let bad: Config = toml::from_str("[tx]\nbudget = \"lots\"").unwrap();
        assert!(bad.budget_mode().is_err());
    }

    #[test]
    fn archive_and_limits_are_checked() {
        assert!(Config::default().check_archive_and_limits().is_ok());
        let ok: Config = toml::from_str("[archive]\nmax_entries = 1000").unwrap();
        assert!(ok.check_archive_and_limits().is_ok());
        for bad in ["[archive]\nmax_entries = 0", "[archive]\nmax_entries = 100000", "[archive]\nmax_age_hours = 0", "[limits]\nmax_clients = 0"] {
            let c: Config = toml::from_str(bad).unwrap();
            assert!(c.check_archive_and_limits().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_radio_timeout_below_the_driver_bound_is_raised() {
        let mut c = Config::default();
        assert_eq!(c.fix_timeouts(), None, "the defaults are consistent");
        assert!(c.tx.radio_timeout_ms >= c.min_radio_timeout_ms());
        let mut c: Config = toml::from_str("[tx]\nradio_timeout_ms = 10000\n[radio]\nsend_timeout_ms = 15000").unwrap();
        let w = c.fix_timeouts().unwrap();
        assert!(w.contains("10000"), "{w}");
        assert_eq!(c.tx.radio_timeout_ms, 8000 + 2 * 5000 + 15000 + 1000);
        assert_eq!(c.fix_timeouts(), None);
    }
}
