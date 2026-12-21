use anyhow::Context;
use clap::{Parser, Subcommand};
use mc_radio::Radio;
use mc_testkit::FakeRadio;
use meshcored::companion::{CompanionCfg, CompanionRadio, SerialPortOpener};
use meshcored::config::Config;
use meshcored::control;
use meshcored::store::Store;
use meshcored::Daemon;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "meshcored", version = meshcored::LONG_VERSION, about = "MeshCore radio daemon with the Local API v1")]
struct Cli {
    /// Config file (default: ~/.config/meshcored/config.toml if it exists)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the daemon in the foreground
    Run {
        /// Override the listen port
        #[arg(long)]
        port: Option<u16>,
    },
    /// Daemon state; exit code 0 only when the radio is ready
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Approve or deny clients that wait for pairing
    Pair {
        #[command(subcommand)]
        cmd: PairCmd,
    },
    /// Paired clients
    Clients {
        #[command(subcommand)]
        cmd: ClientsCmd,
    },
    /// Requests to add a hashtag channel (`join = "ask"`)
    Join {
        #[command(subcommand)]
        cmd: JoinCmd,
    },
    /// The radio: accept a changed node
    Radio {
        #[command(subcommand)]
        cmd: RadioCmd,
    },
    /// Open a serial port, say what is on it, close it. Transmits nothing and changes nothing on the
    /// node. The daemon must not be running (the port is exclusive).
    Probe {
        port: String,
        #[arg(long, default_value_t = 115_200)]
        baud: u32,
        /// Seconds to wait for the node
        #[arg(long, default_value_t = 40)]
        wait: u64,
        #[arg(long)]
        json: bool,
    },
    /// Write the launchd LaunchAgent (~/Library/LaunchAgents/local.meshcored.plist)
    InstallLaunchd {
        #[arg(long, default_value = meshcored::launchd::DEFAULT_LABEL)]
        label: String,
        /// Binary to run (default: this one)
        #[arg(long)]
        binary: Option<PathBuf>,
        /// Print the plist instead of writing it
        #[arg(long)]
        print: bool,
        /// Also (re)load it with launchctl bootstrap
        #[arg(long)]
        load: bool,
    },
    /// Unload and remove the LaunchAgent
    UninstallLaunchd {
        #[arg(long, default_value = meshcored::launchd::DEFAULT_LABEL)]
        label: String,
    },
}

#[derive(Subcommand)]
enum RadioCmd {
    /// Use the node that is connected now, although it differs from the pinned one (DESIGN 15.4, S9)
    Accept,
    /// The node's manual contact add: `on` = the node no longer adds a contact for every new
    /// advert (auto-add off), `off` = it does again (the default), `status` = show it
    ManualAdd {
        #[arg(value_enum)]
        mode: ManualAddMode,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ManualAddMode {
    On,
    Off,
    Status,
}

#[derive(Subcommand)]
enum PairCmd {
    List,
    /// Approve the request that is waiting right now with this fingerprint
    Approve {
        fingerprint: String,
        /// Extra permissions, e.g. `raw`
        #[arg(long)]
        allow: Vec<String>,
    },
    Deny {
        fingerprint: String,
    },
}

#[derive(Subcommand)]
enum ClientsCmd {
    List,
    /// Forget a client, close its connections and drop its archived data
    Revoke { fingerprint: String },
}

#[derive(Subcommand)]
enum JoinCmd {
    List,
    Approve {
        fingerprint: String,
        #[arg(long)]
        channel: Option<String>,
    },
    Deny {
        fingerprint: String,
        #[arg(long)]
        channel: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    if let Err(e) = real_main().await {
        eprintln!("meshcored: {e:#}");
        std::process::exit(1);
    }
}

async fn real_main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let mut cfg = Config::load_or_default(cli.config.as_deref())?;
    match cli.cmd {
        Cmd::Run { port } => {
            if let Some(p) = port {
                cfg.listen.port = p;
            }
            // Checked for loose permissions once logging is up (audit F21).
            if let Some(p) = cli.config.clone().or_else(|| Some(meshcored::config::default_config_path()).filter(|p| p.exists())) {
                meshcored::daemon::set_config_path(p);
            }
            run(cfg).await
        }
        Cmd::Status { json } => {
            let sock = cfg.control_socket();
            let s = control::call(&sock, json!({"cmd":"status"})).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&s)?);
            } else {
                println!("state:    {}", s["state"].as_str().unwrap_or("?"));
                println!(
                    "version:  {} (build {}, schema {})",
                    s["version"].as_str().unwrap_or("?"),
                    s["build"].as_str().unwrap_or("?"),
                    s["schema"]
                );
                println!("mode:     {}", s["mode"].as_str().unwrap_or("?"));
                println!("node:     {} ({})", s["name"].as_str().unwrap_or("?"), s["pubkey"].as_str().unwrap_or("?"));
                println!("channels: {}", s["channels"]);
                println!("clients:  {} connected, {} waiting for approval", s["connections"], s["pendingRequests"]);
                for c in s["clients"].as_array().into_iter().flatten() {
                    println!(
                        "          {} ({}), connected {} s",
                        c["name"].as_str().unwrap_or("?"),
                        c["fingerprint"].as_str().unwrap_or("?"),
                        c["connectedSecs"]
                    );
                }
                println!("traffic:  {}", s["counters"]);
                println!(
                    "archive:  {} frames, {} texts, up {} s",
                    s["archiveFrames"], s["archiveTexts"], s["uptimeSecs"]
                );
                if let Some(r) = s.get("radio").filter(|r| !r.is_null()) {
                    println!(
                        "link:     {} (firmware {}); wedges {}, app-start retries {}, reopens {}, hard resets {}, reboots {}",
                        r["link"].as_str().unwrap_or("?"),
                        r["firmware"].as_str().unwrap_or("?"),
                        r["wedges"], r["appStartRetries"], r["reopens"], r["hardResets"], r["reboots"]
                    );
                    println!(
                        "contacts: {} of {} on the node, manual add {}; adverts: {} known, {} new, {} table full, {} overwritten",
                        r["contactsOnNode"], r["maxContacts"],
                        match r["manualAddContacts"].as_bool() { Some(true) => "on", Some(false) => "off", None => "?" },
                        r["knownAdverts"], r["newAdverts"], r["contactsFull"], r["contactsDeleted"]
                    );
                    println!(
                        "          last heartbeat ok {}, last escalation {} at {} ({})",
                        r["lastHeartbeatOkAt"].as_str().unwrap_or("never"),
                        r["lastEscalation"].as_str().unwrap_or("none"),
                        r["lastEscalationAt"].as_str().unwrap_or("-"),
                        r["lastReason"].as_str().unwrap_or("-")
                    );
                    println!(
                        "          late answers {}, slow heartbeats {}, unanswered heartbeats {}",
                        r["lateReplies"], r["slowHeartbeats"], r["unansweredHeartbeats"]
                    );
                    if r["portWedged"] == true {
                        println!(
                            "PORT WEDGED since {}: {} opens failed; the USB serial adapter needs a power cycle (recover_cmd runs {}, last {})",
                            r["wedgedSince"].as_str().unwrap_or("?"),
                            r["openFailuresInARow"],
                            r["recoverRuns"],
                            r["lastRecoverResult"].as_str().unwrap_or("-")
                        );
                    }
                }
                let a = &s["airtime"];
                println!(
                    "airtime:  {} ms in the last minute, {} ms in the last hour; budget {} ms, {} ms left",
                    a["tx60sMs"], a["tx1hMs"], a["budgetMs"], a["budgetRemainingMs"]
                );
                for w in s["warnings"].as_array().into_iter().flatten() {
                    println!("warning:  {}", w.as_str().unwrap_or("?"));
                }
                if let Some(e) = s["lastError"].as_str() {
                    println!("last error: {e}");
                }
            }
            if s["state"] != "ready" {
                std::process::exit(2);
            }
            Ok(())
        }
        Cmd::Pair { cmd } => {
            let sock = cfg.control_socket();
            match cmd {
                PairCmd::List => print_requests(&control::call(&sock, json!({"cmd":"pair.list"})).await?),
                PairCmd::Approve { fingerprint, allow } => {
                    control::call(&sock, json!({"cmd":"pair.approve","fingerprint":fingerprint,"allow":allow})).await?;
                    println!("approved");
                }
                PairCmd::Deny { fingerprint } => {
                    control::call(&sock, json!({"cmd":"pair.deny","fingerprint":fingerprint})).await?;
                    println!("denied");
                }
            }
            Ok(())
        }
        Cmd::Clients { cmd } => {
            let sock = cfg.control_socket();
            match cmd {
                ClientsCmd::List => {
                    let v = control::call(&sock, json!({"cmd":"clients.list"})).await?;
                    for c in v.as_array().into_iter().flatten() {
                        println!(
                            "{}  {:<24} {:<7} perms={} connections={}",
                            c["fingerprint"].as_str().unwrap_or("?"),
                            c["name"].as_str().unwrap_or("?"),
                            c["source"].as_str().unwrap_or("?"),
                            c["permissions"],
                            c["connections"]
                        );
                    }
                }
                ClientsCmd::Revoke { fingerprint } => {
                    let v = control::call(&sock, json!({"cmd":"clients.revoke","fingerprint":fingerprint})).await?;
                    println!("revoked, {} connection(s) closed", v["closed"]);
                }
            }
            Ok(())
        }
        Cmd::Radio { cmd: RadioCmd::Accept } => {
            let v = control::call(&cfg.control_socket(), json!({"cmd":"radio.accept"})).await?;
            println!("pinned mode {} and public key {}", v["mode"], v["pubkey"]);
            Ok(())
        }
        Cmd::Radio { cmd: RadioCmd::ManualAdd { mode } } => {
            let mut req = json!({"cmd":"radio.manualAdd"});
            match mode {
                ManualAddMode::On => req["set"] = json!("on"),
                ManualAddMode::Off => req["set"] = json!("off"),
                ManualAddMode::Status => {}
            }
            let v = control::call(&cfg.control_socket(), req).await?;
            print_manual_add(&v);
            Ok(())
        }
        Cmd::Probe { port, baud, wait, json } => {
            let v = meshcored::probe::probe(&port, baud, std::time::Duration::from_secs(wait)).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                meshcored::probe::print(&v);
            }
            Ok(())
        }
        Cmd::InstallLaunchd { label, binary, print, load } => install_launchd(&cli.config, &label, binary, print, load),
        Cmd::UninstallLaunchd { label } => {
            let path = meshcored::launchd::plist_path(&label);
            let _ = launchctl(&["bootout", &format!("gui/{}/{label}", uid()?)]);
            if path.exists() {
                std::fs::remove_file(&path)?;
                println!("removed {}", path.display());
            } else {
                println!("{} does not exist", path.display());
            }
            Ok(())
        }
        Cmd::Join { cmd } => {
            let sock = cfg.control_socket();
            match cmd {
                JoinCmd::List => print_requests(&control::call(&sock, json!({"cmd":"join.list"})).await?),
                JoinCmd::Approve { fingerprint, channel } => {
                    control::call(&sock, json!({"cmd":"join.approve","fingerprint":fingerprint,"channel":channel})).await?;
                    println!("approved");
                }
                JoinCmd::Deny { fingerprint, channel } => {
                    control::call(&sock, json!({"cmd":"join.deny","fingerprint":fingerprint,"channel":channel})).await?;
                    println!("denied");
                }
            }
            Ok(())
        }
    }
}

fn print_manual_add(v: &Value) {
    let manual = v["manualAdd"] == true;
    println!(
        "manual add: {} (the node {} contacts by itself)",
        if manual { "on" } else { "off" },
        if manual { "does not add new" } else { "adds new" }
    );
    if let Some(c) = v["autoaddConfig"].as_u64() {
        let types: Vec<&str> = [(2, "chat"), (4, "repeater"), (8, "room"), (16, "sensor")]
            .into_iter()
            .filter(|(b, _)| c & b != 0)
            .map(|(_, n)| n)
            .collect();
        println!(
            "auto-add config: {c:#04x} (overwrite oldest when full: {}; still added in manual mode: {}), max hops {}",
            if c & 1 != 0 { "yes" } else { "no" },
            if types.is_empty() { "none".to_string() } else { types.join(", ") },
            v["autoaddMaxHops"]
        );
    }
}

fn print_requests(v: &Value) {
    let list = v.as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        println!("nothing is waiting");
    }
    for r in list {
        println!(
            "{}  {:<24} {}  waiting {} s",
            r["fingerprint"].as_str().unwrap_or("?"),
            r["name"].as_str().unwrap_or("?"),
            r["channel"].as_str().unwrap_or(""),
            r["ageSecs"]
        );
    }
}

fn uid() -> anyhow::Result<String> {
    let out = std::process::Command::new("id").arg("-u").output()?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn launchctl(args: &[&str]) -> anyhow::Result<()> {
    let st = std::process::Command::new("launchctl").args(args).status()?;
    anyhow::ensure!(st.success(), "launchctl {} failed ({st})", args.join(" "));
    Ok(())
}

fn install_launchd(config: &Option<PathBuf>, label: &str, binary: Option<PathBuf>, print: bool, load: bool) -> anyhow::Result<()> {
    let binary = match binary {
        Some(b) => b,
        None => std::env::current_exe()?,
    };
    let config = config.clone().unwrap_or_else(meshcored::config::default_config_path);
    let config = std::path::absolute(&config)?;
    anyhow::ensure!(config.exists(), "config file {} does not exist; create it first", config.display());
    let log_dir = meshcored::launchd::default_log_dir();
    let text = meshcored::launchd::Plist { label, binary: &binary, config: &config, log_dir: &log_dir }.render();
    if print {
        print!("{text}");
        return Ok(());
    }
    std::fs::create_dir_all(&log_dir)?;
    std::fs::create_dir_all(meshcored::launchd::agents_dir())?;
    let path = meshcored::launchd::plist_path(label);
    std::fs::write(&path, text)?;
    println!("wrote {}", path.display());
    if load {
        let domain = format!("gui/{}", uid()?);
        let _ = launchctl(&["bootout", &format!("{domain}/{label}")]);
        launchctl(&["bootstrap", &domain, &path.to_string_lossy()])?;
        println!("loaded in {domain}");
    } else {
        println!("load it with: launchctl bootstrap gui/$(id -u) {}", path.display());
    }
    Ok(())
}

async fn run(mut cfg: Config) -> anyhow::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "meshcored=info".into());
    match &cfg.log.file {
        Some(path) => {
            let w = meshcored::logging::RotatingFile::new(path, cfg.log.max_bytes, cfg.log.keep)
                .with_context(|| format!("opening the log file {}", path.display()))?;
            tracing_subscriber::fmt().with_env_filter(filter).with_ansi(false).with_writer(w).init();
        }
        None => tracing_subscriber::fmt().with_env_filter(filter).init(),
    }
    // A panic in any task, or a stuck runtime, ends the process so that launchd restarts it.
    meshcored::watchdog::install_panic_hook();
    meshcored::watchdog::start(meshcored::watchdog::STALL, meshcored::watchdog::CHECK_EVERY);
    tracing::info!("meshcored {} build {} starting", meshcored::VERSION, meshcored::BUILD);
    // WP1 (audit F1): the scheduler's safety net must not cut off a send the radio may still transmit.
    if let Some(w) = cfg.fix_timeouts() {
        tracing::warn!("{w}");
    }
    let dir = cfg.state_dir();
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let radio: Arc<dyn Radio> = match cfg.radio.mode.as_str() {
        "fake" => {
            let names: Vec<&str> = cfg.radio.fake_channels.iter().map(String::as_str).collect();
            tracing::warn!("running on the fake radio: nothing is transmitted");
            Arc::new(FakeRadio::new().with_channels(&names).with_loopback(cfg.radio.loopback))
        }
        "auto" | "companion" => {
            let opener = Arc::new(SerialPortOpener { port: cfg.radio.port.clone(), baud: cfg.radio.baud });
            Arc::new(CompanionRadio::start(opener, CompanionCfg::from_radio(&cfg.radio)))
        }
        "kiss" => anyhow::bail!("radio mode 'kiss' arrives with v2; use 'companion' (DESIGN 15)"),
        other => anyhow::bail!("unknown radio mode '{other}' (fake, auto, companion)"),
    };
    let store = Store::open(&dir.join("state.db"))?;
    let sock = cfg.control_socket();
    let daemon = Daemon::start(cfg, radio, store, Some(sock)).await?;
    wait_for_signal().await;
    tracing::info!("stopping");
    daemon.stop().await;
    Ok(())
}

async fn wait_for_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}
