//! Wires the pieces together: store, hub, listener, control socket.

use mc_radio::Radio;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::config::Config;
use crate::hub::Hub;
use crate::store::Store;

pub struct Daemon {
    pub hub: Arc<Hub>,
    pub addr: SocketAddr,
    /// Address of the HTTP status endpoint, when enabled.
    pub status_addr: Option<SocketAddr>,
    tasks: Vec<JoinHandle<()>>,
    control_path: Option<PathBuf>,
}

impl Daemon {
    /// Binds `127.0.0.1:<port>` (never another interface) and starts serving.
    pub async fn start(cfg: Config, radio: Arc<dyn Radio>, store: Store, control_path: Option<PathBuf>) -> anyhow::Result<Daemon> {
        cfg.check_archive_and_limits()?;
        let listener = TcpListener::bind(("127.0.0.1", cfg.listen.port))
            .await
            .map_err(|e| anyhow::anyhow!("cannot bind 127.0.0.1:{}: {e} (is another meshcored or the app's Local API running?)", cfg.listen.port))?;
        let addr = listener.local_addr()?;
        let status_listener = if cfg.status_http.enabled {
            Some(TcpListener::bind(("127.0.0.1", cfg.status_http.port)).await.map_err(|e| {
                anyhow::anyhow!("cannot bind the status endpoint 127.0.0.1:{}: {e}", cfg.status_http.port)
            })?)
        } else {
            None
        };
        let hub = Hub::start(radio, store, &cfg).await?;
        if CONFIG_PATH.get().and_then(|p| warn_if_loose_config(p)).is_some() {
            // No path here: `status` also goes out over HTTP.
            hub.add_warning("the config file is writable by group or others; it holds notify_command (chmod 600 it)");
        }
        let mut tasks = vec![tokio::spawn(crate::server::serve(hub.clone(), listener))];
        let status_addr = status_listener.as_ref().and_then(|l| l.local_addr().ok());
        if let Some(l) = status_listener {
            tasks.push(tokio::spawn(crate::statushttp::serve(hub.clone(), l)));
        }
        if let Some(p) = &control_path {
            let l = crate::control::bind(p)?;
            tasks.push(tokio::spawn(crate::control::serve(hub.clone(), l)));
        }
        tracing::info!("Local API listening on ws://{addr}{}", localapi::PATH);
        Ok(Daemon { hub, addr, status_addr, tasks, control_path })
    }

    pub fn status_url(&self) -> Option<String> {
        self.status_addr.map(|a| format!("http://{a}/status"))
    }

    pub fn url(&self) -> String {
        format!("ws://{}{}", self.addr, localapi::PATH)
    }

    /// Holds the radio's queue read, lets the hub finish the events already received (F24), closes
    /// every connection with 1001, then stops the listeners.
    pub async fn stop(self) {
        self.hub.stop_gracefully().await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        for t in &self.tasks {
            t.abort();
        }
        if let Some(p) = &self.control_path {
            let _ = std::fs::remove_file(p);
        }
    }
}

static CONFIG_PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// The config file `run` loaded (if any), so `start` can check its permissions once logging is up.
pub fn set_config_path(path: PathBuf) {
    let _ = CONFIG_PATH.set(path);
}

/// Warns when the config file can be written by anyone but the owner: it holds `notify_command`,
/// which the daemon runs (F21). Returns the warning for tests.
pub fn warn_if_loose_config(path: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).ok()?.permissions().mode();
    if mode & 0o022 == 0 {
        return None;
    }
    let w = format!(
        "{} is writable by group or others (mode {:o}); it holds notify_command, which meshcored runs. Run: chmod 600 {}",
        path.display(),
        mode & 0o777,
        path.display()
    );
    tracing::warn!("{w}");
    Some(w)
}
