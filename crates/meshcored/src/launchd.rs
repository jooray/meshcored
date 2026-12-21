//! launchd LaunchAgent for the daemon (DESIGN 9.4, R10): `meshcored install-launchd`.

use std::path::{Path, PathBuf};

pub const DEFAULT_LABEL: &str = "local.meshcored";

pub struct Plist<'a> {
    pub label: &'a str,
    pub binary: &'a Path,
    pub config: &'a Path,
    pub log_dir: &'a Path,
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

impl Plist<'_> {
    /// KeepAlive restarts the daemon whenever it exits (also after the stall watchdog's exit);
    /// ThrottleInterval keeps a crash loop from spinning. ProcessType Standard: `Background` lets
    /// macOS throttle CPU, I/O and timer precision, which
    /// a daemon with 5 s serial timeouts cannot afford (audit F13).
    pub fn render(&self) -> String {
        let log = self.log_dir.join("launchd.log");
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin}</string>
        <string>--config</string>
        <string>{cfg}</string>
        <string>run</string>
    </array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>ThrottleInterval</key><integer>10</integer>
    <key>ProcessType</key><string>Standard</string>
    <key>ExitTimeOut</key><integer>20</integer>
    <key>StandardOutPath</key><string>{log}</string>
    <key>StandardErrorPath</key><string>{log}</string>
</dict>
</plist>
"#,
            label = esc(self.label),
            bin = esc(&self.binary.to_string_lossy()),
            cfg = esc(&self.config.to_string_lossy()),
            log = esc(&log.to_string_lossy()),
        )
    }
}

pub fn agents_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join("Library/LaunchAgents")
}

pub fn plist_path(label: &str) -> PathBuf {
    agents_dir().join(format!("{label}.plist"))
}

pub fn default_log_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join("Library/Logs/meshcored")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_has_keepalive_and_escapes_paths() {
        let p = Plist {
            label: "local.meshcored",
            binary: Path::new("/Users/a&b/meshcored/meshcored"),
            config: Path::new("/Users/a/.config/meshcored/config.toml"),
            log_dir: Path::new("/Users/a/Library/Logs/meshcored"),
        }
        .render();
        assert!(p.contains("<key>KeepAlive</key><true/>"));
        assert!(p.contains("<key>ThrottleInterval</key><integer>10</integer>"));
        assert!(p.contains("/Users/a&amp;b/meshcored/meshcored"));
        assert!(p.contains("<string>run</string>"));
        assert!(p.contains("launchd.log"));
        assert!(p.contains("<key>ProcessType</key><string>Standard</string>"));
    }
}
