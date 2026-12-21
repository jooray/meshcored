//! `meshcored`: one process holds the radio and serves the Local API (DESIGN 1).
//!
//! Layers: `server` (WebSocket) -> `hub` (subscriptions, archive, pairing, rate limits) ->
//! `tx` (single path to the transmitter) -> `mc_radio::Radio` driver.

#![recursion_limit = "256"]

pub mod airtime;
pub mod companion;
pub mod config;
pub mod control;
pub mod daemon;
pub mod hub;
pub mod launchd;
pub mod logging;
pub mod pairing;
pub mod probe;
pub mod server;
pub mod statushttp;
pub mod store;
pub mod tx;
pub mod watchdog;

pub use daemon::Daemon;

/// Package version, e.g. `0.1.0`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Build id from `build.rs`: short git commit, `-dirty` for uncommitted changes, or `unknown`.
pub const BUILD: &str = env!("MESHCORED_BUILD");
/// What `meshcored --version` prints after the name, e.g. `0.1.0 (1a2b3c4d5e6f)`.
pub const LONG_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("MESHCORED_BUILD"), ")");
