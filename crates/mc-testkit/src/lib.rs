//! Test helpers: `FakeRadio` (a scriptable in-memory radio) and `TestClient` (a Local API client).

mod client;
mod fake;
mod serial;

pub use client::{ClientError, TestClient};
pub use fake::{FakeRadio, Sent};
pub use serial::{FakeSerial, NodeSpec, Reply, Unwedge};
