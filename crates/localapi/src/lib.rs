//! MeshCore Local API, protocol 1 (specification: <https://github.com/jooray/meshcore-local-api>):
//! protocol constants, error and close codes, limits, P-256 pairing crypto, input validation and the region catalogue. No I/O;
//! the server lives in `meshcored` and is driven by these definitions.

pub mod crypto;
pub mod protocol;
pub mod regions;

pub use protocol::*;
