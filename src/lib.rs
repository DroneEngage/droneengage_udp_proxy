//! DroneEngage standalone UDP relay server: relays MAVLink between a drone's
//! de_mavlink module and a third-party GCS, driven by comm servers over an
//! S2S-authenticated wss control API.

pub mod colors;
pub mod config;
pub mod control_server;
pub mod gcs_policy;
pub mod kernel_buffers;
pub mod relay_pairs;
pub mod s2s_auth;
pub mod state_store;
pub mod util;

use std::sync::Arc;

/// Log sink shared by the modules.
pub type LogFn = Arc<dyn Fn(&str) + Send + Sync>;

/// Millisecond clock, injectable for tests.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// A logger that drops everything.
pub fn null_log() -> LogFn {
    Arc::new(|_: &str| {})
}

pub use config::Config;
pub use control_server::{ControlDeps, ControlServer};
pub use relay_pairs::{EngineDeps, OpenParams, PairEvent, RelayPairs};
