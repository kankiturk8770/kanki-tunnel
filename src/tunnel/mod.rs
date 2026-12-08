//! The tunnel engine: encrypted links between two servers (entry -> exit) and the forwarded ports
//! they carry, plus AmneziaWG interfaces and kernel forwards. Driven by `agent` (enrolled in a
//! controller) or by `run` (a local file).
#[path = "transport/awg.rs"]
pub mod awg;
#[path = "transport/dgram.rs"]
pub mod dgram;
pub mod engine;
#[path = "transport/faketcp.rs"]
pub mod faketcp;
#[path = "transport/fec.rs"]
pub mod fec;
#[path = "transport/game.rs"]
pub mod game;
#[path = "transport/h2ws.rs"]
pub mod h2ws;
#[path = "transport/hq.rs"]
pub mod hq;
#[path = "transport/kfwd.rs"]
pub mod kfwd;
pub mod link;
pub mod meter;
#[path = "transport/mux.rs"]
pub mod mux;
#[path = "transport/obfs.rs"]
pub mod obfs;
pub mod probe;
#[path = "transport/quic.rs"]
pub mod quic;
#[path = "transport/salamander.rs"]
pub mod salamander;
pub(crate) use crate::sys;

#[cfg(test)]
mod tests;
