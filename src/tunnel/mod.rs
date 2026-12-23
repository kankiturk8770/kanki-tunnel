//! The tunnel engine: encrypted links between two servers (entry -> exit) and the forwarded ports
//! they carry, plus AmneziaWG interfaces and kernel forwards. Driven by `agent` (enrolled in a
//! controller) or by `run` (a local file).
#[path = "transport/awg.rs"]
pub mod awg;
#[path = "transport/dgram.rs"]
pub mod dgram;
pub mod engine;
#[path = "transport/exit_udp.rs"]
pub mod exit_udp;
#[path = "transport/faketcp.rs"]
pub mod faketcp;
#[path = "transport/fec.rs"]
pub mod fec;
#[path = "transport/ft_rules.rs"]
mod ft_rules;
#[path = "transport/ft_wire.rs"]
mod ft_wire;
#[path = "transport/game.rs"]
pub mod game;
#[path = "transport/game_code.rs"]
mod game_code;
#[path = "transport/h2ws.rs"]
pub mod h2ws;
#[path = "transport/hq.rs"]
pub mod hq;
#[path = "transport/kcp.rs"]
mod kcp;
#[path = "transport/kfwd.rs"]
pub mod kfwd;
pub mod link;
mod links;
pub mod meter;
#[path = "transport/mux.rs"]
pub mod mux;
#[path = "transport/obfs.rs"]
pub mod obfs;
#[path = "transport/outbox.rs"]
mod outbox;
#[path = "transport/peers.rs"]
mod peers;
pub mod probe;
#[path = "transport/quic.rs"]
pub mod quic;
#[path = "transport/salamander.rs"]
pub mod salamander;
mod users;
pub(crate) use crate::sys;

#[cfg(test)]
mod tests;
