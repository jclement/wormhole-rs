//! The rendezvous layer: everything up to and including an established, encrypted
//! [`Wormhole`]. Owned by the core worker; see DESIGN.md §"core" for the wire contract.

pub mod crypto;
pub mod mailbox;
pub mod wordlist;
mod wormhole;

pub use wormhole::{
    Incoming, Mood, PendingWormhole, Rendezvous, Wormhole, WormholeConfig, WormholeError,
};
