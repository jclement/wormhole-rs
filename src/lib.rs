//! wormhole-rs: a from-scratch, wire-compatible implementation of magic-wormhole.
//!
//! Layering (each layer only knows the one below it; see DESIGN.md):
//!
//! - [`net`]: the [`net::Dialer`] every outbound connection of a wormhole goes through: direct
//!   TCP, or only Tor's SOCKS proxy. Every layer below it in this list uses it.
//! - [`tor`]: finds or launches the Tor behind such a dialer (`--tor`).
//! - [`core`]: codes, wordlist, SPAKE2, phase encryption, and the mailbox (rendezvous)
//!   client. Produces a [`core::Wormhole`]: an encrypted, ordered JSON message channel to
//!   exactly one peer, plus a shared key to derive sub-keys from.
//! - [`transit`]: the bulk-data pipe: direct TCP + relay hints, the transit handshake, and
//!   encrypted length-prefixed records. Knows nothing about files.
//! - [`dilation`]: Dilation, a durable multiplexed peer-to-peer connection (subchannels as
//!   tokio streams) set up over core's mailbox, interoperable with Python's `w.dilate()`.
//! - [`transfer`]: the file-transfer application protocol (text / file / directory offers,
//!   answers, the final sha256 ack) and `wormhole ssh`. Uses core + transit.
//! - [`ui`]: progress reporting: the ratatui TUI and a plain fallback for pipes/CI.
//! - [`update`]: `wormhole-rs update` and the "newer version available" notice
//!   (GitHub releases, checksum-verified; independent of the layers above).
//!
//! `main.rs`/`cli.rs` wire these together and own nothing but argument parsing.

// Tests may open sockets however they like; see clippy.toml for the rule everywhere else.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod core;
pub mod dilation;
pub mod net;
pub mod tor;
pub mod transfer;
pub mod transit;
pub mod ui;
pub mod update;

#[doc(hidden)]
pub mod testing;

/// The application id every compatible client uses; it scopes nameplates on the mailbox
/// server and is the SPAKE2 identity. Changing it breaks interop with every other client.
pub const APPID: &str = "lothar.com/wormhole/text-or-file-xfer";

/// Default public rendezvous (mailbox) server, as used by the Python client.
pub const DEFAULT_MAILBOX_URL: &str = "ws://relay.magic-wormhole.io:4000/v1";

/// Default public transit relay, in the Python client's hint syntax.
pub const DEFAULT_TRANSIT_RELAY: &str = "tcp:transit.magic-wormhole.io:4001";
