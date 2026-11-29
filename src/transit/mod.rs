//! The bulk-data layer. Given a 32-byte transit key, our role, our relay(s) and the peer's
//! `"transit"` message, produce a [`RecordPipe`]: an authenticated, encrypted, ordered
//! record stream. It knows nothing about files or about the wormhole that carried the hints;
//! see DESIGN.md §"transit".
//!
//! Typical use (the `transfer` layer does this):
//!
//! ```no_run
//! # async fn demo(transit_key: Vec<u8>, peer_message: wormhole::transit::TransitMessage) -> Result<(), wormhole::transit::TransitError> {
//! use wormhole::transit::{Transit, TransitConfig, TransitKey, TransitRole};
//! let transit = Transit::new(TransitRole::Sender, TransitConfig::default()).await?;
//! let ours = transit.message();             // send as {"transit": ours} over the wormhole
//! // ... receive the peer's {"transit": ...} as `peer_message` ...
//! let key = TransitKey::from_slice(&transit_key)?;
//! let mut pipe = transit.connect(&key, &peer_message).await?;
//! pipe.send_record(b"hello").await?;
//! # Ok(()) }
//! ```

mod connect;
pub mod handshake;
pub mod hints;
pub mod records;

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use hkdf::Hkdf;
use sha2::Sha256;

use crate::net::Dialer;

pub(crate) use connect::Listeners;
pub use connect::Transit;
pub use hints::{
    DirectHint, Hint, HintParseError, RelayHint, TransitMessage, parse_tcp_hint_string,
};
pub use records::{MAX_RECORD_LEN, RecordPipe, RecordReader, RecordWriter};

/// Which end of the transfer we are; it decides handshake strings and record keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitRole {
    Sender,
    Receiver,
}

// ---- Key ----

/// The 32-byte transit key, `wormhole.derive_key("{appid}/transit-key", 32)`. Every
/// handshake string, the relay token and both record keys are HKDF sub-keys of it.
#[derive(Clone)]
pub struct TransitKey([u8; 32]);

impl TransitKey {
    pub fn new(bytes: [u8; 32]) -> Self {
        TransitKey(bytes)
    }

    /// Takes a key from a slice (what `Wormhole::derive_key` returns); it must be 32 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, TransitError> {
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| TransitError::InvalidKey { len: bytes.len() })?;
        Ok(TransitKey(array))
    }

    /// HKDF-SHA256(ikm = key, salt = none, info) truncated to 32 bytes: Python's
    /// `HKDF(key, 32, CTXinfo=info)`.
    pub(crate) fn derive(&self, info: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        // expand only fails for outputs over 255 * 32 bytes; 32 is always fine.
        Hkdf::<Sha256>::new(None, &self.0)
            .expand(info, &mut out)
            .unwrap_or_else(|_| unreachable!("32-byte HKDF output is always valid"));
        out
    }
}

impl fmt::Debug for TransitKey {
    /// Never prints the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TransitKey(..)")
    }
}

// ---- Configuration ----

/// Upstream's per-connection negotiation timeout (`transit.TIMEOUT`).
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
/// Upstream gives up on the whole race after twice the negotiation timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(120);
/// Upstream's head start for direct hints over the relay (`Common.RELAY_DELAY`), applied
/// again for each lower relay priority tier.
pub const DEFAULT_RELAY_DELAY: Duration = Duration::from_secs(2);

/// How to connect. [`Default`] matches the Python client: listen, try direct hints, and use
/// the public relay after a 2-second head start.
#[derive(Debug, Clone)]
pub struct TransitConfig {
    /// Our relays, offered to the peer and tried ourselves. Parse user input with
    /// [`TransitConfig::with_relay`] or [`parse_tcp_hint_string`].
    pub relays: Vec<RelayHint>,
    /// Listen for and attempt direct connections. Off = relay-only (hides our addresses).
    pub allow_direct: bool,
    /// Use relays (ours and the peer's). Off = direct-only.
    pub allow_relay: bool,
    /// Addresses to advertise instead of discovering the interfaces' (tests use loopback).
    pub advertise_addresses: Option<Vec<std::net::IpAddr>>,
    /// How to connect. With a Tor dialer we never listen or advertise an address, and only
    /// public peer hints are tried.
    pub dialer: Dialer,
    pub relay_delay: Duration,
    pub handshake_timeout: Duration,
    pub connect_timeout: Duration,
}

impl Default for TransitConfig {
    fn default() -> Self {
        let default_relay = parse_tcp_hint_string(crate::DEFAULT_TRANSIT_RELAY)
            .map(|hint| RelayHint { hints: vec![hint] })
            .into_iter()
            .collect();
        TransitConfig {
            relays: default_relay,
            allow_direct: true,
            allow_relay: true,
            advertise_addresses: None,
            dialer: Dialer::direct(),
            relay_delay: DEFAULT_RELAY_DELAY,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }
}

impl TransitConfig {
    /// Replaces the relay list with the single relay `url` (`tcp:host:port`), as Python's
    /// `--transit-helper` does.
    pub fn with_relay(mut self, url: &str) -> Result<Self, TransitError> {
        let hint = parse_tcp_hint_string(url)?;
        self.relays = vec![RelayHint { hints: vec![hint] }];
        Ok(self)
    }
}

// ---- Which path won ----

/// How the winning connection reached the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// A TCP connection straight to (or from) the peer.
    Direct,
    /// Through a transit relay.
    Relay,
}

/// The winning connection, for the UI ("connected directly to 192.168.1.5:40000").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionPath {
    pub kind: PathKind,
    /// Whether the connection goes through Tor (to the peer or to the relay, as `kind` says).
    pub via_tor: bool,
    /// The TCP peer: the other client for direct connections, the relay server otherwise.
    /// `None` over Tor, where the TCP peer is only the local proxy.
    pub remote: Option<SocketAddr>,
    /// True if the peer connected to our listener rather than we to it.
    pub inbound: bool,
    /// Python-style description: `->tcp:host:port`, `->relay:tcp:host:port`, `<-ip:port`,
    /// with `tor` in front of an outbound one made through Tor.
    pub description: String,
}

impl ConnectionPath {
    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        ConnectionPath {
            kind: PathKind::Direct,
            via_tor: false,
            remote: None,
            inbound: false,
            description: "test".into(),
        }
    }
}

impl fmt::Display for ConnectionPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.description)
    }
}

// ---- Errors ----

/// Everything that can go wrong establishing or using a transit connection.
#[derive(Debug, thiserror::Error)]
pub enum TransitError {
    #[error("{context}: {source}")]
    Io {
        context: String,
        source: std::io::Error,
    },
    #[error("transit handshake failed: {0}")]
    Handshake(String),
    #[error("could not connect to the other side: {0}")]
    NoConnection(String),
    #[error("timed out connecting to the other side after {seconds}s ({detail})")]
    Timeout { seconds: u64, detail: String },
    #[error("transit key must be 32 bytes, got {len}")]
    InvalidKey { len: usize },
    #[error(transparent)]
    InvalidHint(#[from] HintParseError),
    #[error("record of {len} bytes exceeds the {max}-byte limit")]
    RecordTooLarge { len: usize, max: usize },
    #[error("record of {len} bytes is too short to hold a nonce and tag")]
    RecordTooSmall { len: usize },
    #[error("out-of-order record: expected nonce {expected}, got {got}")]
    BadNonce { expected: u64, got: String },
    #[error("record failed to decrypt: corrupted, or not from our peer")]
    Decrypt,
    #[error("record encryption failed")]
    Encrypt,
    #[error("record nonce space exhausted")]
    NonceExhausted,
    #[error("connection closed in the middle of a record")]
    Truncated,
    #[error("the other side closed the connection")]
    Closed,
}

impl TransitError {
    pub(crate) fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        TransitError::Io {
            context: context.into(),
            source,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_debug_hides_the_bytes() {
        assert_eq!(
            format!("{:?}", TransitKey::new([0xab; 32])),
            "TransitKey(..)"
        );
    }

    #[test]
    fn key_must_be_32_bytes() {
        assert!(matches!(
            TransitKey::from_slice(&[0; 31]),
            Err(TransitError::InvalidKey { len: 31 })
        ));
        assert!(TransitKey::from_slice(&[0; 32]).is_ok());
    }

    #[test]
    fn default_config_uses_the_public_relay() {
        let config = TransitConfig::default();
        assert_eq!(
            config.relays,
            vec![RelayHint {
                hints: vec![DirectHint::new("transit.magic-wormhole.io", 4001)]
            }]
        );
        assert!(config.allow_direct && config.allow_relay);
    }

    #[test]
    fn with_relay_rejects_garbage() {
        assert!(TransitConfig::default().with_relay("http://x").is_err());
        let config = TransitConfig::default()
            .with_relay("tcp:127.0.0.1:9")
            .expect("valid relay");
        assert_eq!(config.relays[0].hints[0].port, 9);
    }
}
