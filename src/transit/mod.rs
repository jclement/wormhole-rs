//! The bulk-data layer. Given a 32-byte transit key and the peer's hints, produce a
//! [`RecordPipe`]: an authenticated, encrypted, ordered record stream. Owned by the transit
//! worker; see DESIGN.md §"transit".

use serde::{Deserialize, Serialize};

/// Which end of the transfer we are; it decides handshake strings and record keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitRole {
    Sender,
    Receiver,
}

/// The `"transit"` application message both sides exchange over the wormhole, verbatim
/// in the Python client's shape: `{"abilities-v1": [...], "hints-v1": [...]}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransitMessage {
    #[serde(rename = "abilities-v1")]
    pub abilities: Vec<serde_json::Value>,
    #[serde(rename = "hints-v1")]
    pub hints: Vec<serde_json::Value>,
}

/// An established, encrypted record stream to the peer.
pub struct RecordPipe {
    _private: (),
}
