//! The high-level wormhole handle: allocate or claim a nameplate, run SPAKE2, verify the
//! peer with the "version" phase, then exchange numbered, encrypted application messages.

use serde_json::Value;

/// How a wormhole ended; sent to the mailbox server on close (it only logs it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mood {
    Happy,
    Lonely,
    Scary,
    Errory,
}

/// Connection settings. `app_versions` is sent (encrypted) in the "version" phase.
#[derive(Debug, Clone)]
pub struct WormholeConfig {
    pub mailbox_url: String,
    pub appid: String,
    pub app_versions: Value,
}

#[derive(Debug, thiserror::Error)]
pub enum WormholeError {
    /// The peer's PAKE or version message did not decrypt: wrong code, or an attacker guessed.
    #[error("the code was wrong, or someone else tried to use it (key confirmation failed)")]
    WrongCode,
    #[error("mailbox server: {0}")]
    Server(String),
    #[error("protocol violation: {0}")]
    Protocol(String),
    #[error("connection: {0}")]
    Io(String),
}

/// An established wormhole. Construction (allocate/claim, PAKE, version check) is the core
/// worker's job; the methods below are the contract `transfer` and `transit` build on.
pub struct Wormhole {
    _private: (),
}

impl Wormhole {
    /// Encrypts and sends the next numbered application message ("0", "1", ...).
    pub async fn send_json(&mut self, _message: &Value) -> Result<(), WormholeError> {
        todo!("core worker")
    }

    /// Receives, decrypts and returns the peer's next numbered message, in order.
    pub async fn receive_json(&mut self) -> Result<Value, WormholeError> {
        todo!("core worker")
    }

    /// HKDF-SHA256 of the shared key with `purpose` as the info string, like Python's
    /// `Wormhole.derive_key`. Transit uses `"{appid}/transit-key"`.
    pub fn derive_key(&self, _purpose: &str, _length: usize) -> Vec<u8> {
        todo!("core worker")
    }

    /// The peer's decrypted `app_versions` from the version phase.
    pub fn peer_versions(&self) -> &Value {
        todo!("core worker")
    }

    /// Releases the nameplate and closes the mailbox with `mood`.
    pub async fn close(self, _mood: Mood) -> Result<(), WormholeError> {
        todo!("core worker")
    }
}
