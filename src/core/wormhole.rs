//! The high-level wormhole handle: allocate or claim a nameplate, run SPAKE2, verify the
//! peer with the "version" phase, then exchange numbered, encrypted application messages.
//!
//! Construction is staged so the UI can show the code before the (possibly long) wait for the
//! peer:
//!
//! ```text
//! Wormhole::connect(cfg) ─► Rendezvous ── list_nameplates()        (receiver tab completion)
//!                              │ allocate_code(len) / use_code(code)
//!                              ▼
//!                        PendingWormhole ── code(), welcome()      (show the code now)
//!                              │ establish()                       (waits for the peer)
//!                              ▼
//!                           Wormhole ── send_json / receive_json / derive_key / close
//! ```
//!
//! `Wormhole::create` and `Wormhole::join` are the two one-call shortcuts. Every stage owns its
//! [`MailboxClient`]; dropping any of them (including a cancelled future) closes the
//! connection and ends its socket task.
//!
//! The behaviour follows upstream's state machines (`_boss.py`, `_key.py`, `_receive.py`,
//! `_mailbox.py`, `_nameplate.py`), simplified to the straight line a CLI needs: no
//! reconnection (a lost server connection is an error), no journal, no dilation yet.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use spake2::{Ed25519Group, Identity, Password, Spake2};

use super::crypto::{self, KEY_LENGTH};
use super::mailbox::{MailboxClient, PeerMessage, Welcome, random_side};
use super::wordlist;

/// How far ahead of the next expected application phase we buffer out-of-order messages.
/// Bounds memory a hostile peer could make us hold; real peers are never more than a few
/// messages ahead.
const MAX_PHASE_LOOKAHEAD: u64 = 1024;

/// How a wormhole ended; sent to the mailbox server on close (it only logs it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mood {
    /// Key established and at least one message from the peer decrypted.
    Happy,
    /// We gave up without hearing from the peer.
    Lonely,
    /// A peer message failed to decrypt: wrong code, or an attacker guessing.
    Scary,
    /// Some other error (protocol, I/O, internal).
    Errory,
}

impl Mood {
    /// The mood string the server protocol uses.
    pub fn as_str(self) -> &'static str {
        match self {
            Mood::Happy => "happy",
            Mood::Lonely => "lonely",
            Mood::Scary => "scary",
            Mood::Errory => "errory",
        }
    }
}

/// Connection settings. `app_versions` is sent (encrypted) in the "version" phase.
#[derive(Debug, Clone)]
pub struct WormholeConfig {
    /// Websocket URL of the mailbox server, e.g. `ws://relay.magic-wormhole.io:4000/v1`.
    pub mailbox_url: String,
    /// Application id; scopes nameplates and is the SPAKE2 identity. Normally [`crate::APPID`].
    pub appid: String,
    /// Application capabilities sent to the peer as `{"app_versions": ...}`.
    pub app_versions: Value,
}

impl WormholeConfig {
    /// Settings for the file-transfer app ([`crate::APPID`]) on `mailbox_url`, advertising no
    /// application capabilities (`{}`), exactly as the Python CLI does.
    pub fn new(mailbox_url: impl Into<String>) -> Self {
        WormholeConfig {
            mailbox_url: mailbox_url.into(),
            appid: crate::APPID.to_owned(),
            app_versions: json!({}),
        }
    }
}

/// Everything that can end a wormhole early.
#[derive(Debug, Clone, thiserror::Error)]
pub enum WormholeError {
    /// The peer's PAKE or version message did not decrypt: wrong code, or an attacker guessed.
    #[error("the code was wrong, or someone else tried to use it (key confirmation failed)")]
    WrongCode,
    /// The mailbox server refused something (welcome error, `crowded`, a rejected command).
    #[error("mailbox server: {0}")]
    Server(String),
    /// The server or the peer sent something malformed, or a code was malformed.
    #[error("protocol violation: {0}")]
    Protocol(String),
    /// The connection to the mailbox server failed, was lost, or timed out.
    #[error("connection: {0}")]
    Io(String),
}

// ---- Stage 1: connected and bound ----

/// A bound mailbox connection with no nameplate yet. Use it to list nameplates for code
/// completion, then pick a code with [`Rendezvous::allocate_code`] or [`Rendezvous::use_code`].
pub struct Rendezvous {
    config: WormholeConfig,
    mailbox: MailboxClient,
}

impl Rendezvous {
    /// The server's welcome; show `motd` to the user if present.
    pub fn welcome(&self) -> &Welcome {
        self.mailbox.welcome()
    }

    /// Nameplates currently in use on the server, for [`wordlist::complete_code`].
    pub async fn list_nameplates(&mut self) -> Result<Vec<String>, WormholeError> {
        self.mailbox.list().await
    }

    /// Allocates a nameplate and generates a code with `code_length` words after it.
    pub async fn allocate_code(
        mut self,
        code_length: usize,
    ) -> Result<PendingWormhole, WormholeError> {
        let nameplate = self.mailbox.allocate().await?;
        if wordlist::parse_nameplate(&nameplate).is_err() || nameplate.contains('-') {
            return Err(WormholeError::Protocol(format!(
                "server allocated an invalid nameplate {nameplate:?}"
            )));
        }
        let code = wordlist::make_code(&nameplate, code_length);
        PendingWormhole::start(self.config, self.mailbox, nameplate, code).await
    }

    /// Uses a code the user typed (or a sender-chosen code): claims its nameplate.
    pub async fn use_code(self, code: &str) -> Result<PendingWormhole, WormholeError> {
        let nameplate = wordlist::parse_nameplate(code)
            .map_err(|err| WormholeError::Protocol(err.to_string()))?
            .to_owned();
        PendingWormhole::start(self.config, self.mailbox, nameplate, code.to_owned()).await
    }
}

// ---- Stage 2: code known, waiting for the peer ----

/// A wormhole whose code is known and whose PAKE message is already in the mailbox, waiting
/// for the peer. Show [`PendingWormhole::code`], then call [`PendingWormhole::establish`].
pub struct PendingWormhole {
    config: WormholeConfig,
    mailbox: MailboxClient,
    nameplate: String,
    mailbox_id: String,
    code: String,
    spake: Spake2<Ed25519Group>,
}

impl PendingWormhole {
    /// Claims `nameplate`, opens its mailbox and posts our PAKE message.
    async fn start(
        config: WormholeConfig,
        mut mailbox: MailboxClient,
        nameplate: String,
        code: String,
    ) -> Result<Self, WormholeError> {
        let mailbox_id = mailbox.claim(&nameplate).await?;
        mailbox.open(&mailbox_id).await?;
        let (spake, outbound) = Spake2::<Ed25519Group>::start_symmetric(
            &Password::new(code.as_bytes()),
            &Identity::new(config.appid.as_bytes()),
        );
        let body = json!({ "pake_v1": hex::encode(outbound) }).to_string();
        mailbox.add("pake", body.as_bytes()).await?;
        Ok(PendingWormhole {
            config,
            mailbox,
            nameplate,
            mailbox_id,
            code,
            spake,
        })
    }

    /// The full code, e.g. `7-crossover-clockwork`, to show (sender) or echo (receiver).
    pub fn code(&self) -> &str {
        &self.code
    }

    /// The server's welcome; show `motd` to the user if present.
    pub fn welcome(&self) -> &Welcome {
        self.mailbox.welcome()
    }

    /// Waits for the peer, finishes SPAKE2, releases the nameplate, and confirms the key by
    /// exchanging encrypted "version" messages. A peer that used a different code yields
    /// [`WormholeError::WrongCode`] (and the mailbox is closed with mood "scary").
    ///
    /// Waits for the peer indefinitely; wrap it in a timeout for a deadline. Dropping the
    /// future closes the connection.
    pub async fn establish(self) -> Result<Wormhole, WormholeError> {
        match self.run_key_exchange().await {
            Ok(confirmed) => Ok(confirmed),
            Err((mut mailbox, nameplate, mailbox_id, err)) => {
                let mood = match err {
                    WormholeError::WrongCode => Mood::Scary,
                    _ => Mood::Errory,
                };
                abandon(&mut mailbox, nameplate.as_deref(), &mailbox_id, mood).await;
                Err(err)
            }
        }
    }

    /// The body of [`Self::establish`]; on failure hands back what cleanup needs.
    async fn run_key_exchange(self) -> Result<Wormhole, KeyExchangeFailure> {
        let PendingWormhole {
            config,
            mut mailbox,
            nameplate,
            mailbox_id,
            code,
            spake,
        } = self;
        macro_rules! bail {
            ($nameplate:expr, $err:expr) => {
                return Err((mailbox, $nameplate, mailbox_id, $err))
            };
        }

        // Peer messages may arrive before their pake (after a server-side replay they come
        // in any order); keep them until the key exists, as upstream's `_order.py` does.
        let mut early = Vec::new();
        let pake = loop {
            match mailbox.next_message().await {
                Ok(message) if message.phase == "pake" => break message,
                Ok(message) => early.push(message),
                Err(err) => bail!(Some(nameplate), err),
            }
        };
        let key = match finish_pake(spake, &pake.body) {
            Ok(key) => key,
            Err(err) => bail!(Some(nameplate), err),
        };

        // Upstream releases the nameplate as soon as the peer is heard from, so the short
        // number can be reused while a long transfer runs.
        if let Err(err) = mailbox.release(&nameplate).await {
            bail!(Some(nameplate), err);
        }

        let side = mailbox.side().to_owned();
        let version_body = json!({ "app_versions": config.app_versions }).to_string();
        let sealed = crypto::seal(
            &crypto::derive_phase_key(&key, &side, "version"),
            version_body.as_bytes(),
        );
        if let Err(err) = mailbox.add("version", &sealed).await {
            bail!(None, err);
        }

        let mut wormhole = Wormhole {
            mailbox,
            mailbox_id,
            side,
            code,
            key,
            peer_versions: Value::Null,
            next_tx_phase: 0,
            next_rx_phase: 0,
            received: BTreeMap::new(),
            failed: None,
        };
        match wormhole.await_version(early).await {
            Ok(()) => Ok(wormhole),
            Err(err) => Err((wormhole.mailbox, None, wormhole.mailbox_id, err)),
        }
    }
}

/// What a failed key exchange returns for cleanup: the connection, the nameplate if still
/// held, the mailbox id, and the error.
type KeyExchangeFailure = (MailboxClient, Option<String>, String, WormholeError);

/// Completes SPAKE2 from the peer's `pake` body (`{"pake_v1": "<hex>"}`). Any malformed body
/// counts as a wrong code, as upstream's `got_pake_bad` does: it is indistinguishable from an
/// attacker's garbage.
fn finish_pake(
    spake: Spake2<Ed25519Group>,
    body: &[u8],
) -> Result<[u8; KEY_LENGTH], WormholeError> {
    let parsed: Value = serde_json::from_slice(body).map_err(|_| WormholeError::WrongCode)?;
    let message = parsed
        .get("pake_v1")
        .and_then(Value::as_str)
        .and_then(|text| hex::decode(text).ok())
        .ok_or(WormholeError::WrongCode)?;
    let key = spake
        .finish(&message)
        .map_err(|_| WormholeError::WrongCode)?;
    key.try_into().map_err(|_| WormholeError::WrongCode)
}

/// Best-effort cleanup after a failure: release, close with `mood`, disconnect. Errors are
/// ignored: the connection may be the thing that failed, and every step is time-bounded.
async fn abandon(
    mailbox: &mut MailboxClient,
    nameplate: Option<&str>,
    mailbox_id: &str,
    mood: Mood,
) {
    if let Some(nameplate) = nameplate {
        let _ = mailbox.release(nameplate).await;
    }
    let _ = mailbox.close(mailbox_id, mood.as_str()).await;
    mailbox.shutdown().await;
}

// ---- Stage 3: established ----

/// An established wormhole: an encrypted, ordered JSON message channel to exactly one peer,
/// and a shared key to derive sub-keys from.
pub struct Wormhole {
    mailbox: MailboxClient,
    mailbox_id: String,
    side: String,
    code: String,
    key: [u8; KEY_LENGTH],
    peer_versions: Value,
    next_tx_phase: u64,
    next_rx_phase: u64,
    /// Decrypted application messages that arrived ahead of `next_rx_phase`.
    received: BTreeMap<u64, Vec<u8>>,
    /// Set once the wormhole has failed (and been torn down); later calls repeat it.
    failed: Option<WormholeError>,
}

impl Wormhole {
    /// Connects to the mailbox server and binds, for callers that want to list nameplates
    /// (tab completion) or show the code before waiting. See the module docs for the stages.
    pub async fn connect(config: WormholeConfig) -> Result<Rendezvous, WormholeError> {
        let side = random_side();
        let mailbox = MailboxClient::connect(&config.mailbox_url, &config.appid, &side).await?;
        Ok(Rendezvous { config, mailbox })
    }

    /// Sender side: allocates a nameplate and generates a `code_length`-word code. Show
    /// [`PendingWormhole::code`] to the user, then call [`PendingWormhole::establish`].
    pub async fn create(
        config: WormholeConfig,
        code_length: usize,
    ) -> Result<PendingWormhole, WormholeError> {
        Self::connect(config)
            .await?
            .allocate_code(code_length)
            .await
    }

    /// Receiver side: joins with a code the user typed and waits for the key exchange.
    pub async fn join(config: WormholeConfig, code: &str) -> Result<Wormhole, WormholeError> {
        Self::connect(config)
            .await?
            .use_code(code)
            .await?
            .establish()
            .await
    }

    /// Encrypts and sends the next numbered application message ("0", "1", ...).
    pub async fn send_json(&mut self, message: &Value) -> Result<(), WormholeError> {
        self.check_usable()?;
        let phase = self.next_tx_phase.to_string();
        let plaintext = serde_json::to_vec(message)
            .map_err(|err| WormholeError::Protocol(format!("encoding message: {err}")))?;
        let sealed = crypto::seal(
            &crypto::derive_phase_key(&self.key, &self.side, &phase),
            &plaintext,
        );
        self.mailbox.add(&phase, &sealed).await?;
        self.next_tx_phase += 1;
        Ok(())
    }

    /// Receives, decrypts and returns the peer's next numbered message, in order.
    ///
    /// Duplicates are dropped and early messages held until their turn. Waits indefinitely
    /// (the peer may be slow); the future is cancel-safe. A message that fails to decrypt
    /// tears the wormhole down with mood "scary" and returns [`WormholeError::WrongCode`].
    pub async fn receive_json(&mut self) -> Result<Value, WormholeError> {
        self.check_usable()?;
        loop {
            if let Some(plaintext) = self.received.remove(&self.next_rx_phase) {
                self.next_rx_phase += 1;
                return serde_json::from_slice(&plaintext).map_err(|err| {
                    WormholeError::Protocol(format!("peer message is not JSON: {err}"))
                });
            }
            let message = self.mailbox.next_message().await?;
            if let Err(err) = self.absorb(message) {
                return Err(self.fail(err).await);
            }
        }
    }

    /// HKDF-SHA256 of the shared key with `purpose` as the info string, like Python's
    /// `Wormhole.derive_key`. Transit uses `"{appid}/transit-key"`.
    ///
    /// # Panics
    /// If `length` exceeds [`crypto::MAX_DERIVED_LENGTH`] (8160 bytes).
    pub fn derive_key(&self, purpose: &str, length: usize) -> Vec<u8> {
        crypto::derive_key(&self.key, purpose.as_bytes(), length)
    }

    /// The peer's decrypted `app_versions` from the version phase (`{}` if it sent none).
    pub fn peer_versions(&self) -> &Value {
        &self.peer_versions
    }

    /// The verifier: a hash of the shared key both sides compute identically. Its lowercase
    /// hex is what Python's `wormhole --verify` prints as "Verifier ...".
    pub fn verifier(&self) -> [u8; KEY_LENGTH] {
        crypto::verifier(&self.key)
    }

    /// The code this wormhole was established with.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Releases the nameplate and closes the mailbox with `mood`.
    ///
    /// The nameplate was already released during key exchange, so this closes the mailbox,
    /// waits for the server's `closed`, and disconnects. The connection is torn down even if
    /// the server does not answer.
    pub async fn close(mut self, mood: Mood) -> Result<(), WormholeError> {
        if let Some(err) = self.failed.take() {
            return Err(err);
        }
        let result = self.mailbox.close(&self.mailbox_id, mood.as_str()).await;
        self.mailbox.shutdown().await;
        result
    }

    // ---- internals ----

    /// Waits for the peer's "version" message, decrypting (and keeping) any application
    /// messages that come first. `early` holds messages that preceded the peer's pake.
    async fn await_version(&mut self, early: Vec<PeerMessage>) -> Result<(), WormholeError> {
        let mut early = early.into_iter();
        loop {
            let message = match early.next() {
                Some(message) => message,
                None => self.mailbox.next_message().await?,
            };
            if message.phase == "version" {
                let plaintext = self.decrypt(&message)?;
                return self.record_versions(&plaintext);
            }
            self.absorb(message)?;
        }
    }

    /// Parses the peer's version plaintext: a JSON object whose `app_versions` we keep.
    fn record_versions(&mut self, plaintext: &[u8]) -> Result<(), WormholeError> {
        let versions: Value = serde_json::from_slice(plaintext)
            .map_err(|err| WormholeError::Protocol(format!("peer version is not JSON: {err}")))?;
        if !versions.is_object() {
            return Err(WormholeError::Protocol(
                "peer version is not a JSON object".into(),
            ));
        }
        self.peer_versions = versions
            .get("app_versions")
            .cloned()
            .unwrap_or_else(|| json!({}));
        Ok(())
    }

    /// Files one peer message: numeric phases are decrypted into the reorder buffer, others
    /// (a late "version", future "dilate-N" phases) are ignored as upstream ignores
    /// unrecognised phases.
    fn absorb(&mut self, message: PeerMessage) -> Result<(), WormholeError> {
        let Some(number) = parse_app_phase(&message.phase)? else {
            return Ok(());
        };
        if number < self.next_rx_phase || self.received.contains_key(&number) {
            return Ok(()); // a duplicate under a different spelling, e.g. "01"
        }
        if number - self.next_rx_phase >= MAX_PHASE_LOOKAHEAD {
            return Err(WormholeError::Protocol(format!(
                "peer phase {number} is too far ahead of {}",
                self.next_rx_phase
            )));
        }
        let plaintext = self.decrypt(&message)?;
        self.received.insert(number, plaintext);
        Ok(())
    }

    fn decrypt(&self, message: &PeerMessage) -> Result<Vec<u8>, WormholeError> {
        let key = crypto::derive_phase_key(&self.key, &message.side, &message.phase);
        crypto::open(&key, &message.body).map_err(|_| WormholeError::WrongCode)
    }

    /// Tears the wormhole down after `err` (mood "scary" for a bad decryption, else
    /// "errory") and remembers the error for later calls.
    async fn fail(&mut self, err: WormholeError) -> WormholeError {
        let mood = match err {
            WormholeError::WrongCode => Mood::Scary,
            _ => Mood::Errory,
        };
        abandon(&mut self.mailbox, None, &self.mailbox_id, mood).await;
        self.failed = Some(err.clone());
        err
    }

    fn check_usable(&self) -> Result<(), WormholeError> {
        match &self.failed {
            Some(err) => Err(err.clone()),
            None => Ok(()),
        }
    }
}

/// `Some(n)` for an application phase (`^\d+$`, as upstream matches), `None` for any other
/// phase. A numeric phase too large for `u64` is a protocol violation.
fn parse_app_phase(phase: &str) -> Result<Option<u64>, WormholeError> {
    if phase.is_empty() || !phase.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    phase
        .parse()
        .map(Some)
        .map_err(|_| WormholeError::Protocol(format!("peer phase {phase:?} is out of range")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moods_use_protocol_strings() {
        assert_eq!(Mood::Happy.as_str(), "happy");
        assert_eq!(Mood::Lonely.as_str(), "lonely");
        assert_eq!(Mood::Scary.as_str(), "scary");
        assert_eq!(Mood::Errory.as_str(), "errory");
    }

    #[test]
    fn app_phases_are_decimal_only() {
        assert_eq!(parse_app_phase("0").unwrap(), Some(0));
        assert_eq!(parse_app_phase("017").unwrap(), Some(17));
        assert_eq!(parse_app_phase("version").unwrap(), None);
        assert_eq!(parse_app_phase("dilate-0").unwrap(), None);
        assert_eq!(parse_app_phase("").unwrap(), None);
        assert_eq!(parse_app_phase("-1").unwrap(), None);
        assert!(parse_app_phase("99999999999999999999999").is_err());
    }

    #[test]
    fn spake2_matches_python_vectors() {
        let all: Value =
            serde_json::from_str(include_str!("../../tests/vectors/core_vectors.json")).unwrap();
        for case in all["spake2"].as_array().unwrap() {
            let entropy = hex::decode(case["rust_entropy"].as_str().unwrap()).unwrap();
            let (spake, ours) = Spake2::<Ed25519Group>::start_symmetric_with_rng(
                &Password::new(case["code"].as_str().unwrap().as_bytes()),
                &Identity::new(case["appid"].as_str().unwrap().as_bytes()),
                FixedRng(entropy),
            );
            assert_eq!(hex::encode(&ours), case["rust_msg"].as_str().unwrap());
            let body = json!({ "pake_v1": case["python_msg"] }).to_string();
            let key = finish_pake(spake, body.as_bytes()).unwrap();
            assert_eq!(hex::encode(key), case["key"].as_str().unwrap());
        }
    }

    #[test]
    fn malformed_pake_bodies_are_wrong_code() {
        for body in [
            &b"not json"[..],
            b"{}",
            br#"{"pake_v1": "zz"}"#,
            br#"{"pake_v1": "00"}"#,
            br#"{"pake_v1": 5}"#,
        ] {
            let (spake, _) = Spake2::<Ed25519Group>::start_symmetric(
                &Password::new(b"1-a-b"),
                &Identity::new(b"app"),
            );
            assert!(matches!(
                finish_pake(spake, body),
                Err(WormholeError::WrongCode)
            ));
        }
    }

    #[test]
    fn config_defaults_to_the_file_transfer_appid() {
        let config = WormholeConfig::new("ws://example/v1");
        assert_eq!(config.appid, crate::APPID);
        assert_eq!(config.app_versions, json!({}));
    }

    /// An RNG that replays fixed bytes, so SPAKE2 can be checked against Python's vectors.
    struct FixedRng(Vec<u8>);

    impl rand::RngCore for FixedRng {
        fn next_u32(&mut self) -> u32 {
            0
        }
        fn next_u64(&mut self) -> u64 {
            0
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let n = dest.len().min(self.0.len());
            dest[..n].copy_from_slice(&self.0[..n]);
            self.0.drain(..n);
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl rand::CryptoRng for FixedRng {}
}
