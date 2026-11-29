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
//! reconnection (a lost server connection is an error), no journal.
//!
//! Dilation (`crate::dilation`) needs three small hooks here, mirroring `_boss.py`: extra
//! top-level keys in our version message (`can-dilate`, `dilation-abilities`), the peer's whole
//! version object, and an ordered stream of `dilate-N` phases beside the numbered application
//! phases ([`Wormhole::send_dilate`], [`Wormhole::receive_any`]).

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use unicode_normalization::UnicodeNormalization;

use super::crypto::{self, KEY_LENGTH};
use super::mailbox::{MailboxClient, PeerMessage, Welcome, random_side};
use super::wordlist;
use crate::net::Dialer;

/// How far ahead of the next expected application phase we buffer out-of-order messages.
/// Bounds memory a hostile peer could make us hold; real peers are never more than a few
/// messages ahead.
const MAX_PHASE_LOOKAHEAD: u64 = 1024;

/// Total bytes of peer messages we hold before the peer's pake (finding 2). Until SPAKE2
/// finishes, anyone who reached the mailbox can send them, code or no code; a real peer
/// sends at most a version and a few small phases this early.
const MAX_EARLY_BYTES: usize = 1024 * 1024;

/// Total ciphertext bytes the reorder buffers (application and `dilate-N` together) may hold
/// waiting for an earlier phase. Authenticated peers only, but a count alone would still
/// allow gigabytes; real peers are a message or two ahead.
const MAX_REORDER_BYTES: usize = 64 * 1024 * 1024;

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

/// Connection settings. `app_versions` (and any `wormhole_versions`) are sent, encrypted, in
/// the "version" phase.
#[derive(Debug, Clone)]
pub struct WormholeConfig {
    /// Websocket URL of the mailbox server, e.g. `ws://relay.magic-wormhole.io:4000/v1`.
    pub mailbox_url: String,
    /// Application id; scopes nameplates and is the SPAKE2 identity. Normally [`crate::APPID`].
    pub appid: String,
    /// Application capabilities sent to the peer as `{"app_versions": ...}`.
    pub app_versions: Value,
    /// Wormhole-level capabilities sent beside `app_versions` at the top level of the version
    /// message. Empty unless dilation is enabled, when it holds Python's `can-dilate` and
    /// `dilation-abilities` (see `crate::dilation::enable`). An `app_versions` key here is
    /// ignored: the field above wins.
    pub wormhole_versions: Map<String, Value>,
    /// How to connect to the mailbox server. If the wormhole is dilated, its peer connections
    /// use this too.
    pub dialer: Dialer,
}

impl WormholeConfig {
    /// Settings for the file-transfer app ([`crate::APPID`]) on `mailbox_url`, advertising no
    /// application capabilities (`{}`), exactly as the Python CLI does.
    pub fn new(mailbox_url: impl Into<String>) -> Self {
        WormholeConfig {
            mailbox_url: mailbox_url.into(),
            appid: crate::APPID.to_owned(),
            app_versions: json!({}),
            wormhole_versions: Map::new(),
            dialer: Dialer::direct(),
        }
    }
}

/// One in-order message from the peer, from [`Wormhole::receive_any`].
#[derive(Debug, Clone, PartialEq)]
pub enum Incoming {
    /// The next numbered application message, decoded from JSON.
    App(Value),
    /// The plaintext of the next `dilate-N` message, for the dilation layer.
    Dilate(Vec<u8>),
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

    /// Nameplates currently in use on the server, for [`wordlist::complete_code`]. Only
    /// plain decimal nameplates (at most [`MAX_NAMEPLATE_LEN`] digits) are kept: these come
    /// from the server and are printed as completion candidates, so anything else (escape
    /// sequences included) is dropped here (finding 1).
    pub async fn list_nameplates(&mut self) -> Result<Vec<String>, WormholeError> {
        let listed = self.mailbox.list().await?;
        Ok(listed.into_iter().filter(|n| is_listable(n)).collect())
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

/// Longest nameplate kept from a server listing; real ones are a few digits.
pub const MAX_NAMEPLATE_LEN: usize = 32;

/// A nameplate worth offering for completion: 1 to [`MAX_NAMEPLATE_LEN`] ASCII digits.
fn is_listable(nameplate: &str) -> bool {
    (1..=MAX_NAMEPLATE_LEN).contains(&nameplate.len())
        && nameplate.bytes().all(|b| b.is_ascii_digit())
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
            &Password::new(to_bytes(&code)),
            &Identity::new(&to_bytes(&config.appid)),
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
        match self.establish_until(std::future::pending::<()>()).await? {
            Some(wormhole) => Ok(wormhole),
            None => unreachable!("a pending future never completes"),
        }
    }

    /// [`PendingWormhole::establish`], unless `stop` completes first while we are still
    /// waiting for the peer: then the nameplate is released, the mailbox is closed with mood
    /// "lonely" (we never heard from the peer), and `Ok(None)` is returned. This is how a
    /// Ctrl-C during the wait leaves the server tidy, which dropping the future cannot do.
    pub async fn establish_until(
        self,
        stop: impl Future<Output = ()>,
    ) -> Result<Option<Wormhole>, WormholeError> {
        let PendingWormhole {
            config,
            mut mailbox,
            nameplate,
            mailbox_id,
            code,
            spake,
        } = self;
        // Pinned so the same stop future guards both waits: PAKE and key confirmation. A peer
        // that sends a valid pake and then nothing must not leave us deaf to Ctrl-C.
        let mut stop = std::pin::pin!(stop);
        let waited = tokio::select! {
            // Boxed: both waits are large futures; keeping them off this one keeps every
            // transfer future (which embeds it) small.
            result = Box::pin(await_pake(&mut mailbox, spake)) => Some(result),
            () = &mut stop => None,
        };
        let (key, early) = match waited {
            Some(Ok(found)) => found,
            Some(Err(err)) => {
                abandon(&mut mailbox, Some(&nameplate), &mailbox_id, mood_for(&err)).await;
                return Err(err);
            }
            None => {
                abandon(&mut mailbox, Some(&nameplate), &mailbox_id, Mood::Lonely).await;
                return Ok(None);
            }
        };
        let side = mailbox.side().to_owned();
        let mut wormhole = Wormhole {
            dialer: config.dialer.clone(),
            mailbox,
            mailbox_id,
            side,
            code,
            key,
            peer_versions: Value::Null,
            peer_wormhole_versions: Value::Null,
            next_tx_phase: 0,
            next_dilate_phase: 0,
            inbox: Inbox::default(),
            failed: None,
        };
        let body = version_body(&config);
        let confirmed = tokio::select! {
            result = Box::pin(wormhole.confirm(&nameplate, &body, early)) => Some(result),
            () = &mut stop => None,
        };
        match confirmed {
            Some(Ok(())) => Ok(Some(wormhole)),
            Some(Err(err)) => Err(wormhole.fail(err).await),
            None => {
                // The key is not confirmed yet, so as far as anyone knows we never met the
                // peer: "lonely", as upstream's boss reports before a verified message. The
                // nameplate may already be released; releasing again is harmless.
                let Wormhole {
                    mut mailbox,
                    mailbox_id,
                    ..
                } = wormhole;
                abandon(&mut mailbox, Some(&nameplate), &mailbox_id, Mood::Lonely).await;
                Ok(None)
            }
        }
    }
}

/// Waits for the peer's pake and completes SPAKE2. Peer messages may arrive before their
/// pake (a mailbox replays in any order); they are returned to be handled once the key
/// exists, as upstream's `_order.py` does.
async fn await_pake(
    mailbox: &mut MailboxClient,
    spake: Spake2<Ed25519Group>,
) -> Result<([u8; KEY_LENGTH], Vec<PeerMessage>), WormholeError> {
    let mut early = Vec::new();
    let mut early_bytes = 0usize;
    loop {
        let message = mailbox.next_message().await?;
        if message.phase == "pake" {
            return Ok((finish_pake(spake, &message.body)?, early));
        }
        early_bytes += message_bytes(&message);
        if early_bytes > MAX_EARLY_BYTES {
            return Err(WormholeError::Protocol(format!(
                "peer sent more than {MAX_EARLY_BYTES} bytes before its key exchange"
            )));
        }
        early.push(message);
    }
}

/// Upstream's `util.to_bytes`: the NFC-normalised UTF-8 of `text`. Python applies it to the
/// code and appid before SPAKE2 and to every `derive_key` purpose, so a code typed with a
/// decomposed accent ("cafe\u{301}") is the same password as the composed one ("caf\u{e9}").
/// ASCII (every generated code) is unchanged.
fn to_bytes(text: &str) -> Vec<u8> {
    text.nfc().collect::<String>().into_bytes()
}

/// What a held peer message costs us, for the byte budgets.
fn message_bytes(message: &PeerMessage) -> usize {
    message.body.len() + message.phase.len() + message.side.len()
}

/// The close mood for a failure: "scary" when a message failed to decrypt, else "errory".
fn mood_for(err: &WormholeError) -> Mood {
    match err {
        WormholeError::WrongCode => Mood::Scary,
        _ => Mood::Errory,
    }
}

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
    /// What the mailbox connection was made with, for dilation's peer connections.
    dialer: Dialer,
    mailbox: MailboxClient,
    mailbox_id: String,
    side: String,
    code: String,
    key: [u8; KEY_LENGTH],
    peer_versions: Value,
    /// The peer's whole version object (`app_versions` plus wormhole-level keys).
    peer_wormhole_versions: Value,
    next_tx_phase: u64,
    /// The next `dilate-N` phase number we send.
    next_dilate_phase: u64,
    inbox: Inbox,
    /// Set once the wormhole has failed (and been torn down); later calls repeat it.
    failed: Option<WormholeError>,
}

impl Wormhole {
    /// The dialer this wormhole connected with.
    pub(crate) fn dialer(&self) -> &Dialer {
        &self.dialer
    }

    /// Connects to the mailbox server and binds, for callers that want to list nameplates
    /// (tab completion) or show the code before waiting. See the module docs for the stages.
    pub async fn connect(config: WormholeConfig) -> Result<Rendezvous, WormholeError> {
        let side = random_side();
        let mailbox =
            MailboxClient::connect(&config.dialer, &config.mailbox_url, &config.appid, &side)
                .await?;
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
    /// `dilate-N` messages that arrive meanwhile are kept for [`Wormhole::receive_any`].
    pub async fn receive_json(&mut self) -> Result<Value, WormholeError> {
        loop {
            if let Incoming::App(value) = self.receive_filtered(false).await? {
                return Ok(value);
            }
        }
    }

    /// Like [`Wormhole::receive_json`], but also returns the next in-order `dilate-N`
    /// plaintext, whichever is ready first. The two streams are ordered independently, as
    /// upstream's `_boss.py` orders them. Cancel-safe.
    pub async fn receive_any(&mut self) -> Result<Incoming, WormholeError> {
        self.receive_filtered(true).await
    }

    /// Encrypts and sends `plaintext` as the next `dilate-N` phase (`dilate-0`, `dilate-1`,
    /// ... counted separately from application phases).
    pub async fn send_dilate(&mut self, plaintext: &[u8]) -> Result<(), WormholeError> {
        self.check_usable()?;
        let phase = format!("dilate-{}", self.next_dilate_phase);
        let sealed = crypto::seal(
            &crypto::derive_phase_key(&self.key, &self.side, &phase),
            plaintext,
        );
        self.mailbox.add(&phase, &sealed).await?;
        self.next_dilate_phase += 1;
        Ok(())
    }

    /// The receive loop behind [`Wormhole::receive_json`] and [`Wormhole::receive_any`]:
    /// returns the next ready application message, or (when `dilate` is set) the next ready
    /// dilation message, reading from the mailbox until one is ready.
    async fn receive_filtered(&mut self, dilate: bool) -> Result<Incoming, WormholeError> {
        self.check_usable()?;
        loop {
            if let Some(plaintext) = self.inbox.pop_next() {
                return serde_json::from_slice(&plaintext)
                    .map(Incoming::App)
                    .map_err(|err| {
                        WormholeError::Protocol(format!("peer message is not JSON: {err}"))
                    });
            }
            if dilate && let Some(plaintext) = self.inbox.pop_next_dilate() {
                return Ok(Incoming::Dilate(plaintext));
            }
            let message = self.mailbox.next_message().await?;
            if let Err(err) = self.inbox.absorb(&self.key, message) {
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
        crypto::derive_key(&self.key, &to_bytes(purpose), length)
    }

    /// The peer's decrypted `app_versions` from the version phase (`{}` if it sent none).
    pub fn peer_versions(&self) -> &Value {
        &self.peer_versions
    }

    /// The peer's whole decrypted version object: `app_versions` plus wormhole-level keys
    /// such as `can-dilate`. Always a JSON object.
    pub fn peer_wormhole_versions(&self) -> &Value {
        &self.peer_wormhole_versions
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

    /// Key confirmation, after SPAKE2: release the nameplate, send our encrypted version,
    /// and decrypt the peer's.
    async fn confirm(
        &mut self,
        nameplate: &str,
        body: &Value,
        early: Vec<PeerMessage>,
    ) -> Result<(), WormholeError> {
        // Upstream releases the nameplate as soon as the peer is heard from, so the short
        // number can be reused while a long transfer runs.
        self.mailbox.release(nameplate).await?;
        let body = body.to_string();
        let key = crypto::derive_phase_key(&self.key, &self.side, "version");
        self.mailbox
            .add("version", &crypto::seal(&key, body.as_bytes()))
            .await?;
        self.await_version(early).await
    }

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
                let plaintext = decrypt(&self.key, &message)?;
                self.record_versions(&plaintext)?;
                // The mailbox already marked the rest of the early batch as processed, so
                // it will never be delivered again: file it now or lose it (finding 7).
                for message in early {
                    self.inbox.absorb(&self.key, message)?;
                }
                return Ok(());
            }
            self.inbox.absorb(&self.key, message)?;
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
        self.peer_wormhole_versions = versions;
        Ok(())
    }

    /// Tears the wormhole down after `err` (mood "scary" for a bad decryption, else
    /// "errory") and remembers the error for later calls.
    async fn fail(&mut self, err: WormholeError) -> WormholeError {
        abandon(&mut self.mailbox, None, &self.mailbox_id, mood_for(&err)).await;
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

/// Our version message: the wormhole-level keys, then `app_versions` (which always wins).
fn version_body(config: &WormholeConfig) -> Value {
    let mut body = config.wormhole_versions.clone();
    body.insert("app_versions".into(), config.app_versions.clone());
    Value::Object(body)
}

// ---- Ordering ----

/// The receive-side reorder buffer: decrypted application messages waiting for their turn,
/// so the application sees phases 0, 1, 2, ... exactly once each, whatever order and however
/// many times the mailbox delivers them.
struct Inbox {
    /// The phase `receive_json` returns next.
    next_phase: u64,
    /// Decrypted messages for phases at or after `next_phase`.
    waiting: BTreeMap<u64, Vec<u8>>,
    /// The same pair for the separately numbered `dilate-N` phases.
    next_dilate: u64,
    waiting_dilate: BTreeMap<u64, Vec<u8>>,
    /// Ciphertext bytes behind everything in both `waiting` maps, against `budget`.
    buffered: usize,
    /// [`MAX_REORDER_BYTES`] outside tests.
    budget: usize,
}

impl Default for Inbox {
    fn default() -> Self {
        Inbox::with_budget(MAX_REORDER_BYTES)
    }
}

impl Inbox {
    fn with_budget(budget: usize) -> Self {
        Inbox {
            next_phase: 0,
            waiting: BTreeMap::new(),
            next_dilate: 0,
            waiting_dilate: BTreeMap::new(),
            buffered: 0,
            budget,
        }
    }

    /// Files one peer message. Numeric phases and `dilate-N` phases are decrypted with `key`
    /// and buffered in their own queues; other phases (a late "version", anything unknown)
    /// are ignored, as upstream ignores unrecognised phases. Fails with `WrongCode` if the
    /// message does not decrypt.
    fn absorb(
        &mut self,
        key: &[u8; KEY_LENGTH],
        message: PeerMessage,
    ) -> Result<(), WormholeError> {
        let (next, waiting, number) = if let Some(number) = parse_app_phase(&message.phase)? {
            (self.next_phase, &mut self.waiting, number)
        } else if let Some(number) = parse_dilate_phase(&message.phase)? {
            (self.next_dilate, &mut self.waiting_dilate, number)
        } else {
            return Ok(());
        };
        if number < next || waiting.contains_key(&number) {
            return Ok(()); // a duplicate under a different spelling, e.g. "01"
        }
        if number - next >= MAX_PHASE_LOOKAHEAD {
            return Err(WormholeError::Protocol(format!(
                "peer phase {:?} is too far ahead of {next}",
                message.phase
            )));
        }
        // Checked on the ciphertext, before decrypting, so an over-budget message never costs
        // a second copy.
        let cost = message.body.len();
        if self.buffered + cost > self.budget {
            return Err(WormholeError::Protocol(format!(
                "peer is more than {} bytes ahead of what we have read",
                self.budget
            )));
        }
        let plaintext = decrypt(key, &message)?;
        waiting.insert(number, plaintext);
        self.buffered += cost;
        Ok(())
    }

    /// Takes phase `next` out of `waiting`, returning its budget. The ciphertext cost is the
    /// plaintext plus the nonce and tag `crypto::seal` added.
    fn take(
        waiting: &mut BTreeMap<u64, Vec<u8>>,
        next: u64,
        buffered: &mut usize,
    ) -> Option<Vec<u8>> {
        let plaintext = waiting.remove(&next)?;
        *buffered =
            buffered.saturating_sub(plaintext.len() + crypto::NONCE_LENGTH + crypto::TAG_LENGTH);
        Some(plaintext)
    }

    /// The next in-order application plaintext, if it has arrived.
    fn pop_next(&mut self) -> Option<Vec<u8>> {
        let plaintext = Self::take(&mut self.waiting, self.next_phase, &mut self.buffered)?;
        self.next_phase += 1;
        Some(plaintext)
    }

    /// The next in-order `dilate-N` plaintext, if it has arrived.
    fn pop_next_dilate(&mut self) -> Option<Vec<u8>> {
        let plaintext = Self::take(
            &mut self.waiting_dilate,
            self.next_dilate,
            &mut self.buffered,
        )?;
        self.next_dilate += 1;
        Some(plaintext)
    }
}

/// Decrypts a peer message with the phase key for its side and phase.
fn decrypt(key: &[u8; KEY_LENGTH], message: &PeerMessage) -> Result<Vec<u8>, WormholeError> {
    let phase_key = crypto::derive_phase_key(key, &message.side, &message.phase);
    crypto::open(&phase_key, &message.body).map_err(|_| WormholeError::WrongCode)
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

/// `Some(n)` for a dilation phase (`^dilate-(\d+)$`, upstream's `_boss.py` pattern), `None`
/// for any other phase.
fn parse_dilate_phase(phase: &str) -> Result<Option<u64>, WormholeError> {
    match phase.strip_prefix("dilate-") {
        Some(number) => parse_app_phase(number),
        None => Ok(None),
    }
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
                &Password::new(to_bytes(case["code"].as_str().unwrap())),
                &Identity::new(&to_bytes(case["appid"].as_str().unwrap())),
                FixedRng(entropy),
            );
            assert_eq!(hex::encode(&ours), case["rust_msg"].as_str().unwrap());
            let body = json!({ "pake_v1": case["python_msg"] }).to_string();
            let key = finish_pake(spake, body.as_bytes()).unwrap();
            assert_eq!(hex::encode(key), case["key"].as_str().unwrap());
        }
    }

    #[test]
    fn to_bytes_matches_python_nfc() {
        let all: Value =
            serde_json::from_str(include_str!("../../tests/vectors/core_vectors.json")).unwrap();
        for case in all["nfc"].as_array().unwrap() {
            let input = hex::decode(case["input"].as_str().unwrap()).unwrap();
            let text = String::from_utf8(input).unwrap();
            assert_eq!(
                hex::encode(to_bytes(&text)),
                case["output"].as_str().unwrap()
            );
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

    fn sealed(key: &[u8; 32], side: &str, phase: &str, plaintext: &[u8]) -> PeerMessage {
        let phase_key = crypto::derive_phase_key(key, side, phase);
        PeerMessage {
            side: side.into(),
            phase: phase.into(),
            body: crypto::seal(&phase_key, plaintext),
        }
    }

    #[test]
    fn inbox_reorders_and_deduplicates() {
        let key = [3u8; 32];
        let mut inbox = Inbox::default();
        for phase in ["2", "0", "2", "version", "dilate-1", "01", "1", "0"] {
            inbox
                .absorb(&key, sealed(&key, "aa", phase, phase.as_bytes()))
                .unwrap();
        }
        assert_eq!(inbox.pop_next().unwrap(), b"0");
        assert_eq!(inbox.pop_next().unwrap(), b"01"); // first spelling of phase 1 wins
        assert_eq!(inbox.pop_next().unwrap(), b"2");
        assert_eq!(inbox.pop_next(), None);
    }

    #[test]
    fn inbox_rejects_bad_ciphertext_and_runaway_phases() {
        let key = [3u8; 32];
        let mut inbox = Inbox::default();
        let forged = sealed(&[4u8; 32], "aa", "0", b"x");
        assert!(matches!(
            inbox.absorb(&key, forged),
            Err(WormholeError::WrongCode)
        ));
        let far = sealed(&key, "aa", &MAX_PHASE_LOOKAHEAD.to_string(), b"x");
        assert!(matches!(
            inbox.absorb(&key, far),
            Err(WormholeError::Protocol(_))
        ));
        // Unknown phases are never decrypted, so garbage in them is harmless...
        let junk = PeerMessage {
            side: "aa".into(),
            phase: "future-0".into(),
            body: vec![1],
        };
        inbox.absorb(&key, junk.clone()).unwrap();
        // ...but dilation phases are decrypted like application phases.
        let junk = PeerMessage {
            phase: "dilate-0".into(),
            ..junk
        };
        assert!(matches!(
            inbox.absorb(&key, junk),
            Err(WormholeError::WrongCode)
        ));
        let far = sealed(&key, "aa", &format!("dilate-{MAX_PHASE_LOOKAHEAD}"), b"x");
        assert!(matches!(
            inbox.absorb(&key, far),
            Err(WormholeError::Protocol(_))
        ));
    }

    #[test]
    fn dilate_phases_are_a_separate_ordered_stream() {
        let key = [3u8; 32];
        let mut inbox = Inbox::default();
        for phase in [
            "dilate-1",
            "0",
            "dilate-0",
            "dilate-1",
            "dilate-01",
            "1",
            "dilate-2",
        ] {
            inbox
                .absorb(&key, sealed(&key, "aa", phase, phase.as_bytes()))
                .unwrap();
        }
        assert_eq!(inbox.pop_next_dilate().unwrap(), b"dilate-0");
        assert_eq!(inbox.pop_next_dilate().unwrap(), b"dilate-1");
        assert_eq!(inbox.pop_next_dilate().unwrap(), b"dilate-2");
        assert_eq!(inbox.pop_next_dilate(), None);
        assert_eq!(inbox.pop_next().unwrap(), b"0");
        assert_eq!(inbox.pop_next().unwrap(), b"1");
    }

    #[test]
    fn dilate_phase_names_follow_upstreams_pattern() {
        assert_eq!(parse_dilate_phase("dilate-0").unwrap(), Some(0));
        assert_eq!(parse_dilate_phase("dilate-17").unwrap(), Some(17));
        assert_eq!(parse_dilate_phase("dilate-").unwrap(), None);
        assert_eq!(parse_dilate_phase("dilate--1").unwrap(), None);
        assert_eq!(parse_dilate_phase("DILATE-1").unwrap(), None);
        assert_eq!(parse_dilate_phase("0").unwrap(), None);
    }

    #[test]
    fn version_body_puts_wormhole_keys_beside_app_versions() {
        let mut config = WormholeConfig::new("ws://example/v1");
        config.app_versions = json!({"x": 1});
        config
            .wormhole_versions
            .insert("can-dilate".into(), json!(["ged"]));
        config
            .wormhole_versions
            .insert("app_versions".into(), json!("overridden"));
        assert_eq!(
            version_body(&config),
            json!({"can-dilate": ["ged"], "app_versions": {"x": 1}})
        );
    }

    /// Finding 2: many individually small, valid messages must still hit one aggregate
    /// budget, shared by the application and dilation queues, and the budget comes back as
    /// messages are read.
    #[test]
    fn inbox_enforces_one_aggregate_byte_budget() {
        let key = [3u8; 32];
        let cost = 100 + crypto::NONCE_LENGTH + crypto::TAG_LENGTH;
        let mut inbox = Inbox::with_budget(cost * 4);
        // Phase 0 never arrives, so everything waits.
        for phase in ["1", "2", "dilate-1", "dilate-2"] {
            inbox
                .absorb(&key, sealed(&key, "aa", phase, &[0; 100]))
                .unwrap();
        }
        let over = inbox.absorb(&key, sealed(&key, "aa", "3", &[0; 100]));
        assert!(matches!(over, Err(WormholeError::Protocol(_))), "{over:?}");
        let over = inbox.absorb(&key, sealed(&key, "aa", "dilate-3", &[0; 100]));
        assert!(matches!(over, Err(WormholeError::Protocol(_))), "{over:?}");
        // Reading frees budget.
        let mut inbox = Inbox::with_budget(cost * 2);
        inbox
            .absorb(&key, sealed(&key, "aa", "0", &[0; 100]))
            .unwrap();
        inbox
            .absorb(&key, sealed(&key, "aa", "1", &[0; 100]))
            .unwrap();
        assert!(
            inbox
                .absorb(&key, sealed(&key, "aa", "2", &[0; 100]))
                .is_err()
        );
        assert!(inbox.pop_next().is_some());
        assert_eq!(inbox.buffered, cost);
        inbox
            .absorb(&key, sealed(&key, "aa", "2", &[0; 100]))
            .unwrap();
    }

    #[test]
    fn config_defaults_to_the_file_transfer_appid() {
        let config = WormholeConfig::new("ws://example/v1");
        assert_eq!(config.appid, crate::APPID);
        assert_eq!(config.app_versions, json!({}));
        assert!(config.wormhole_versions.is_empty());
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
