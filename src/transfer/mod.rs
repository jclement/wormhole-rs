//! The file-transfer application protocol (text, file, directory) and `wormhole ssh`,
//! built on [`crate::core::Wormhole`] and [`crate::transit::RecordPipe`]. See DESIGN.md
//! §"transfer".
//!
//! This layer never prints and never reads the terminal itself. It reports through an
//! [`EventSink`] (the `ui` renderers, or a test collecting events) and asks the user through
//! a [`Prompter`] (stdin in the CLI, scripted answers in tests). Every long wait is raced
//! against a [`CancelToken`], so Ctrl-C closes the mailbox with a proper mood instead of
//! just dropping the socket, and every partially written file is a [`temp::TempPath`] that
//! deletes itself.
//!
//! Entry points: [`send::send`], [`receive::receive`], [`ssh::invite`], [`ssh::accept`].

pub mod beneath;
pub mod messages;
pub mod receive;
pub mod send;
pub mod ssh;
pub mod temp;
pub mod zipdir;

use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};

use crate::core::{Mood, PendingWormhole, Wormhole, WormholeError};
use crate::transit::{TransitConfig, TransitError};
use crate::ui::{Event, OfferKind};

/// Plaintext bytes per transit record. Python's sender uses 16 KiB (Twisted's
/// `FileSender.CHUNK_SIZE`) and wormhole-william 16 KiB minus the 16-byte tag; neither
/// receiver has a limit, but other implementations might, and 16 KiB is the size every
/// receiver in the wild has been proven against.
pub const RECORD_SIZE: usize = 16 * 1024;

/// Where to rendezvous and how to connect for bulk data.
#[derive(Debug, Clone)]
pub struct TransferConfig {
    /// Websocket URL of the mailbox server (`--relay-url`).
    pub mailbox_url: String,
    /// Application id for send/receive (`--appid`, normally [`crate::APPID`]). The transit
    /// key is always derived from [`crate::APPID`], as upstream's "BUG339" requires.
    pub appid: String,
    /// Transit relay and direct/relay policy (`--transit-helper`, `--no-listen`). Its dialer
    /// makes the mailbox connection as well, so the two cannot be on different networks.
    pub transit: TransitConfig,
}

/// Everything that can end a transfer. The CLI prints `Display` and exits nonzero.
#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    #[error(transparent)]
    Wormhole(#[from] WormholeError),
    #[error(transparent)]
    Transit(#[from] TransitError),
    /// The peer sent `{"error": ...}`.
    #[error("remote error, transfer abandoned: {0}")]
    PeerError(String),
    /// We (or our user) declined the offer, or the sender's verifier check failed.
    #[error("{0}")]
    Rejected(String),
    /// The user pressed Ctrl-C (or a test cancelled).
    #[error("cancelled")]
    Cancelled,
    /// The peer broke the file-transfer protocol (missing fields, bad ack, duplicate offer).
    #[error("{0}")]
    Protocol(String),
    /// The receiver's sha256 does not match what we sent.
    #[error("Transfer failed (bad remote hash)")]
    HashMismatch,
    /// `--tor`: Tor is not available. Nothing was connected without it.
    #[error(transparent)]
    Tor(#[from] crate::tor::TorError),
    /// Local I/O: reading what to send, or writing what was received.
    #[error("{context}: {source}")]
    Io {
        context: String,
        source: std::io::Error,
    },
    /// A received directory zip was unsafe or malformed.
    #[error(transparent)]
    Zip(#[from] zipdir::ZipDirError),
    /// Bad local input (a missing file, an unusable code).
    #[error("{0}")]
    Usage(String),
}

/// Maps a zip error to a transfer error, turning a stop-check cancellation into
/// [`TransferError::Cancelled`] (exit 130) rather than a zip failure.
pub(crate) fn cancelled_or(err: zipdir::ZipDirError) -> TransferError {
    match err {
        zipdir::ZipDirError::Cancelled => TransferError::Cancelled,
        other => TransferError::Zip(other),
    }
}

impl TransferError {
    /// An `Io` error constructor for `map_err`, with what we were doing as context.
    pub fn io(context: impl Into<String>) -> impl FnOnce(std::io::Error) -> Self {
        let context = context.into();
        move |source| TransferError::Io { context, source }
    }

    /// The mood to close the mailbox with after this error, once the key is established.
    pub(crate) fn mood(&self) -> Mood {
        match self {
            TransferError::Wormhole(WormholeError::WrongCode) => Mood::Scary,
            _ => Mood::Errory,
        }
    }
}

// ---- Reporting ----

/// Receives progress [`Event`]s. Implementations must not block for long: the plain
/// renderer writes a line to stderr, the TUI forwards to its channel.
pub trait EventSink: Send + Sync {
    fn emit(&self, event: Event);
}

/// A channel is a sink: the TUI and the tests receive events this way. A closed channel
/// (renderer gone) silently drops events; the transfer itself carries on.
impl EventSink for mpsc::UnboundedSender<Event> {
    fn emit(&self, event: Event) {
        let _ = self.send(event);
    }
}

/// Questions only the user can answer. The CLI asks on the terminal; tests script answers.
/// Each returns once the user has answered (the CLI runs the blocking read off the
/// runtime). Rendering of the surrounding context is the [`EventSink`]'s job: the offer
/// event is emitted before `accept_offer` is called.
pub trait Prompter: Send + Sync {
    /// Either side with `--verify`: "Verifier <hex>. ok? (yes/no)". `true` continues.
    fn confirm_verifier(&self, verifier: &str) -> impl Future<Output = bool> + Send;

    /// Receiver without `--accept-file`: "ok? (Y/n)" for this offer. `true` accepts.
    fn accept_offer(&self, offer: &OfferKind) -> impl Future<Output = bool> + Send;

    /// Receiver without a code: read one, offering tab completion. `lister` fetches the
    /// server's current nameplates (it blocks, so call it from a blocking thread).
    /// `None` means the user gave up (EOF).
    fn input_code(
        &self,
        lister: NameplateLister,
        code_length: usize,
    ) -> impl Future<Output = Option<String>> + Send;
}

/// A blocking handle for fetching the mailbox server's nameplate list while the user types
/// a code, so completion sees nameplates allocated after the prompt appeared (as Python's
/// completer does). Served by [`receive::receive`] while the prompt is open.
#[derive(Clone)]
pub struct NameplateLister {
    requests: mpsc::UnboundedSender<tokio::sync::oneshot::Sender<Vec<String>>>,
}

impl NameplateLister {
    /// Asks the server for its nameplates; empty if the connection is gone. Blocking: call
    /// it from a non-async thread (the line editor's).
    pub fn list_blocking(&self) -> Vec<String> {
        let (reply, answer) = tokio::sync::oneshot::channel();
        if self.requests.send(reply).is_err() {
            return Vec::new();
        }
        answer.blocking_recv().unwrap_or_default()
    }

    /// A lister that knows no nameplates (for prompts without a server, and tests).
    pub fn empty() -> (Self, NameplateRequests) {
        let (requests, rx) = mpsc::unbounded_channel();
        (NameplateLister { requests }, NameplateRequests { rx })
    }
}

/// The serving end of a [`NameplateLister`].
pub struct NameplateRequests {
    rx: mpsc::UnboundedReceiver<tokio::sync::oneshot::Sender<Vec<String>>>,
}

impl NameplateRequests {
    /// The next request, or `None` when every lister is gone.
    pub async fn next(&mut self) -> Option<tokio::sync::oneshot::Sender<Vec<String>>> {
        self.rx.recv().await
    }
}

// ---- Cancellation ----

/// Fired once (Ctrl-C); every [`CancelToken`] cloned from the same pair sees it.
#[derive(Debug, Clone)]
pub struct CancelHandle(watch::Sender<bool>);

/// Observes a [`CancelHandle`]. Transfers race their long waits against
/// [`CancelToken::cancelled`].
#[derive(Debug, Clone)]
pub struct CancelToken(watch::Receiver<bool>);

impl CancelHandle {
    /// Requests cancellation. Idempotent.
    pub fn cancel(&self) {
        self.0.send_replace(true);
    }
}

impl CancelToken {
    /// A connected handle/token pair.
    pub fn new() -> (CancelHandle, CancelToken) {
        let (tx, rx) = watch::channel(false);
        (CancelHandle(tx), CancelToken(rx))
    }

    /// A token that is never cancelled (its handle is dropped at once, which
    /// [`CancelToken::cancelled`] treats as "never").
    pub fn never() -> CancelToken {
        Self::new().1
    }

    /// True once cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    /// Completes when cancellation is requested (immediately if it already was). If the
    /// handle is dropped without cancelling, never completes.
    pub async fn cancelled(&self) {
        let mut rx = self.0.clone();
        if rx.wait_for(|cancelled| *cancelled).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Runs `future` unless cancellation comes first, in which case it is dropped and
    /// [`TransferError::Cancelled`] returned.
    pub async fn guard<T, E>(
        &self,
        future: impl Future<Output = Result<T, E>>,
    ) -> Result<T, TransferError>
    where
        TransferError: From<E>,
    {
        tokio::select! {
            result = future => result.map_err(TransferError::from),
            () = self.cancelled() => Err(TransferError::Cancelled),
        }
    }
}

// ---- Progress ----

/// Limits [`Event::Progress`] to about 20 a second, always letting the first and the final
/// (`done == total`) update through.
pub(crate) struct ProgressThrottle {
    last: Option<Instant>,
    total: u64,
}

impl ProgressThrottle {
    const INTERVAL: Duration = Duration::from_millis(50);

    pub(crate) fn new(total: u64) -> Self {
        ProgressThrottle { last: None, total }
    }

    pub(crate) fn update(&mut self, sink: &dyn EventSink, done: u64) {
        let now = Instant::now();
        let due = self.last.is_none_or(|last| now - last >= Self::INTERVAL);
        if due || done >= self.total {
            self.last = Some(now);
            sink.emit(Event::Progress {
                done,
                total: self.total,
            });
        }
    }
}

/// Lowercase hex, as Python's `bytes_to_hexstr`.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

// ---- Shared wormhole steps ----

impl TransferConfig {
    /// Defaults for `mailbox_url`: the file-transfer appid and the default transit policy.
    pub fn new(mailbox_url: impl Into<String>, transit: TransitConfig) -> Self {
        TransferConfig {
            mailbox_url: mailbox_url.into(),
            appid: crate::APPID.to_owned(),
            transit,
        }
    }

    pub(crate) fn wormhole_config(&self) -> crate::core::WormholeConfig {
        self.wormhole_config_for(&self.appid)
    }

    /// The mailbox settings for `appid` (`wormhole ssh` has its own). Always the transit
    /// dialer: build every transfer's `WormholeConfig` here.
    pub(crate) fn wormhole_config_for(&self, appid: &str) -> crate::core::WormholeConfig {
        let mut config = crate::core::WormholeConfig::new(self.mailbox_url.clone());
        config.appid = appid.to_owned();
        config.dialer = self.transit.dialer.clone();
        config
    }
}

/// How long closing the mailbox may take before we stop waiting. A dead server must not
/// hold up the exit after the transfer itself has finished or failed.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Reports the welcome, waits for the peer (unless cancelled, which closes the mailbox
/// "lonely"), and reports the verifier.
pub(crate) async fn establish(
    pending: PendingWormhole,
    events: &dyn EventSink,
    cancel: &CancelToken,
) -> Result<Wormhole, TransferError> {
    let Some(wormhole) = pending.establish_until(cancel.cancelled()).await? else {
        return Err(TransferError::Cancelled);
    };
    events.emit(Event::KeyEstablished {
        verifier: hex_lower(&wormhole.verifier()),
    });
    Ok(wormhole)
}

/// Shows the server's message of the day, if any.
pub(crate) fn report_welcome(welcome: &crate::core::mailbox::Welcome, events: &dyn EventSink) {
    if let Some(motd) = &welcome.motd {
        events.emit(Event::Motd(motd.clone()));
    }
}

/// Closes the mailbox with the mood `result` calls for and passes `result` through. A
/// close failure after a successful transfer is ignored: the data has arrived and been
/// verified, and the server only logs the mood.
pub(crate) async fn close_with<T>(
    wormhole: Wormhole,
    result: Result<T, TransferError>,
) -> Result<T, TransferError> {
    let mood = match &result {
        Ok(_) => Mood::Happy,
        Err(err) => err.mood(),
    };
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, wormhole.close(mood)).await;
    result
}

/// Races a prompt against cancellation.
pub(crate) async fn ask<T>(
    cancel: &CancelToken,
    question: impl Future<Output = T>,
) -> Result<T, TransferError> {
    tokio::select! {
        answer = question => Ok(answer),
        () = cancel.cancelled() => Err(TransferError::Cancelled),
    }
}

/// The UI's view of a winning transit connection.
pub(crate) fn transit_event(path: &crate::transit::ConnectionPath) -> Event {
    use crate::transit::PathKind;
    use crate::ui::TransitPath;
    let path_event = match path.kind {
        kind if path.via_tor => TransitPath::Tor {
            via_relay: kind == PathKind::Relay,
            address: path
                .description
                .trim_start_matches("tor->")
                .trim_start_matches("relay:")
                .to_owned(),
        },
        PathKind::Direct => TransitPath::Direct {
            peer: path
                .remote
                .unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 0))),
        },
        PathKind::Relay => TransitPath::Relay {
            relay: path
                .description
                .strip_prefix("->relay:")
                .unwrap_or(&path.description)
                .to_owned(),
        },
    };
    Event::TransitConnected {
        path: path_event,
        description: path.description.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancel_token_fires_for_every_clone() {
        let (handle, token) = CancelToken::new();
        let other = token.clone();
        assert!(!token.is_cancelled());
        let waiter = tokio::spawn(async move { other.cancelled().await });
        handle.cancel();
        waiter.await.unwrap();
        assert!(token.is_cancelled());
        let result: Result<(), TransferError> = token
            .guard(std::future::pending::<Result<(), TransferError>>())
            .await;
        assert!(matches!(result, Err(TransferError::Cancelled)));
    }

    #[tokio::test]
    async fn never_token_never_fires() {
        let token = CancelToken::never();
        let raced = tokio::time::timeout(Duration::from_millis(20), token.cancelled()).await;
        assert!(raced.is_err());
    }

    #[test]
    fn throttle_keeps_first_and_last() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut throttle = ProgressThrottle::new(100);
        for done in 0..=100 {
            throttle.update(&tx, done);
        }
        let mut seen = Vec::new();
        while let Ok(Event::Progress { done, .. }) = rx.try_recv() {
            seen.push(done);
        }
        assert_eq!(seen.first(), Some(&0));
        assert_eq!(seen.last(), Some(&100));
        assert!(seen.len() < 10, "throttled: {seen:?}");
    }
}
