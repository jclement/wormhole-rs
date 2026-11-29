//! Dilation: turn an established [`Wormhole`] into a durable, encrypted, multiplexed
//! peer-to-peer connection, wire-compatible with Python magic-wormhole's `w.dilate()`.
//!
//! ```text
//!  Subchannel (AsyncRead + AsyncWrite) ── open(name) / listen(name).accept()      L5
//!        │ OPEN / DATA / CLOSE, sequence numbers, ACKs, replay after reconnect     L4  reliable.rs, manager.rs
//!        │ PING / PONG keepalive, the one selected connection                     L3  manager.rs
//!        │ racing connections, prologue + Noise NNpsk0 handshake, KCM             L2  connector.rs, connection.rs, noise.rs
//!        │ please / connection-hints / reconnect / reconnecting (dilate-N)        L1  messages.rs, via the mailbox
//! ```
//!
//! Usage, on both peers:
//!
//! ```no_run
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use wormhole::core::{Wormhole, WormholeConfig};
//! use wormhole::dilation::{self, DilationConfig};
//! let mut config = WormholeConfig::new("ws://relay.magic-wormhole.io:4000/v1");
//! dilation::enable(&mut config); // advertise can-dilate in the version message
//! let wormhole = Wormhole::join(config, "7-crossover-clockwork").await?;
//! let dilated = dilation::dilate(wormhole, DilationConfig::default()).await?;
//! let mut listener = dilated.listen("echo").await?;   // one side...
//! let channel = dilated.open("echo").await?;          // ...the other side
//! # Ok(()) }
//! ```
//!
//! The design (states, generations, flow control) is in DESIGN.md §dilation. The authority
//! is upstream's `src/wormhole/_dilation/` code, which differs from its
//! `docs/dilation-protocol.rst` in places noted where they matter.

pub mod messages;
pub mod noise;
pub mod record;

mod budget;
mod connection;
mod connector;
#[cfg(test)]
mod hostile;
mod manager;
mod reliable;
mod subchannel;

use std::net::IpAddr;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};

pub use messages::{DILATION_VERSIONS, enable};
pub use subchannel::{Subchannel, SubchannelListener};

use crate::core::{Mood, Wormhole, WormholeError};
use crate::transit::hints::{RelayHint, parse_tcp_hint_string};
use manager::Command;

/// Which side of the dilated connection we are. The side with the higher random dilation
/// `side` string leads: it picks the connection and decides when to reconnect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Leader,
    Follower,
}

/// How to dilate. The defaults match Python's `w.dilate()`.
#[derive(Debug, Clone)]
pub struct DilationConfig {
    /// Transit relays to offer and dial (Python's `transit_relay_location`). Empty by
    /// default; [`DilationConfig::with_relay`] adds one.
    pub relays: Vec<RelayHint>,
    /// Listen for direct connections and offer direct hints (Python's `no_listen=False`).
    /// We still dial the peer's direct hints when this is off. Always off when the wormhole
    /// was made with a Tor dialer (`WormholeConfig::dialer`), which dilation reuses.
    pub listen: bool,
    /// Override the addresses in our direct hints (tests use 127.0.0.1). `None` means every
    /// local interface address, as transit does.
    pub advertise_addresses: Option<Vec<IpAddr>>,
    /// How often the leader pings; it drops a connection that is silent for two intervals
    /// (Python's `ping_interval`, 30 s).
    pub ping_interval: Duration,
    /// Head start for direct connections before relays are dialled (2 s, as transit).
    pub relay_delay: Duration,
    /// Upper bound for one connection's handshake.
    pub handshake_timeout: Duration,
    /// Unacknowledged outbound bytes (all subchannels together) before writes wait. Bounds
    /// the replay queue, which must survive a reconnection: every queued record counts at
    /// its encoded size plus 64 bytes. OPEN and CLOSE may go a quarter past it; a peer that
    /// stops acknowledging beyond that ends dilation (finding r2#2).
    pub send_window: usize,
    /// Buffered inbound bytes in any one subchannel before we stop reading the connection
    /// (upstream pauses the whole connection when any subchannel is full, and so do we).
    pub receive_buffer: usize,
    /// Inbound bytes held at once across everything the peer can make us keep: records
    /// waiting to be dispatched (a frame being read counts twice its size), subprotocol
    /// names of opens waiting for a listener, and every subchannel's receive buffer. When it
    /// is spent we stop reading the connection until the application reads (finding r2#1).
    /// At least 128 KiB; the default, 64 MiB, fits the largest record (32 MiB) we accept.
    pub receive_budget: usize,
    /// Fixes our dilation side (normally 8 random bytes as hex), which decides the role:
    /// `"ffffffffffffffff"` leads against any random peer, `"0000000000000000"` follows.
    /// For interop tests only.
    #[doc(hidden)]
    pub side_for_tests: Option<String>,
}

impl Default for DilationConfig {
    fn default() -> Self {
        DilationConfig {
            relays: Vec::new(),
            listen: true,
            advertise_addresses: None,
            ping_interval: Duration::from_secs(30),
            relay_delay: crate::transit::DEFAULT_RELAY_DELAY,
            handshake_timeout: crate::transit::DEFAULT_HANDSHAKE_TIMEOUT,
            send_window: 4 * 1024 * 1024,
            receive_buffer: 1024 * 1024,
            receive_budget: 64 * 1024 * 1024,
            side_for_tests: None,
        }
    }
}

impl DilationConfig {
    /// Adds a relay given in the command-line syntax `tcp:host:port`.
    pub fn with_relay(mut self, url: &str) -> Result<Self, DilationError> {
        let hint =
            parse_tcp_hint_string(url).map_err(|e| DilationError::Protocol(e.to_string()))?;
        self.relays.push(RelayHint { hints: vec![hint] });
        Ok(self)
    }
}

/// Everything that can go wrong with dilation.
#[derive(Debug, Clone, thiserror::Error)]
pub enum DilationError {
    /// The peer's version message has no dilation version in common with ours (an old
    /// client, or dilation not enabled there). Python's `OldPeerCannotDilateError`.
    #[error("the peer cannot dilate (no common dilation version)")]
    PeerCannotDilate,
    /// One connection's handshake failed (wrong key, not a dilation peer, timeout).
    #[error("dilation handshake: {0}")]
    Handshake(String),
    /// The peer broke the protocol.
    #[error("dilation protocol violation: {0}")]
    Protocol(String),
    /// A socket failed.
    #[error("dilation connection: {0}")]
    Io(String),
    /// The mailbox (needed to set up every new connection) failed.
    #[error("dilation mailbox: {0}")]
    Mailbox(#[from] WormholeError),
    /// Already listening for this subprotocol name.
    #[error("already listening for subprotocol {0:?}")]
    AlreadyListening(String),
    /// The dilated wormhole was closed or has failed.
    #[error("dilation has stopped: {0}")]
    Stopped(String),
    /// The peer sent a record larger than we accept (32 MiB). A Python application that
    /// writes more than about that in one call does this; the record would only be
    /// replayed on every reconnection, so dilation stops instead (finding r2#5).
    #[error(
        "the peer sent a {len}-byte record, too large for us (limit {limit} bytes; the \
         sending application must write in smaller pieces)"
    )]
    RecordTooLarge { len: usize, limit: usize },
}

impl DilationError {
    pub(crate) fn io(context: &str, err: std::io::Error) -> Self {
        DilationError::Io(format!("{context}: {err}"))
    }

    /// Whether losing a connection to this error must end dilation rather than start a
    /// reconnection, because the peer would only repeat it on the next connection.
    pub(crate) fn ends_dilation(&self) -> bool {
        matches!(self, DilationError::RecordTooLarge { .. })
    }
}

/// The longest subprotocol name we open or accept. Names are short labels ("fowl",
/// "echo"); a peer's OPEN with a longer one is refused rather than retained while it waits
/// for a listener (finding r2#1). Python has no limit, but no real application comes near.
pub const MAX_SUBPROTOCOL_LEN: usize = 256;

/// What the dilation is doing, for UIs and tests (Python's `DilationStatus`, simplified).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DilationStatus {
    /// Known once both `please` messages have been exchanged.
    pub role: Option<Role>,
    /// How many connection generations have been started (1 = the first).
    pub generation: u64,
    /// The selected connection's description (`->tcp:...`, `<-tcp:...`, `->relay:...`),
    /// `None` while (re)connecting.
    pub connection: Option<String>,
    /// How many connections have been selected so far; above 1 means we reconnected.
    pub connections_made: u64,
    /// Why the last selected connection ended, if one has.
    pub last_loss: Option<String>,
    /// Set when dilation has stopped for good (closed or failed).
    pub stopped: Option<String>,
}

/// A dilated wormhole: open and accept subchannels. Cheap to share by reference; the work
/// happens in a background task that lives while this handle, any [`Subchannel`] or any
/// [`SubchannelListener`] does. [`Dilated::close`] ends it explicitly and closes the
/// mailbox.
pub struct Dilated {
    commands: mpsc::UnboundedSender<Command>,
    status: watch::Receiver<DilationStatus>,
}

/// Dilates `wormhole`, which must have been created with [`enable`] on both sides. Returns
/// at once; the connection is made in the background ([`Dilated::when_dilated`] waits for
/// it), and remade whenever it breaks, for as long as the handle lives.
///
/// The wormhole is consumed: its mailbox now carries `dilate-N` messages, and application
/// messages that arrive after this call are discarded. Fails with
/// [`DilationError::PeerCannotDilate`] (closing the mailbox) if the peer did not offer a
/// version we speak.
pub async fn dilate(wormhole: Wormhole, config: DilationConfig) -> Result<Dilated, DilationError> {
    let Some(version) =
        messages::shared_version(DILATION_VERSIONS, wormhole.peer_wormhole_versions())
    else {
        let _ = wormhole.close(Mood::Errory).await;
        return Err(DilationError::PeerCannotDilate);
    };
    let (commands, status) = manager::spawn(wormhole, config, version);
    Ok(Dilated { commands, status })
}

impl Dilated {
    /// Waits until the first connection is up (or dilation stops). Python's `when_dilated`.
    pub async fn when_dilated(&self) -> Result<(), DilationError> {
        let mut status = self.status.clone();
        let result = status
            .wait_for(|s| s.connections_made > 0 || s.stopped.is_some())
            .await
            .map_err(|_| DilationError::Stopped("dilation task ended".into()))?;
        match &result.stopped {
            Some(reason) if result.connections_made == 0 => {
                Err(DilationError::Stopped(reason.clone()))
            }
            _ => Ok(()),
        }
    }

    /// A live view of the dilation's progress.
    pub fn status(&self) -> watch::Receiver<DilationStatus> {
        self.status.clone()
    }

    /// Opens a subchannel speaking `subprotocol`; the peer must [`listen`](Self::listen) for
    /// that name (Python: `connector_for(name).connect(factory)`). Waits for the first
    /// connection, then returns at once: data written before the peer accepts is queued.
    pub async fn open(&self, subprotocol: &str) -> Result<Subchannel, DilationError> {
        if subprotocol.is_empty() || subprotocol.len() > MAX_SUBPROTOCOL_LEN {
            return Err(DilationError::Protocol(format!(
                "a subprotocol name must be 1 to {MAX_SUBPROTOCOL_LEN} bytes"
            )));
        }
        self.when_dilated().await?;
        self.request(|reply| Command::Open {
            subprotocol: subprotocol.to_owned(),
            reply,
        })
        .await?
    }

    /// Accepts subchannels the peer opens for `subprotocol` (Python:
    /// `listener_for(name).listen(factory)`). Opens that arrived before this call are
    /// delivered first. One listener per name.
    pub async fn listen(&self, subprotocol: &str) -> Result<SubchannelListener, DilationError> {
        self.request(|reply| Command::Listen {
            subprotocol: subprotocol.to_owned(),
            reply,
        })
        .await?
    }

    /// Stops dilating: drops the connection, fails every subchannel, and closes the mailbox
    /// with mood "happy". Data not yet acknowledged by the peer is lost; finish your
    /// subchannel protocols first.
    pub async fn close(self) -> Result<(), DilationError> {
        self.request(|reply| Command::Stop { reply }).await?
    }

    /// Drops the current connection as if the network had failed, to exercise
    /// reconnection in tests.
    #[doc(hidden)]
    pub fn kill_connection_for_tests(&self) {
        let _ = self.commands.send(Command::KillConnection);
    }

    async fn request<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> Result<T, DilationError> {
        let (reply, answer) = oneshot::channel();
        let stopped = || {
            let reason = self.status.borrow().stopped.clone();
            DilationError::Stopped(reason.unwrap_or_else(|| "dilation task ended".into()))
        };
        self.commands.send(make(reply)).map_err(|_| stopped())?;
        answer.await.map_err(|_| stopped())
    }
}
