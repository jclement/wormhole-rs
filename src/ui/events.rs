//! The progress-event contract between `transfer` (producer) and the renderers in `ui`
//! (consumers). `transfer` never prints; it sends these on a channel, so the same transfer
//! code drives the TUI, the plain line printer, and tests (which just collect the events).

use std::net::SocketAddr;
use std::path::PathBuf;

/// Which way bytes are flowing, from our point of view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Sending,
    Receiving,
}

/// How the transit connection was made; rendered like Python's `(->relay:tcp:h:p)` / `(<-ip:port)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitPath {
    Direct {
        peer: SocketAddr,
    },
    Relay {
        relay: String,
    },
    /// Through Tor, to a relay or to the peer's public address (`tcp:host:port`). Never
    /// shown as direct.
    Tor {
        via_relay: bool,
        address: String,
    },
}

/// What is being transferred, as offered by the sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferKind {
    Text {
        length: usize,
    },
    File {
        name: String,
        size: u64,
    },
    Directory {
        name: String,
        zip_size: u64,
        total_bytes: u64,
        file_count: u64,
    },
    SshKey {
        key_type: String,
    },
}

/// One step of a transfer's life, in the order they normally occur.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// Connecting to the rendezvous server.
    ConnectingMailbox { url: String },
    /// The server's message of the day, if it sent one.
    Motd(String),
    /// We allocated (or were given) the code; the user should read it to their peer.
    Code(String),
    /// Peer joined and the shared key is confirmed. `verifier` is the hex string `--verify` shows.
    KeyEstablished { verifier: String },
    /// The offer being sent or received.
    Offer {
        direction: Direction,
        kind: OfferKind,
    },
    /// The bulk-data connection is up. `description` is Python's exact rendering of the
    /// path (`->tcp:host:port`, `->relay:tcp:host:port`, `<-ip:port`), which the plain
    /// renderer prints as `Sending (...)..` and the interop harness greps for.
    TransitConnected {
        path: TransitPath,
        description: String,
    },
    /// Cumulative progress. Emitted at most ~20 times a second.
    Progress { done: u64, total: u64 },
    /// Received text (receiver side of a text transfer).
    TextReceived(String),
    /// Finished successfully. `sha256` is set for file/directory transfers (peer-verified).
    Done {
        saved_to: Option<PathBuf>,
        sha256: Option<String>,
    },
    /// Fatal error, already phrased for a human ("what to do next", not internals).
    Failed(String),
}
