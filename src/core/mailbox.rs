//! The mailbox (rendezvous) server protocol: the JSON messages of upstream
//! `docs/server-protocol.rst` in both directions, and [`MailboxClient`], an async websocket
//! client that speaks them.
//!
//! The client owns one background task per connection. That task is the only thing touching
//! the socket: it writes what the client queues, reads frames, answers websocket pings, and
//! sends its own keepalive pings. It exists because the wormhole sits idle for minutes while
//! transit moves a file, and the server (autobahn, `autoPingTimeout=600`) drops peers that stop
//! answering pings. The task's lifetime is tied to the [`MailboxClient`]: dropping the client
//! closes the queue, which makes the task close the socket and exit, and `Drop` aborts it as a
//! backstop. So cancelling any future here, or dropping a wormhole, never leaves a task behind.
//!
//! Peer messages are filtered here the way upstream's `_mailbox.py` does: our own echoes are
//! dropped, the first foreign side we see becomes "the peer" and any third side is ignored,
//! and each phase is delivered at most once.

use std::collections::{HashSet, VecDeque};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message as Frame;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use super::WormholeError;
use crate::net::{Dialer, Stream, Trust};

/// How long to wait for the server to answer a command (`allocated`, `claimed`, `closed`, ...)
/// or to complete the websocket handshake. The server answers in milliseconds; this only
/// bounds how long a dead or wedged server can stall us.
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// How often the background task pings the server, as upstream's client does
/// (`autoPingInterval=30`), so NAT bindings stay alive during long transfers.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Largest websocket message we accept. Mailbox messages are small (a text offer is the
/// biggest thing that normally travels here, hex-encoded); this stops a hostile server from
/// making us buffer gigabytes.
pub const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// How many server messages may queue between the socket task and the client. When full, the
/// task stops reading (TCP backpressure) rather than buffering without bound.
const INBOUND_QUEUE: usize = 1024;

/// Total frame bytes that may sit in that queue (finding 2). The count alone allowed
/// 1024 × 32 MiB; with this the task stops reading once 64 MiB is waiting, so at most this
/// plus the one frame in hand is held.
const INBOUND_BUDGET_BYTES: usize = 64 * 1024 * 1024;

/// Total bytes of peer messages parked in `pending` while a command's reply is awaited. Must
/// hold at least one maximal message (a large text offer can arrive during a `release`).
const MAX_PENDING_BYTES: usize = 64 * 1024 * 1024;

/// Upper bound on distinct peer phases remembered for de-duplication; a peer that sends more
/// than this is misbehaving (a real session uses a handful).
const MAX_DISTINCT_PHASES: usize = 100_000;

/// Longest side and phase strings we accept from the peer. Real ones are 10 hex digits and
/// "pake"/"version"/"<n>"/"dilate-<n>"; the cap keeps the de-duplication set (up to
/// `MAX_DISTINCT_PHASES` entries) to a few megabytes.
const MAX_SIDE_BYTES: usize = 64;
const MAX_PHASE_BYTES: usize = 64;

/// One item from the socket task: a parsed server message (or the error that ended the
/// connection), holding its share of [`INBOUND_BUDGET_BYTES`] until the client has dealt
/// with it.
struct Inbound {
    result: Result<ServerMessage, WormholeError>,
    _budget: Option<OwnedSemaphorePermit>,
}

/// The `client_version` we report in `bind`; the server only logs it.
const CLIENT_VERSION: (&str, &str) = ("rust", env!("WORMHOLE_VERSION"));

// ---- Wire types: client → server ----

/// A command we send. Serialised with a `"type"` tag and, by [`MailboxClient`], a random
/// `"id"` that the server echoes into its `ack` (used only by upstream's timing tools).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ClientMessage {
    /// Scope this connection to `appid` as `side`. Always the first command.
    Bind {
        appid: String,
        side: String,
        client_version: (String, String),
    },
    /// Ask for the claimed nameplates (for code completion).
    List,
    /// Ask the server to pick a free nameplate; it is claimed for us.
    Allocate,
    /// Claim `nameplate`, learning which mailbox it points to.
    Claim { nameplate: String },
    /// Release our claim on `nameplate` so it can be reused.
    Release {
        #[serde(skip_serializing_if = "Option::is_none")]
        nameplate: Option<String>,
    },
    /// Subscribe to `mailbox`: its messages so far are replayed, later ones pushed.
    Open { mailbox: String },
    /// Append a message; `body` is hex. The server echoes it to every subscriber, us included.
    Add { phase: String, body: String },
    /// Unsubscribe from `mailbox` and record how it went.
    Close {
        #[serde(skip_serializing_if = "Option::is_none")]
        mailbox: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mood: Option<String>,
    },
    /// Provoke a `pong` carrying the same number.
    Ping { ping: u64 },
}

/// A [`ClientMessage`] plus the random correlation `id` every command carries.
#[derive(Serialize)]
struct Outbound<'a> {
    #[serde(flatten)]
    message: &'a ClientMessage,
    id: String,
}

impl ClientMessage {
    /// The JSON text frame for this command, with a fresh random `id` (two random bytes in
    /// hex, as upstream uses: just enough to correlate in timing logs).
    pub fn to_json(&self) -> String {
        let mut id = [0u8; 2];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let outbound = Outbound {
            message: self,
            id: hex::encode(id),
        };
        serde_json::to_string(&outbound).expect("client messages always serialise")
    }
}

// ---- Wire types: server → client ----

/// The server's `welcome` payload. Unknown keys are ignored, as the protocol requires.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct Welcome {
    /// A message of the day the user should see (outages, donation requests).
    #[serde(default)]
    pub motd: Option<String>,
    /// If present the server refuses us; the client must show it and stop.
    #[serde(default)]
    pub error: Option<String>,
    /// The newest client version the server knows of; informational only.
    #[serde(default)]
    pub current_cli_version: Option<String>,
    /// Reserved by the protocol for a future proof-of-work (hashcash) requirement. Neither the
    /// upstream client nor the upstream server implements it today, so it is only recorded.
    #[serde(default, rename = "permission-required")]
    pub permission_required: Option<Value>,
}

/// One entry of a `nameplates` listing. Only `id` exists today.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct NameplateEntry {
    /// The nameplate, a decimal string.
    pub id: String,
}

/// A message the server sends. Unknown keys are ignored and unknown types become
/// [`ServerMessage::Unknown`], so newer servers do not break us.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ServerMessage {
    /// Sent once, right after the websocket opens.
    Welcome { welcome: Welcome },
    /// Acknowledges every command; carries no information we use.
    Ack,
    /// Answer to `list`.
    Nameplates { nameplates: Vec<NameplateEntry> },
    /// Answer to `allocate`.
    Allocated { nameplate: String },
    /// Answer to `claim`.
    Claimed { mailbox: String },
    /// Answer to `release`.
    Released,
    /// A mailbox message from some side (possibly our own echo). `body` is hex.
    Message {
        side: String,
        phase: String,
        body: String,
    },
    /// Answer to `close`.
    Closed,
    /// Answer to `ping`.
    Pong {
        #[serde(default)]
        pong: Value,
    },
    /// The server rejected a command (or the mailbox is crowded); `orig` is our command.
    Error {
        error: String,
        #[serde(default)]
        orig: Value,
    },
    /// A message type this client does not know; ignored.
    #[serde(other)]
    Unknown,
}

impl ServerMessage {
    /// Parses one websocket frame's text. Never panics, whatever the input.
    pub fn parse(text: &str) -> Result<ServerMessage, WormholeError> {
        serde_json::from_str(text).map_err(|err| {
            WormholeError::Protocol(format!("unparseable message from mailbox server: {err}"))
        })
    }
}

/// A message from the peer, after echo filtering, de-duplication and hex decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerMessage {
    /// The peer's side, which keys the decryption of `body`.
    pub side: String,
    /// `"pake"`, `"version"`, or a decimal application phase.
    pub phase: String,
    /// The raw (usually encrypted) body.
    pub body: Vec<u8>,
}

/// A random 5-byte side identifier in hex, as upstream generates per wormhole.
pub fn random_side() -> String {
    let mut side = [0u8; 5];
    rand::rngs::OsRng.fill_bytes(&mut side);
    hex::encode(side)
}

// ---- Client ----

type Socket = WebSocketStream<MaybeTlsStream<Stream>>;

/// Dials the server and runs the websocket handshake (and TLS for `wss://`). This is what
/// tokio-tungstenite's `connect_async` does, except that our dialer opens the connection: the
/// server's certificate is still checked against the URL's host name.
async fn open_socket(
    dialer: &Dialer,
    url: &str,
) -> Result<Socket, tokio_tungstenite::tungstenite::Error> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::error::{Error, UrlError};

    let request = url.into_client_request()?;
    let uri = request.uri();
    let host = uri.host().ok_or(Error::Url(UrlError::NoHostName))?;
    // An IPv6 literal is bracketed in a URL but not in an address.
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port = match (uri.port_u16(), uri.scheme_str()) {
        (Some(port), _) => port,
        (None, Some("wss")) => 443,
        (None, Some("ws")) => 80,
        _ => return Err(Error::Url(UrlError::UnsupportedUrlScheme)),
    };
    let stream = dialer.connect(host, port, Trust::Configured).await?;
    stream.set_nodelay();
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME_BYTES))
        .max_frame_size(Some(MAX_FRAME_BYTES));
    let (socket, _response) =
        tokio_tungstenite::client_async_tls_with_config(request, stream, Some(config), None)
            .await?;
    Ok(socket)
}

/// A connected, bound mailbox-server session. Commands are sent in order; replies are awaited
/// one at a time, and peer messages arriving meanwhile are queued for [`Self::next_message`].
pub struct MailboxClient {
    side: String,
    welcome: Welcome,
    outbound: Option<mpsc::Sender<Frame>>,
    inbound: mpsc::Receiver<Inbound>,
    task: JoinHandle<()>,
    their_side: Option<String>,
    processed: HashSet<String>,
    pending: VecDeque<PeerMessage>,
    /// Body bytes in `pending`, against [`MAX_PENDING_BYTES`].
    pending_bytes: usize,
    /// The socket task's inbound byte budget; closed on shutdown so a task parked waiting for
    /// budget (because nobody is reading) wakes up and exits.
    budget: Arc<Semaphore>,
}

impl MailboxClient {
    /// Connects to `url` through `dialer`, waits for the server's `welcome`, and binds to
    /// `appid` as `side`. A `welcome` carrying `error` is fatal and returned as
    /// [`WormholeError::Server`].
    pub async fn connect(
        dialer: &Dialer,
        url: &str,
        appid: &str,
        side: &str,
    ) -> Result<Self, WormholeError> {
        // Boxed: the websocket handshake future is large, and nesting it inline in one more
        // async layer overflowed the 2 MiB stack of a debug test thread.
        Box::pin(Self::connect_with_budget(
            dialer,
            url,
            appid,
            side,
            INBOUND_BUDGET_BYTES,
        ))
        .await
    }

    /// [`Self::connect`] with an explicit inbound byte budget (tests use a tiny one).
    async fn connect_with_budget(
        dialer: &Dialer,
        url: &str,
        appid: &str,
        side: &str,
        inbound_budget: usize,
    ) -> Result<Self, WormholeError> {
        let limit = dialer.patience(RESPONSE_TIMEOUT);
        let socket = tokio::time::timeout(limit, open_socket(dialer, url))
            .await
            .map_err(|_| WormholeError::Io(format!("connecting to {url}: timed out")))?
            .map_err(|err| WormholeError::Io(format!("connecting to {url}: {err}")))?;

        let (out_tx, out_rx) = mpsc::channel(64);
        let (in_tx, in_rx) = mpsc::channel(INBOUND_QUEUE);
        let budget = Arc::new(Semaphore::new(inbound_budget));
        let task = tokio::spawn(pump(
            socket,
            out_rx,
            in_tx,
            Arc::clone(&budget),
            inbound_budget,
        ));
        let mut client = MailboxClient {
            side: side.to_owned(),
            welcome: Welcome::default(),
            outbound: Some(out_tx),
            inbound: in_rx,
            task,
            their_side: None,
            processed: HashSet::new(),
            pending: VecDeque::new(),
            pending_bytes: 0,
            budget,
        };
        client.welcome = client.await_welcome().await?;
        client
            .send(ClientMessage::Bind {
                appid: appid.to_owned(),
                side: side.to_owned(),
                client_version: (CLIENT_VERSION.0.to_owned(), CLIENT_VERSION.1.to_owned()),
            })
            .await?;
        Ok(client)
    }

    /// Our side identifier.
    pub fn side(&self) -> &str {
        &self.side
    }

    /// The server's welcome (for its `motd`).
    pub fn welcome(&self) -> &Welcome {
        &self.welcome
    }

    /// The nameplates currently claimed on the server for our appid.
    pub async fn list(&mut self) -> Result<Vec<String>, WormholeError> {
        self.send(ClientMessage::List).await?;
        match self.await_reply("nameplates").await? {
            ServerMessage::Nameplates { nameplates } => {
                Ok(nameplates.into_iter().map(|entry| entry.id).collect())
            }
            other => Err(unexpected("nameplates", &other)),
        }
    }

    /// Asks the server for a fresh nameplate (already claimed for us).
    pub async fn allocate(&mut self) -> Result<String, WormholeError> {
        self.send(ClientMessage::Allocate).await?;
        match self.await_reply("allocated").await? {
            ServerMessage::Allocated { nameplate } => Ok(nameplate),
            other => Err(unexpected("allocated", &other)),
        }
    }

    /// Claims `nameplate` and returns the mailbox id it points to.
    pub async fn claim(&mut self, nameplate: &str) -> Result<String, WormholeError> {
        self.send(ClientMessage::Claim {
            nameplate: nameplate.to_owned(),
        })
        .await?;
        match self.await_reply("claimed").await? {
            ServerMessage::Claimed { mailbox } => Ok(mailbox),
            other => Err(unexpected("claimed", &other)),
        }
    }

    /// Releases our claim on `nameplate` and waits for `released`.
    pub async fn release(&mut self, nameplate: &str) -> Result<(), WormholeError> {
        self.send(ClientMessage::Release {
            nameplate: Some(nameplate.to_owned()),
        })
        .await?;
        self.await_reply("released").await.map(drop)
    }

    /// Subscribes to `mailbox`. The server sends no direct reply; messages simply start
    /// arriving.
    pub async fn open(&mut self, mailbox: &str) -> Result<(), WormholeError> {
        self.send(ClientMessage::Open {
            mailbox: mailbox.to_owned(),
        })
        .await
    }

    /// Adds a message to the open mailbox. Its echo back to us is filtered out.
    pub async fn add(&mut self, phase: &str, body: &[u8]) -> Result<(), WormholeError> {
        self.send(ClientMessage::Add {
            phase: phase.to_owned(),
            body: hex::encode(body),
        })
        .await
    }

    /// Closes `mailbox` with `mood` and waits for `closed`.
    pub async fn close(&mut self, mailbox: &str, mood: &str) -> Result<(), WormholeError> {
        self.send(ClientMessage::Close {
            mailbox: Some(mailbox.to_owned()),
            mood: Some(mood.to_owned()),
        })
        .await?;
        self.await_reply("closed").await.map(drop)
    }

    /// The peer's next not-yet-seen message. Waits indefinitely: the peer may be a human who
    /// has not typed the code yet. Callers wanting a deadline wrap this in a timeout; the
    /// future is cancel-safe (nothing is lost if it is dropped).
    pub async fn next_message(&mut self) -> Result<PeerMessage, WormholeError> {
        if let Some(message) = self.pending.pop_front() {
            self.pending_bytes -= message.body.len();
            return Ok(message);
        }
        loop {
            match self.recv().await? {
                ServerMessage::Message { side, phase, body } => {
                    if let Some(message) = self.accept(side, phase, &body)? {
                        return Ok(message);
                    }
                }
                ServerMessage::Error { error, .. } => return Err(WormholeError::Server(error)),
                _ => {}
            }
        }
    }

    /// Closes the websocket and waits (bounded) for the socket task to finish.
    pub async fn shutdown(&mut self) {
        self.outbound = None;
        // The task may be blocked handing us a message we will never read; unblock it.
        self.budget.close();
        self.inbound.close();
        let _ = tokio::time::timeout(RESPONSE_TIMEOUT, &mut self.task).await;
        self.task.abort();
    }

    // ---- internals ----

    async fn send(&mut self, message: ClientMessage) -> Result<(), WormholeError> {
        let outbound = self
            .outbound
            .as_ref()
            .ok_or_else(|| WormholeError::Io("mailbox connection already closed".into()))?;
        outbound
            .send(Frame::text(message.to_json()))
            .await
            .map_err(|_| WormholeError::Io("connection to mailbox server lost".into()))
    }

    async fn recv(&mut self) -> Result<ServerMessage, WormholeError> {
        match self.inbound.recv().await {
            Some(item) => item.result, // its budget share is released here
            None => Err(WormholeError::Io(
                "connection to mailbox server lost".into(),
            )),
        }
    }

    /// Waits for the server's `welcome`, skipping anything else, within one
    /// [`RESPONSE_TIMEOUT`] for the whole wait: a server chattering unrelated messages must
    /// not keep restarting the clock (finding 18).
    async fn await_welcome(&mut self) -> Result<Welcome, WormholeError> {
        let deadline = tokio::time::Instant::now() + RESPONSE_TIMEOUT;
        loop {
            let message = tokio::time::timeout_at(deadline, self.recv())
                .await
                .map_err(|_| WormholeError::Io("timed out waiting for server welcome".into()))??;
            if let ServerMessage::Welcome { welcome } = message {
                if let Some(error) = &welcome.error {
                    return Err(WormholeError::Server(format!("server refused us: {error}")));
                }
                return Ok(welcome);
            }
        }
    }

    /// Waits for the reply named `want` (the server's `type`), queueing peer messages that
    /// arrive first. A server `error` aborts the wait.
    async fn await_reply(&mut self, want: &str) -> Result<ServerMessage, WormholeError> {
        let deadline = tokio::time::Instant::now() + RESPONSE_TIMEOUT;
        loop {
            let message = tokio::time::timeout_at(deadline, self.recv())
                .await
                .map_err(|_| WormholeError::Io(format!("timed out waiting for {want:?}")))??;
            match message {
                ServerMessage::Message { side, phase, body } => {
                    if let Some(peer) = self.accept(side, phase, &body)? {
                        self.park(peer)?;
                    }
                }
                ServerMessage::Error { error, .. } => return Err(WormholeError::Server(error)),
                other if reply_type(&other) == Some(want) => return Ok(other),
                _ => {}
            }
        }
    }

    /// Queues a peer message that arrived while a reply was awaited, within
    /// [`MAX_PENDING_BYTES`].
    fn park(&mut self, message: PeerMessage) -> Result<(), WormholeError> {
        if self.pending_bytes + message.body.len() > MAX_PENDING_BYTES {
            return Err(WormholeError::Protocol(format!(
                "peer sent more than {MAX_PENDING_BYTES} bytes while we waited for the server"
            )));
        }
        self.pending_bytes += message.body.len();
        self.pending.push_back(message);
        Ok(())
    }

    /// Applies upstream's mailbox filtering to a `message`; `None` means "drop it".
    fn accept(
        &mut self,
        side: String,
        phase: String,
        body: &str,
    ) -> Result<Option<PeerMessage>, WormholeError> {
        if side == self.side {
            return Ok(None);
        }
        if side.len() > MAX_SIDE_BYTES || phase.len() > MAX_PHASE_BYTES {
            // Never remembered, so it cannot grow the de-duplication set or claim "the peer".
            return Err(WormholeError::Protocol(format!(
                "mailbox message with an oversized side or phase ({} / {} bytes)",
                side.len(),
                phase.len()
            )));
        }
        match &self.their_side {
            None => self.their_side = Some(side.clone()),
            Some(theirs) if *theirs != side => return Ok(None),
            Some(_) => {}
        }
        if self.processed.contains(&phase) {
            return Ok(None);
        }
        if self.processed.len() >= MAX_DISTINCT_PHASES {
            return Err(WormholeError::Protocol(
                "peer sent too many distinct phases".into(),
            ));
        }
        let body = hex::decode(body).map_err(|_| {
            WormholeError::Protocol(format!("peer message in phase {phase:?} is not hex"))
        })?;
        self.processed.insert(phase.clone());
        Ok(Some(PeerMessage { side, phase, body }))
    }
}

impl Drop for MailboxClient {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The `type` string of a direct reply, for matching in `await_reply`.
fn reply_type(message: &ServerMessage) -> Option<&'static str> {
    Some(match message {
        ServerMessage::Nameplates { .. } => "nameplates",
        ServerMessage::Allocated { .. } => "allocated",
        ServerMessage::Claimed { .. } => "claimed",
        ServerMessage::Released => "released",
        ServerMessage::Closed => "closed",
        ServerMessage::Pong { .. } => "pong",
        _ => return None,
    })
}

fn unexpected(want: &str, got: &ServerMessage) -> WormholeError {
    WormholeError::Protocol(format!(
        "expected {want:?} from mailbox server, got {got:?}"
    ))
}

/// The socket task: forwards queued frames to the server and parsed server messages to the
/// client until either side goes away. Errors are delivered to the client once, then the task
/// ends; acks are dropped here since nothing uses them.
async fn pump(
    mut socket: Socket,
    mut outbound: mpsc::Receiver<Frame>,
    inbound: mpsc::Sender<Inbound>,
    budget: Arc<Semaphore>,
    budget_total: usize,
) {
    // Errors carry no budget share: they end the task, so at most one is ever queued.
    let fail = |err: WormholeError| Inbound {
        result: Err(err),
        _budget: None,
    };
    let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
    keepalive.tick().await; // the first tick is immediate
    loop {
        tokio::select! {
            queued = outbound.recv() => {
                let Some(frame) = queued else {
                    // The client is gone: say goodbye politely, but never hang on it.
                    let _ = tokio::time::timeout(Duration::from_secs(2), socket.close(None)).await;
                    return;
                };
                if let Err(err) = socket.send(frame).await {
                    let _ = inbound.send(fail(WormholeError::Io(format!("sending to mailbox server: {err}")))).await;
                    return;
                }
            }
            frame = socket.next() => {
                let (parsed, size) = match frame {
                    Some(Ok(Frame::Text(text))) => (ServerMessage::parse(&text), text.len()),
                    Some(Ok(Frame::Binary(bytes))) => (match std::str::from_utf8(&bytes) {
                        Ok(text) => ServerMessage::parse(text),
                        Err(_) => Err(WormholeError::Protocol("mailbox server sent non-UTF-8 frame".into())),
                    }, bytes.len()),
                    Some(Ok(Frame::Close(_))) | None => {
                        let _ = inbound.send(fail(WormholeError::Io("mailbox server closed the connection".into()))).await;
                        return;
                    }
                    Some(Ok(_)) => continue, // ping/pong: tungstenite answers pings itself
                    Some(Err(err)) => {
                        let _ = inbound.send(fail(WormholeError::Io(format!("mailbox connection: {err}")))).await;
                        return;
                    }
                };
                if matches!(parsed, Ok(ServerMessage::Ack)) {
                    continue;
                }
                let fatal = parsed.is_err();
                // Waits (and so stops reading the socket) while the queue is over budget.
                let Ok(permit) = take_budget(&budget, budget_total, size).await else { return };
                let item = Inbound { result: parsed, _budget: Some(permit) };
                if inbound.send(item).await.is_err() || fatal {
                    return;
                }
            }
            _ = keepalive.tick() => {
                if socket.send(Frame::Ping(Vec::new().into())).await.is_err() {
                    let _ = inbound.send(fail(WormholeError::Io("mailbox keepalive failed".into()))).await;
                    return;
                }
            }
        }
    }
}

/// A share of the inbound budget for a `size`-byte frame. A frame bigger than the whole
/// budget takes all of it, so it still gets through, alone.
async fn take_budget(
    budget: &Arc<Semaphore>,
    total: usize,
    size: usize,
) -> Result<OwnedSemaphorePermit, tokio::sync::AcquireError> {
    let size = size.clamp(1, total.max(1));
    let size = u32::try_from(size).unwrap_or(u32::MAX);
    Arc::clone(budget).acquire_many_owned(size).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn client_messages_match_upstream_shapes() {
        let bind = ClientMessage::Bind {
            appid: "a".into(),
            side: "s".into(),
            client_version: ("rust".into(), "1".into()),
        };
        let value: Value = serde_json::from_str(&bind.to_json()).unwrap();
        assert_eq!(value["type"], "bind");
        assert_eq!(value["appid"], "a");
        assert_eq!(value["client_version"], json!(["rust", "1"]));
        assert_eq!(value["id"].as_str().unwrap().len(), 4);

        let add: Value = serde_json::from_str(
            &ClientMessage::Add {
                phase: "pake".into(),
                body: "00ff".into(),
            }
            .to_json(),
        )
        .unwrap();
        assert_eq!(add["type"], "add");
        assert_eq!(add["phase"], "pake");
        assert_eq!(add["body"], "00ff");

        let list: Value = serde_json::from_str(&ClientMessage::List.to_json()).unwrap();
        assert_eq!(list.as_object().unwrap().len(), 2); // type + id only
        let close: Value = serde_json::from_str(
            &ClientMessage::Close {
                mailbox: Some("m".into()),
                mood: Some("happy".into()),
            }
            .to_json(),
        )
        .unwrap();
        assert_eq!(close["mood"], "happy");
    }

    #[test]
    fn server_messages_tolerate_unknown_fields_and_types() {
        let ack = ServerMessage::parse(r#"{"type":"ack","id":"12ab","server_tx":1.5}"#).unwrap();
        assert_eq!(ack, ServerMessage::Ack);
        let welcome = ServerMessage::parse(
            r#"{"type":"welcome","server_tx":1,"welcome":{"motd":"hi","your-address":{"port":1}}}"#,
        )
        .unwrap();
        assert!(
            matches!(welcome, ServerMessage::Welcome { welcome } if welcome.motd.as_deref() == Some("hi"))
        );
        let message = ServerMessage::parse(
            r#"{"type":"message","side":"aa","phase":"0","body":"ff","id":"1","server_rx":2}"#,
        )
        .unwrap();
        assert!(matches!(message, ServerMessage::Message { .. }));
        assert_eq!(
            ServerMessage::parse(r#"{"type":"future-thing","x":1}"#).unwrap(),
            ServerMessage::Unknown
        );
        let error =
            ServerMessage::parse(r#"{"type":"error","error":"crowded","orig":{"type":"claim"}}"#)
                .unwrap();
        assert!(matches!(error, ServerMessage::Error { error, .. } if error == "crowded"));
    }

    #[test]
    fn malformed_server_messages_are_protocol_errors() {
        for bad in [
            "",
            "[]",
            "{}",
            r#"{"type":"allocated"}"#,
            r#"{"type":1}"#,
            "nul",
        ] {
            assert!(
                matches!(ServerMessage::parse(bad), Err(WormholeError::Protocol(_))),
                "{bad}"
            );
        }
    }

    fn arbitrary_json() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::from),
            any::<i64>().prop_map(Value::from),
            "[a-z]{0,8}".prop_map(Value::from),
            prop_oneof![
                Just("welcome"),
                Just("message"),
                Just("error"),
                Just("nameplates"),
                Just("ack")
            ]
            .prop_map(Value::from),
        ];
        leaf.prop_recursive(4, 32, 6, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::from),
                proptest::collection::hash_map(
                    prop_oneof![
                        Just("type".to_owned()),
                        Just("welcome".to_owned()),
                        Just("side".to_owned()),
                        Just("body".to_owned()),
                        "[a-z]{1,6}"
                    ],
                    inner,
                    0..5
                )
                .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    proptest! {
        #[test]
        fn parse_never_panics_on_arbitrary_json(value in arbitrary_json()) {
            let _ = ServerMessage::parse(&value.to_string());
        }

        #[test]
        fn parse_never_panics_on_arbitrary_text(text in "\\PC{0,200}") {
            let _ = ServerMessage::parse(&text);
        }
    }

    /// A client with no socket behind it, for exercising the peer-message filter.
    fn detached_client(side: &str) -> MailboxClient {
        let (_in_tx, in_rx) = mpsc::channel(1);
        MailboxClient {
            side: side.to_owned(),
            welcome: Welcome::default(),
            outbound: None,
            inbound: in_rx,
            task: tokio::spawn(async {}),
            their_side: None,
            processed: HashSet::new(),
            pending: VecDeque::new(),
            pending_bytes: 0,
            budget: Arc::new(Semaphore::new(1)),
        }
    }

    /// Finding 2: the socket task must stop reading once the queued frames reach the byte
    /// budget (not merely a frame count), and nothing may be lost once the client catches up.
    #[tokio::test]
    async fn inbound_queue_is_bounded_by_bytes() {
        const FRAMES: usize = 12;
        const BODY_HEX: usize = 2048; // ~2 KiB per frame
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v1", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let welcome = json!({"type": "welcome", "welcome": {}}).to_string();
            socket.send(Frame::text(welcome)).await.unwrap();
            for n in 0..FRAMES {
                let message = json!({"type": "message", "side": "peer", "phase": n.to_string(),
                                     "body": "ab".repeat(BODY_HEX / 2)});
                socket.send(Frame::text(message.to_string())).await.unwrap();
            }
            // Keep the socket open until the client is done.
            while socket.next().await.is_some() {}
        });
        let mut client =
            MailboxClient::connect_with_budget(&Dialer::direct(), &url, "app", "me", 3 * BODY_HEX)
                .await
                .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let queued = client.inbound.len();
        assert!(
            queued <= 3,
            "{queued} frames queued past a 3-frame byte budget"
        );
        for n in 0..FRAMES {
            let message = tokio::time::timeout(Duration::from_secs(5), client.next_message())
                .await
                .expect("a frame was lost or the task stalled")
                .unwrap();
            assert_eq!(message.phase, n.to_string());
        }
        client.shutdown().await;
        server.abort();
    }

    /// Finding 18: irrelevant server chatter must not keep restarting the welcome timeout.
    #[tokio::test(start_paused = true)]
    async fn welcome_wait_has_one_deadline() {
        let (in_tx, in_rx) = mpsc::channel(4);
        let mut client = detached_client("me");
        client.inbound = in_rx;
        let chatter = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(20)).await;
                let item = Inbound {
                    result: Ok(ServerMessage::Unknown),
                    _budget: None,
                };
                if in_tx.send(item).await.is_err() {
                    return;
                }
            }
        });
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(300), client.await_welcome())
            .await
            .expect("welcome wait never timed out");
        assert!(matches!(result, Err(WormholeError::Io(_))), "{result:?}");
        assert!(started.elapsed() <= RESPONSE_TIMEOUT + Duration::from_secs(1));
        chatter.abort();
    }

    #[tokio::test]
    async fn oversized_sides_and_phases_are_refused() {
        let mut client = detached_client("me");
        let long = "x".repeat(MAX_PHASE_BYTES + 1);
        assert!(client.accept("peer".into(), long.clone(), "00").is_err());
        assert!(client.accept(long, "0".into(), "00").is_err());
        // Neither became the peer nor entered the de-duplication set.
        assert!(client.their_side.is_none());
        assert!(client.processed.is_empty());
    }

    #[tokio::test]
    async fn pending_queue_is_bounded_by_bytes() {
        let mut client = detached_client("me");
        let message = |phase: &str, len: usize| PeerMessage {
            side: "peer".into(),
            phase: phase.into(),
            body: vec![0; len],
        };
        client.park(message("0", MAX_PENDING_BYTES - 10)).unwrap();
        assert!(client.park(message("1", 11)).is_err());
        client.park(message("1", 10)).unwrap();
        assert_eq!(client.next_message().await.unwrap().phase, "0");
        assert_eq!(client.pending_bytes, 10);
    }

    #[tokio::test]
    async fn filter_drops_echoes_third_sides_and_repeats() {
        let mut client = detached_client("me");
        let mut accept = |side: &str, phase: &str, body: &str| {
            client
                .accept(side.into(), phase.into(), body)
                .map(|kept| kept.map(|m| (m.side, m.phase, m.body)))
        };
        assert_eq!(accept("me", "pake", "00").unwrap(), None); // our own echo
        assert_eq!(
            accept("peer", "pake", "0aff").unwrap(),
            Some(("peer".into(), "pake".into(), vec![0x0a, 0xff]))
        );
        assert_eq!(accept("intruder", "version", "00").unwrap(), None); // third side
        assert_eq!(accept("peer", "pake", "0aff").unwrap(), None); // repeat
        assert!(accept("peer", "0", "zz").is_err()); // not hex
        assert!(accept("peer", "1", "").unwrap().is_some());
    }

    #[test]
    fn sides_are_ten_hex_digits() {
        let side = random_side();
        assert_eq!(side.len(), 10);
        assert!(side.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(side, random_side());
    }
}
