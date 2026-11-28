//! A minimal in-process mailbox server for tests: a websocket listener on `127.0.0.1:0` that
//! implements enough of upstream's server protocol (`magic-wormhole-mailbox-server`'s
//! `server_websocket.py`) for full client runs — welcome, bind, list, allocate, claim,
//! release, open, add (echoed to every subscriber, sender included), close, ping — plus
//! knobs to inject failures: a welcome error, a forced disconnect of every client, or a
//! disconnect when a given phase is added.
//!
//! It keeps everything in memory behind one mutex; that is plenty for a handful of test
//! clients. Dropping the [`MockMailbox`] aborts the listener and every connection task.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio_tungstenite::tungstenite::Message as Frame;

/// The running mock server. Clone-free; share its URL.
pub struct MockMailbox {
    url: String,
    shared: Arc<Shared>,
    listener: JoinHandle<()>,
}

/// State shared by the listener, every connection, and the test's handle.
struct Shared {
    state: Mutex<State>,
    faults: Mutex<Faults>,
    /// Fires to make every live connection drop its socket without a close frame.
    kill: broadcast::Sender<()>,
    live_connections: AtomicUsize,
    total_connections: AtomicUsize,
}

/// Failure injection settings, changeable while the server runs.
#[derive(Default, Clone)]
struct Faults {
    welcome_error: Option<String>,
    motd: Option<String>,
    drop_on_add_phase: Option<String>,
}

#[derive(Default)]
struct State {
    apps: HashMap<String, App>,
    next_listener_id: u64,
}

#[derive(Default)]
struct App {
    nameplates: HashMap<String, Nameplate>,
    mailboxes: HashMap<String, Mailbox>,
}

struct Nameplate {
    mailbox_id: String,
    sides: HashSet<String>,
}

#[derive(Default)]
struct Mailbox {
    /// Every message ever added, replayed to late openers.
    messages: Vec<Value>,
    /// Subscribed connections, by listener id.
    listeners: HashMap<u64, mpsc::UnboundedSender<String>>,
    sides: HashSet<String>,
}

impl MockMailbox {
    /// Starts a server on an ephemeral localhost port.
    pub async fn start() -> MockMailbox {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock mailbox");
        let address = listener.local_addr().expect("mock mailbox address");
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            faults: Mutex::new(Faults::default()),
            kill: broadcast::channel(4).0,
            live_connections: AtomicUsize::new(0),
            total_connections: AtomicUsize::new(0),
        });
        let accept_shared = Arc::clone(&shared);
        let listener = tokio::spawn(async move {
            // The JoinSet lives inside this task, so aborting the task aborts every connection.
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { continue };
                        connections.spawn(serve(stream, Arc::clone(&accept_shared)));
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        MockMailbox {
            url: format!("ws://{address}/v1"),
            shared,
            listener,
        }
    }

    /// The websocket URL clients should use.
    pub fn url(&self) -> String {
        self.url.clone()
    }

    /// Makes future welcomes carry `error` (the client must refuse to continue).
    pub fn set_welcome_error(&self, error: Option<&str>) {
        lock(&self.shared.faults).welcome_error = error.map(str::to_owned);
    }

    /// Makes future welcomes carry a message of the day.
    pub fn set_motd(&self, motd: Option<&str>) {
        lock(&self.shared.faults).motd = motd.map(str::to_owned);
    }

    /// Drops a connection (no close frame) the moment it adds a message in `phase`, before
    /// the message is stored. Simulates the server vanishing mid-exchange.
    pub fn drop_on_add(&self, phase: Option<&str>) {
        lock(&self.shared.faults).drop_on_add_phase = phase.map(str::to_owned);
    }

    /// Abruptly drops every live connection.
    pub fn drop_all_connections(&self) {
        let _ = self.shared.kill.send(());
    }

    /// Connections currently open (to check clients clean up after themselves).
    pub fn live_connections(&self) -> usize {
        self.shared.live_connections.load(Ordering::SeqCst)
    }

    /// Connections accepted since start.
    pub fn total_connections(&self) -> usize {
        self.shared.total_connections.load(Ordering::SeqCst)
    }

    /// Nameplates currently claimed for `appid` (to check they are released).
    pub fn nameplates(&self, appid: &str) -> Vec<String> {
        let state = lock(&self.shared.state);
        let mut ids: Vec<String> = state
            .apps
            .get(appid)
            .map(|app| app.nameplates.keys().cloned().collect())
            .unwrap_or_default();
        ids.sort();
        ids
    }

    /// Mailboxes currently alive for `appid` (to check they are closed).
    pub fn mailbox_count(&self, appid: &str) -> usize {
        lock(&self.shared.state)
            .apps
            .get(appid)
            .map_or(0, |app| app.mailboxes.len())
    }
}

impl Drop for MockMailbox {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panicking test thread must not wedge the server for the other side's assertions.
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

// ---- Per-connection protocol ----

/// What one connection has done so far (upstream enforces the same one-shot rules).
#[derive(Default)]
struct Session {
    appid: Option<String>,
    side: Option<String>,
    nameplate: Option<String>,
    mailbox: Option<String>,
    listener_id: Option<u64>,
    did_allocate: bool,
}

/// Decrements the live-connection counter however the connection ends.
struct LiveGuard(Arc<Shared>);

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.0.live_connections.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn serve(stream: TcpStream, shared: Arc<Shared>) {
    let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };
    shared.live_connections.fetch_add(1, Ordering::SeqCst);
    shared.total_connections.fetch_add(1, Ordering::SeqCst);
    let _guard = LiveGuard(Arc::clone(&shared));
    let mut kill = shared.kill.subscribe();
    let (push_tx, mut push_rx) = mpsc::unbounded_channel::<String>();
    let mut session = Session::default();

    let faults = lock(&shared.faults).clone();
    let mut welcome = json!({});
    if let Some(motd) = faults.motd {
        welcome["motd"] = json!(motd);
    }
    if let Some(error) = faults.welcome_error {
        welcome["error"] = json!(error);
    }
    if send(&mut socket, json!({"type": "welcome", "welcome": welcome}))
        .await
        .is_err()
    {
        return;
    }

    loop {
        tokio::select! {
            _ = kill.recv() => break,
            Some(pushed) = push_rx.recv() => {
                if socket.send(Frame::text(pushed)).await.is_err() { break; }
            }
            frame = socket.next() => {
                let text = match frame {
                    Some(Ok(Frame::Text(text))) => text.to_string(),
                    Some(Ok(Frame::Binary(bytes))) => String::from_utf8_lossy(&bytes).into_owned(),
                    Some(Ok(Frame::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => continue,
                };
                let Ok(message) = serde_json::from_str::<Value>(&text) else { break };
                if should_drop(&shared, &message) { break; }
                let replies = handle(&shared, &mut session, &push_tx, &message);
                let mut failed = false;
                for reply in replies {
                    if send(&mut socket, reply).await.is_err() { failed = true; break; }
                }
                if failed { break; }
            }
        }
    }
    unsubscribe(&shared, &session);
}

fn should_drop(shared: &Shared, message: &Value) -> bool {
    let faults = lock(&shared.faults);
    message["type"] == "add"
        && faults
            .drop_on_add_phase
            .as_deref()
            .is_some_and(|phase| message["phase"] == phase)
}

async fn send<S>(socket: &mut S, value: Value) -> Result<(), ()>
where
    S: SinkExt<Frame> + Unpin,
{
    socket
        .send(Frame::text(value.to_string()))
        .await
        .map_err(drop)
}

/// Handles one client command; returns the frames to send back (ack first, as upstream).
fn handle(
    shared: &Shared,
    session: &mut Session,
    push: &mpsc::UnboundedSender<String>,
    message: &Value,
) -> Vec<Value> {
    let mut replies =
        vec![json!({"type": "ack", "id": message.get("id").cloned().unwrap_or(Value::Null)})];
    match dispatch(shared, session, push, message) {
        Ok(Some(reply)) => replies.push(reply),
        Ok(None) => {}
        Err(error) => replies.push(json!({"type": "error", "error": error, "orig": message})),
    }
    replies
}

fn dispatch(
    shared: &Shared,
    session: &mut Session,
    push: &mpsc::UnboundedSender<String>,
    message: &Value,
) -> Result<Option<Value>, String> {
    let kind = message["type"].as_str().ok_or("missing 'type'")?;
    if kind == "ping" {
        return Ok(Some(json!({"type": "pong", "pong": message["ping"]})));
    }
    if kind == "bind" {
        if session.appid.is_some() {
            return Err("already bound".into());
        }
        session.appid = Some(field(message, "appid")?);
        session.side = Some(field(message, "side")?);
        return Ok(None);
    }
    let (Some(appid), Some(side)) = (session.appid.clone(), session.side.clone()) else {
        return Err("must bind first".into());
    };
    let mut guard = lock(&shared.state);
    let state = &mut *guard;
    // Listener ids only need to be unique; taking one per command keeps the borrow simple.
    let listener_id = state.next_listener_id;
    state.next_listener_id += 1;
    let app = state.apps.entry(appid).or_default();
    match kind {
        "list" => {
            let mut ids: Vec<&String> = app.nameplates.keys().collect();
            ids.sort();
            let nameplates: Vec<Value> = ids.into_iter().map(|id| json!({"id": id})).collect();
            Ok(Some(
                json!({"type": "nameplates", "nameplates": nameplates}),
            ))
        }
        "allocate" => {
            if session.did_allocate {
                return Err("you already allocated one, don't be greedy".into());
            }
            session.did_allocate = true;
            let nameplate = (1u64..)
                .map(|n| n.to_string())
                .find(|n| !app.nameplates.contains_key(n))
                .expect("unbounded range");
            claim(app, &nameplate, &side)?;
            Ok(Some(json!({"type": "allocated", "nameplate": nameplate})))
        }
        "claim" => {
            let nameplate = field(message, "nameplate")?;
            let mailbox = claim(app, &nameplate, &side)?;
            session.nameplate = Some(nameplate);
            Ok(Some(json!({"type": "claimed", "mailbox": mailbox})))
        }
        "release" => {
            let nameplate = message["nameplate"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| session.nameplate.clone())
                .ok_or("release without nameplate must follow claim")?;
            if let Some(entry) = app.nameplates.get_mut(&nameplate) {
                entry.sides.remove(&side);
                if entry.sides.is_empty() {
                    app.nameplates.remove(&nameplate);
                }
            }
            Ok(Some(json!({"type": "released"})))
        }
        "open" => {
            if session.mailbox.is_some() {
                return Err("only one open per connection".into());
            }
            let mailbox_id = field(message, "mailbox")?;
            let id = listener_id;
            let mailbox = app.mailboxes.entry(mailbox_id.clone()).or_default();
            mailbox.sides.insert(side);
            if mailbox.sides.len() > 2 {
                return Err("crowded".into());
            }
            for old in &mailbox.messages {
                let _ = push.send(old.to_string());
            }
            mailbox.listeners.insert(id, push.clone());
            session.mailbox = Some(mailbox_id);
            session.listener_id = Some(id);
            Ok(None)
        }
        "add" => {
            let mailbox_id = session
                .mailbox
                .clone()
                .ok_or("must open mailbox before adding")?;
            let stored = json!({
                "type": "message",
                "side": side,
                "phase": field(message, "phase")?,
                "body": field(message, "body")?,
                "id": message.get("id").cloned().unwrap_or(Value::Null),
            });
            let mailbox = app.mailboxes.entry(mailbox_id).or_default();
            for listener in mailbox.listeners.values() {
                let _ = listener.send(stored.to_string());
            }
            mailbox.messages.push(stored);
            Ok(None)
        }
        "close" => {
            let mailbox_id = message["mailbox"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| session.mailbox.clone())
                .ok_or("close without mailbox must follow open")?;
            if let Some(mailbox) = app.mailboxes.get_mut(&mailbox_id) {
                if let Some(id) = session.listener_id.take() {
                    mailbox.listeners.remove(&id);
                }
                mailbox.sides.remove(&side);
                if mailbox.sides.is_empty() {
                    app.mailboxes.remove(&mailbox_id);
                }
            }
            Ok(Some(json!({"type": "closed"})))
        }
        _ => Err("unknown type".into()),
    }
}

/// Claims `nameplate` for `side`, creating it (and its mailbox id) on first use.
fn claim(app: &mut App, nameplate: &str, side: &str) -> Result<String, String> {
    if nameplate.is_empty() || !nameplate.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("nameplate {nameplate} has non-digits"));
    }
    let entry = app
        .nameplates
        .entry(nameplate.to_owned())
        .or_insert_with(|| Nameplate {
            mailbox_id: crate::core::mailbox::random_side() + &crate::core::mailbox::random_side(),
            sides: HashSet::new(),
        });
    entry.sides.insert(side.to_owned());
    if entry.sides.len() > 2 {
        entry.sides.remove(side);
        return Err("crowded".into());
    }
    Ok(entry.mailbox_id.clone())
}

fn field(message: &Value, name: &str) -> Result<String, String> {
    message[name].as_str().map(str::to_owned).ok_or_else(|| {
        format!(
            "{} requires '{name}'",
            message["type"].as_str().unwrap_or("?")
        )
    })
}

/// Removes a vanished connection's mailbox subscription (it stays a mailbox side, as upstream
/// keeps it, so a reconnecting client could resume).
fn unsubscribe(shared: &Shared, session: &Session) {
    let (Some(appid), Some(mailbox_id), Some(id)) =
        (&session.appid, &session.mailbox, session.listener_id)
    else {
        return;
    };
    let mut state = lock(&shared.state);
    if let Some(mailbox) = state
        .apps
        .get_mut(appid)
        .and_then(|app| app.mailboxes.get_mut(mailbox_id))
    {
        mailbox.listeners.remove(&id);
    }
}
