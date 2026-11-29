//! The dilation manager: one background task that owns the wormhole, the current
//! connection, the reliable queues and every subchannel (upstream `_dilation/manager.py`,
//! plus the dispatch of `inbound.py`).
//!
//! States, as upstream's `Manager` (both roles run the same machine; only the leader ever
//! sends `reconnect` and only the follower `reconnecting`):
//!
//! ```text
//!  Wanting ──rx please──► Connecting(gen n) ──connection selected──► Connected
//!                             ▲   ▲                                     │ lost
//!                             │   └───rx reconnect: drop, tx reconnecting ┤ (follower) ──► Lonely
//!          rx reconnecting ───┘                                         │ (leader)
//!     Flushing ◄──tx reconnect─────────────────────────────────────────┘
//! ```
//!
//! Lonely and Connected/Connecting move to Connecting(gen n+1) on `reconnect`. Everything
//! the task does is driven by one `select!` over handle commands, the mailbox, and the
//! current phase (connector race or live connection), so all state has one owner.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};

use super::budget::{Budget, Charge};
use super::connection::{L2Connection, Params, RecordReader, RecordWriter};
use super::connector::{Connector, Settings};
use super::messages::{DILATION_VERSIONS, L1Message};
use super::record::Record;
use super::reliable::{Inbound, Outbound, Window, data_cost, replay_cost};
use super::subchannel::{Shared, Subchannel, SubchannelListener};
use super::{DilationConfig, DilationError, DilationStatus, MAX_SUBPROTOCOL_LEN, Role};
use crate::core::{Incoming, Mood, Wormhole};

/// Records a connection's reader may queue for the manager before it stops reading. Their
/// bytes count against the receive budget too, which is the real bound.
const RECORD_QUEUE: usize = 64;
/// Sequenced records the writer sends per batch.
const WRITE_BATCH: usize = 64;
/// Inbound opens waiting for a listener, across all names; more are refused (closed).
const MAX_PENDING_OPENS: usize = 256;
/// Open subchannels (ours and the peer's) at once.
const MAX_SUBCHANNELS: usize = 4096;

/// What the handles ask of the manager.
pub enum Command {
    Open {
        subprotocol: String,
        reply: oneshot::Sender<Result<Subchannel, DilationError>>,
    },
    Listen {
        subprotocol: String,
        reply: oneshot::Sender<Result<SubchannelListener, DilationError>>,
    },
    Data {
        scid: u32,
        data: Vec<u8>,
    },
    Close {
        scid: u32,
    },
    Dropped {
        scid: u32,
        send_close: bool,
    },
    Drained,
    Stop {
        reply: oneshot::Sender<Result<(), DilationError>>,
    },
    KillConnection,
    /// Reports internal queue sizes (tests only).
    #[cfg(test)]
    Inspect {
        reply: oneshot::Sender<Inspection>,
    },
}

/// Internal queue sizes, for tests that check what a hostile peer can make us hold.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub struct Inspection {
    /// Records handed to the connection's writer and not yet taken by it.
    pub writer_backlog: usize,
    /// Sequenced records kept for replay until the peer ACKs them.
    pub replay_records: usize,
}

/// Starts the manager task and returns the handle's ends of its channels.
pub fn spawn(
    wormhole: Wormhole,
    config: DilationConfig,
    version: String,
) -> (
    mpsc::UnboundedSender<Command>,
    watch::Receiver<DilationStatus>,
) {
    let (commands_tx, commands) = mpsc::unbounded_channel();
    let (status, status_rx) = watch::channel(DilationStatus::default());
    let key = super::noise::dilation_key(&wormhole);
    let manager = Manager {
        window: Window::new(config.send_window),
        budget: Budget::new(config.receive_budget),
        weak_commands: commands_tx.downgrade(),
        commands,
        status,
        my_side: config
            .side_for_tests
            .clone()
            .unwrap_or_else(|| hex::encode(rand::random::<[u8; 8]>())),
        version,
        key,
        role: None,
        phase: Phase::Wanting,
        mailbox_alive: true,
        outbound: Outbound::default(),
        inbound: Inbound::default(),
        subchannels: HashMap::new(),
        listeners: HashMap::new(),
        pending_opens: HashMap::new(),
        full: HashSet::new(),
        next_scid: 0,
        config,
        wormhole,
    };
    tokio::spawn(manager.run());
    (commands_tx, status_rx)
}

enum Phase {
    /// Our `please` is sent; waiting for the peer's.
    Wanting,
    Connecting(Box<Connector>),
    Connected(Box<Active>),
    /// Leader: sent `reconnect`, waiting for `reconnecting`.
    Flushing,
    /// Follower: lost the connection, waiting for the leader's `reconnect`.
    Lonely,
}

/// The selected connection: a reader task, a writer task, and keepalive bookkeeping.
///
/// The writer has two inputs (finding r2#2). Sequenced records (OPEN/DATA/CLOSE) go through
/// a channel; every one of them is also in the replay queue, which the replay budget
/// bounds, so the channel is bounded too. PING, PONG and ACK go into [`Control`]'s slots,
/// which coalesce *before* anything is queued: a peer that sends PINGs and never reads
/// cannot make us queue an answer per PING behind a blocked socket.
struct Active {
    to_writer: mpsc::UnboundedSender<Arc<Record>>,
    control: Arc<Control>,
    /// Sequenced records sent to the writer and not yet taken by it (for `Inspect`).
    backlog: Arc<std::sync::atomic::AtomicUsize>,
    events: mpsc::Receiver<Result<(Record, Charge), DilationError>>,
    writer_failed: oneshot::Receiver<DilationError>,
    tasks: [JoinHandle<()>; 2],
    last_rx: Instant,
    next_ping: Instant,
}

impl Drop for Active {
    /// Aborting both tasks drops both halves of the socket, which closes it: the peer sees
    /// the connection end, exactly as if the network had dropped it.
    fn drop(&mut self) {
        self.tasks.iter().for_each(JoinHandle::abort);
    }
}

/// The unsequenced records waiting for the writer: at most one of each kind. A newer PING
/// or PONG replaces an unsent one (only the latest ping is outstanding; Python's leader
/// checks the PONG against it), and an ACK keeps the highest number, since an ACK retires
/// everything up to its number.
#[derive(Default)]
struct Control {
    slots: std::sync::Mutex<ControlSlots>,
    /// Woken when a slot is filled.
    wake: tokio::sync::Notify,
}

#[derive(Default)]
struct ControlSlots {
    ping: Option<[u8; 4]>,
    pong: Option<[u8; 4]>,
    ack: Option<u32>,
}

impl Control {
    fn update(&self, change: impl FnOnce(&mut ControlSlots)) {
        change(&mut self.lock());
        self.wake.notify_one();
    }

    /// Empties the slots, in the order they are written.
    fn take(&self) -> Vec<Record> {
        let mut slots = self.lock();
        let ping = slots.ping.take().map(Record::Ping);
        let pong = slots.pong.take().map(Record::Pong);
        let ack = slots.ack.take().map(|seqnum| Record::Ack { seqnum });
        [ping, pong, ack].into_iter().flatten().collect()
    }

    #[cfg(test)]
    fn pending(&self) -> usize {
        let slots = self.lock();
        [
            slots.ping.is_some(),
            slots.pong.is_some(),
            slots.ack.is_some(),
        ]
        .into_iter()
        .filter(|full| *full)
        .count()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ControlSlots> {
        self.slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// One subchannel's bookkeeping in the manager.
struct Entry {
    shared: Arc<Shared>,
    local_closed: bool,
    remote_closed: bool,
    /// False once the handle is dropped (inbound data is then discarded).
    handle_alive: bool,
}

/// What woke the main loop.
enum Event {
    Command(Option<Command>),
    Mailbox(Result<Incoming, crate::core::WormholeError>),
    Phase(PhaseEvent),
}

enum PhaseEvent {
    Candidate(L2Connection),
    /// A record and the receive-budget charge for the bytes it carries.
    Record(Record, Charge),
    Lost(DilationError),
    PingDue,
}

struct Manager {
    wormhole: Wormhole,
    config: DilationConfig,
    commands: mpsc::UnboundedReceiver<Command>,
    /// For creating handles without keeping the task alive ourselves.
    weak_commands: mpsc::WeakUnboundedSender<Command>,
    status: watch::Sender<DilationStatus>,
    window: Arc<Window>,
    /// Inbound bytes we hold for the peer (see `budget.rs`).
    budget: Arc<Budget>,
    my_side: String,
    version: String,
    key: [u8; 32],
    role: Option<Role>,
    phase: Phase,
    mailbox_alive: bool,
    outbound: Outbound,
    inbound: Inbound,
    subchannels: HashMap<u32, Entry>,
    listeners: HashMap<String, mpsc::UnboundedSender<Subchannel>>,
    /// The peer's opens waiting for a listener, each with the charge for its name.
    pending_opens: HashMap<String, VecDeque<(u32, Charge)>>,
    /// Subchannels whose inbound buffer is over its limit; while any is, we stop reading.
    full: HashSet<u32>,
    next_scid: u32,
}

/// How the main loop ends.
enum Outcome {
    /// `close()` was called (the reply goes out after the mailbox is closed).
    Stop(oneshot::Sender<Result<(), DilationError>>),
    /// Every handle is gone.
    Abandoned,
    Failed(DilationError),
}

impl Manager {
    async fn run(mut self) {
        let please = L1Message::Please {
            side: self.my_side.clone(),
            use_version: Some(self.version.clone()),
        };
        let outcome = match self.send_l1(&please).await {
            Ok(()) => self.main_loop().await,
            Err(err) => Outcome::Failed(err),
        };
        self.shutdown(outcome).await;
    }

    async fn main_loop(&mut self) -> Outcome {
        loop {
            let paused = !self.full.is_empty();
            let leader = self.role == Some(Role::Leader);
            let event = tokio::select! {
                command = self.commands.recv() => Event::Command(command),
                incoming = self.wormhole.receive_any(), if self.mailbox_alive => Event::Mailbox(incoming),
                event = phase_event(&mut self.phase, paused, leader) => Event::Phase(event),
            };
            let result = match event {
                Event::Command(None) => return Outcome::Abandoned,
                Event::Command(Some(Command::Stop { reply })) => return Outcome::Stop(reply),
                Event::Command(Some(command)) => self.on_command(command).await,
                Event::Mailbox(incoming) => self.on_mailbox(incoming).await,
                Event::Phase(event) => self.on_phase(event).await,
            };
            if let Err(err) = result {
                return Outcome::Failed(err);
            }
        }
    }

    // ---- L1: the mailbox ----

    async fn on_mailbox(
        &mut self,
        incoming: Result<Incoming, crate::core::WormholeError>,
    ) -> Result<(), DilationError> {
        match incoming {
            Ok(Incoming::Dilate(bytes)) => self.on_l1(L1Message::parse(&bytes)?).await,
            Ok(Incoming::App(_)) => Ok(()), // the application gave the wormhole to us
            Err(err) => {
                // The current connection can carry on without the mailbox; only setting up a
                // new one needs it, and require_mailbox fails then.
                self.mailbox_alive = false;
                match self.phase {
                    Phase::Connected(_) => Ok(()),
                    _ => Err(err.into()),
                }
            }
        }
    }

    async fn on_l1(&mut self, message: L1Message) -> Result<(), DilationError> {
        match (message, &mut self.phase) {
            (L1Message::Please { side, use_version }, Phase::Wanting) => {
                self.choose_role(&side, use_version)?;
                self.start_generation().await
            }
            (L1Message::Hints(hints), Phase::Connecting(connector)) => {
                connector.got_hints(&hints);
                Ok(())
            }
            (L1Message::Reconnect, Phase::Connected(_) | Phase::Connecting(_) | Phase::Lonely) => {
                self.phase = Phase::Lonely; // drops the connection or the race
                self.publish_connection(None);
                self.send_l1(&L1Message::Reconnecting).await?;
                self.start_generation().await
            }
            (L1Message::Reconnecting, Phase::Flushing) => self.start_generation().await,
            // Anything else is stale or out of turn (hints for an old generation, a
            // duplicate please, an unknown type): ignored, as upstream ignores it.
            _ => Ok(()),
        }
    }

    fn choose_role(
        &mut self,
        their_side: &str,
        use_version: Option<String>,
    ) -> Result<(), DilationError> {
        let role = match self.my_side.as_str().cmp(their_side) {
            std::cmp::Ordering::Greater => Role::Leader,
            std::cmp::Ordering::Less => Role::Follower,
            std::cmp::Ordering::Equal => {
                return Err(DilationError::Protocol(
                    "peer used our side (reflection?)".into(),
                ));
            }
        };
        // The leader's choice wins; a follower that cannot speak it must give up.
        if role == Role::Follower
            && let Some(version) = use_version
            && !DILATION_VERSIONS.contains(&version.as_str())
        {
            return Err(DilationError::Protocol(format!(
                "leader chose dilation version {version:?}, which we do not speak"
            )));
        }
        self.role = Some(role);
        // scid 0 is reserved; the leader allocates odd ids, the follower even ones.
        self.next_scid = if role == Role::Leader { 1 } else { 2 };
        self.status.send_modify(|s| s.role = Some(role));
        Ok(())
    }

    /// Starts a new connection generation: a fresh connector, and our hints for it.
    async fn start_generation(&mut self) -> Result<(), DilationError> {
        self.require_mailbox()?;
        let role = self
            .role
            .ok_or_else(|| DilationError::Protocol("no role yet".into()))?;
        let params = Params {
            role,
            key: self.key,
            side: self.my_side.clone(),
            timeout: self.config.handshake_timeout,
        };
        let settings = Settings {
            relays: self.config.relays.clone(),
            listen: self.config.listen,
            advertise_addresses: self.config.advertise_addresses.clone(),
            relay_delay: self.config.relay_delay,
            dialer: self.wormhole.dialer().clone(),
        };
        let (connector, hints) = Connector::start(params, settings)?;
        self.phase = Phase::Connecting(Box::new(connector));
        self.status.send_modify(|s| s.generation += 1);
        if !hints.is_empty() {
            self.send_l1(&L1Message::Hints(hints)).await?;
        }
        Ok(())
    }

    async fn send_l1(&mut self, message: &L1Message) -> Result<(), DilationError> {
        self.require_mailbox()?;
        self.wormhole.send_dilate(&message.encode()).await?;
        Ok(())
    }

    fn require_mailbox(&self) -> Result<(), DilationError> {
        if self.mailbox_alive {
            Ok(())
        } else {
            Err(DilationError::Stopped(
                "the mailbox connection is gone, so no new connection can be made".into(),
            ))
        }
    }

    // ---- L2/L3: the connection ----

    async fn on_phase(&mut self, event: PhaseEvent) -> Result<(), DilationError> {
        match event {
            PhaseEvent::Candidate(connection) => self.select(connection).await,
            PhaseEvent::Record(record, charge) => self.on_record(record, charge),
            PhaseEvent::Lost(err) if err.ends_dilation() => Err(err),
            PhaseEvent::Lost(err) => {
                self.status
                    .send_modify(|s| s.last_loss = Some(err.to_string()));
                self.connection_lost().await
            }
            PhaseEvent::PingDue => self.ping_due().await,
        }
    }

    /// A connection finished its handshake. The leader confirms it with its KCM (the
    /// follower only ever gets the one the leader chose); either way the race is over.
    async fn select(&mut self, mut connection: L2Connection) -> Result<(), DilationError> {
        if self.role == Some(Role::Leader) {
            let confirmed = async {
                connection.writer.send(&Record::Kcm).await?;
                connection.writer.flush().await
            };
            if confirmed.await.is_err() {
                return Ok(()); // it died at the last moment; keep racing
            }
        }
        let description = connection.description.clone();
        let active = Active::spawn(connection, Arc::clone(&self.budget));
        for record in self.outbound.unacked() {
            active.push(Arc::clone(record));
        }
        self.phase = Phase::Connected(Box::new(active));
        self.status.send_modify(|s| s.connections_made += 1);
        self.publish_connection(Some(description));
        Ok(())
    }

    async fn connection_lost(&mut self) -> Result<(), DilationError> {
        if !matches!(self.phase, Phase::Connected(_)) {
            return Ok(());
        }
        self.publish_connection(None);
        match self.role {
            Some(Role::Leader) => {
                self.phase = Phase::Flushing;
                self.send_l1(&L1Message::Reconnect).await
            }
            _ => {
                self.phase = Phase::Lonely;
                self.require_mailbox()
            }
        }
    }

    /// Leader keepalive: ping every interval; a connection silent for two intervals is
    /// dead (upstream's `TrafficTimer`, except that any record counts as traffic).
    async fn ping_due(&mut self) -> Result<(), DilationError> {
        let interval = self.config.ping_interval;
        let Phase::Connected(active) = &mut self.phase else {
            return Ok(());
        };
        if active.last_rx.elapsed() >= interval * 2 {
            self.status
                .send_modify(|s| s.last_loss = Some("no traffic for two ping intervals".into()));
            return self.connection_lost().await;
        }
        active.next_ping = Instant::now() + interval;
        let id = rand::random();
        active.control.update(|slots| slots.ping = Some(id));
        Ok(())
    }

    fn on_record(&mut self, record: Record, charge: Charge) -> Result<(), DilationError> {
        if let Phase::Connected(active) = &mut self.phase {
            active.last_rx = Instant::now();
            if let Some(seqnum) = record.seqnum() {
                // Always ACK, even a replay: the peer may have missed our first ACK.
                active.control.update(|slots| {
                    slots.ack = Some(slots.ack.map_or(seqnum, |held| held.max(seqnum)));
                });
                if !self.inbound.accept(seqnum) {
                    return Ok(());
                }
            }
            match &record {
                Record::Ping(id) => active.control.update(|slots| slots.pong = Some(*id)),
                Record::Ack { seqnum } => self.window.release(self.outbound.ack(*seqnum)),
                _ => {}
            }
        }
        match record {
            Record::Open {
                scid, subprotocol, ..
            } => self.remote_open(scid, subprotocol, charge)?,
            Record::Data { scid, data, .. } => self.remote_data(scid, data, charge),
            Record::Close { scid, .. } => self.remote_close(scid),
            _ => {} // PING/PONG/ACK handled above; a late KCM is ignored, as upstream does
        }
        Ok(())
    }

    fn publish_connection(&self, description: Option<String>) {
        self.status.send_modify(|s| s.connection = description);
    }

    // ---- L4/L5: subchannels ----

    async fn on_command(&mut self, command: Command) -> Result<(), DilationError> {
        match command {
            Command::Open { subprotocol, reply } => {
                let _ = reply.send(self.local_open(subprotocol));
            }
            Command::Listen { subprotocol, reply } => {
                let _ = reply.send(self.listen(subprotocol));
            }
            Command::Data { scid, data } => self.local_data(scid, data)?,
            Command::Close { scid } => self.local_close(scid)?,
            Command::Dropped { scid, send_close } => {
                if let Some(entry) = self.subchannels.get_mut(&scid) {
                    entry.handle_alive = false;
                    entry.shared.discard();
                }
                self.full.remove(&scid);
                if send_close {
                    self.local_close(scid)?;
                }
            }
            Command::Drained => self.full.retain(|scid| {
                self.subchannels
                    .get(scid)
                    .is_some_and(|e| e.shared.is_over_limit())
            }),
            // connection_lost replaces the phase, which drops (and so closes) the connection.
            Command::KillConnection => {
                self.status
                    .send_modify(|s| s.last_loss = Some("killed for a test".into()));
                self.connection_lost().await?;
            }
            Command::Stop { .. } => unreachable!("handled by the main loop"),
            #[cfg(test)]
            Command::Inspect { reply } => {
                let writer_backlog = match &self.phase {
                    Phase::Connected(active) => {
                        active.backlog.load(std::sync::atomic::Ordering::SeqCst)
                            + active.control.pending()
                    }
                    _ => 0,
                };
                let _ = reply.send(Inspection {
                    writer_backlog,
                    replay_records: self.outbound.unacked().count(),
                });
            }
        }
        Ok(())
    }

    fn handle(&self, scid: u32, subprotocol: String, shared: Arc<Shared>) -> Option<Subchannel> {
        let commands = self.weak_commands.upgrade()?;
        Some(Subchannel::new(
            scid,
            subprotocol,
            shared,
            Arc::clone(&self.window),
            commands,
        ))
    }

    fn local_open(&mut self, subprotocol: String) -> Result<Subchannel, DilationError> {
        if self.subchannels.len() >= MAX_SUBCHANNELS {
            return Err(DilationError::Protocol("too many open subchannels".into()));
        }
        // Refused here rather than in queue(), which would end dilation: the application
        // can try again once the peer has acknowledged what is outstanding.
        let cost = replay_cost(&Record::Open {
            seqnum: 0,
            scid: 0,
            subprotocol: subprotocol.clone(),
        });
        if !self.window.has_control_room(cost) {
            return Err(DilationError::Protocol(
                "too many records are waiting for the peer's acknowledgement; try again later"
                    .into(),
            ));
        }
        let scid = self.next_scid;
        self.next_scid = scid
            .checked_add(2)
            .ok_or_else(|| DilationError::Protocol("subchannel ids exhausted".into()))?;
        let shared = Shared::new(self.config.receive_buffer);
        let handle = self
            .handle(scid, subprotocol.clone(), Arc::clone(&shared))
            .ok_or_else(|| DilationError::Stopped("closing".into()))?;
        self.queue(|seqnum| Record::Open {
            seqnum,
            scid,
            subprotocol,
        })?;
        self.subchannels.insert(scid, Entry::new(shared));
        Ok(handle)
    }

    fn listen(&mut self, subprotocol: String) -> Result<SubchannelListener, DilationError> {
        if self
            .listeners
            .get(&subprotocol)
            .is_some_and(|tx| !tx.is_closed())
        {
            return Err(DilationError::AlreadyListening(subprotocol));
        }
        let keepalive = self
            .weak_commands
            .upgrade()
            .ok_or_else(|| DilationError::Stopped("closing".into()))?;
        let (tx, rx) = mpsc::unbounded_channel();
        self.listeners.insert(subprotocol.clone(), tx);
        for (scid, _name_charge) in self.pending_opens.remove(&subprotocol).unwrap_or_default() {
            self.deliver(scid, subprotocol.clone());
        }
        Ok(SubchannelListener::new(subprotocol, rx, keepalive))
    }

    fn local_data(&mut self, scid: u32, data: Vec<u8>) -> Result<(), DilationError> {
        let writable = self.subchannels.get(&scid).is_some_and(|e| !e.local_closed);
        if !writable {
            self.window.release(data_cost(data.len()));
            return Ok(());
        }
        self.queue(|seqnum| Record::Data { seqnum, scid, data })
    }

    fn local_close(&mut self, scid: u32) -> Result<(), DilationError> {
        let Some(entry) = self.subchannels.get_mut(&scid) else {
            return Ok(());
        };
        if entry.local_closed {
            return Ok(());
        }
        entry.local_closed = true;
        if entry.remote_closed {
            self.subchannels.remove(&scid);
        }
        self.queue(|seqnum| Record::Close { seqnum, scid })
    }

    /// Queues a sequenced record for reliable delivery and sends it now if connected. An
    /// OPEN or CLOSE is charged to the replay budget here (a DATA payload was reserved by
    /// its writer); running out of headroom means the peer has stopped acknowledging, and
    /// is fatal (finding r2#2).
    fn queue(&mut self, make: impl FnOnce(u32) -> Record) -> Result<(), DilationError> {
        let record = self.outbound.push(make)?;
        let is_data = matches!(*record, Record::Data { .. });
        if !is_data && !self.window.charge_control(replay_cost(&record)) {
            return Err(DilationError::Protocol(
                "the peer is not acknowledging our records (replay budget spent)".into(),
            ));
        }
        if let Phase::Connected(active) = &self.phase {
            active.push(record);
        }
        Ok(())
    }

    fn remote_open(
        &mut self,
        scid: u32,
        subprotocol: String,
        name_charge: Charge,
    ) -> Result<(), DilationError> {
        if self.subchannels.contains_key(&scid) || self.subchannels.len() >= MAX_SUBCHANNELS {
            return Ok(()); // a duplicate OPEN is ignored, as upstream ignores it
        }
        self.subchannels
            .insert(scid, Entry::new(Shared::new(self.config.receive_buffer)));
        if subprotocol.len() > MAX_SUBPROTOCOL_LEN {
            return self.refuse(scid); // not a name anyone listens for; never kept waiting
        }
        let listening = self
            .listeners
            .get(&subprotocol)
            .is_some_and(|tx| !tx.is_closed());
        if listening {
            self.deliver(scid, subprotocol);
            return Ok(());
        }
        let pending: usize = self.pending_opens.values().map(VecDeque::len).sum();
        if pending >= MAX_PENDING_OPENS {
            return self.refuse(scid);
        }
        self.pending_opens
            .entry(subprotocol)
            .or_default()
            .push_back((scid, name_charge));
        Ok(())
    }

    /// Refuses the peer's subchannel `scid`: CLOSE right back, and no consumer for its
    /// data. CLOSE is only a half-close, so the peer may keep sending DATA (some is often
    /// already in flight); with no handle that could ever drain it, buffering it would
    /// fill the buffer and pause every other subchannel for good (finding r2#3). Python's
    /// `inbound.py` drops a refused entry the same way. The entry stays only so the
    /// closing handshake can finish.
    fn refuse(&mut self, scid: u32) -> Result<(), DilationError> {
        if let Some(entry) = self.subchannels.get_mut(&scid) {
            entry.handle_alive = false;
            entry.shared.discard();
        }
        self.full.remove(&scid);
        self.local_close(scid)
    }

    /// Hands an inbound subchannel to its listener (whose existence the caller checked).
    fn deliver(&mut self, scid: u32, subprotocol: String) {
        let Some(shared) = self.subchannels.get(&scid).map(|e| Arc::clone(&e.shared)) else {
            return;
        };
        let Some(handle) = self.handle(scid, subprotocol.clone(), shared) else {
            return;
        };
        if let Some(tx) = self.listeners.get(&subprotocol)
            && let Err(returned) = tx.send(handle)
        {
            // The listener went away between the check and now: drop the handle, which
            // closes the subchannel.
            drop(returned);
        }
    }

    fn remote_data(&mut self, scid: u32, data: Vec<u8>, charge: Charge) {
        let Some(entry) = self.subchannels.get(&scid) else {
            return; // DATA for a subchannel we do not have is discarded, as upstream does
        };
        if !entry.handle_alive || entry.remote_closed {
            return;
        }
        if entry.shared.push(data, charge) {
            self.full.insert(scid);
        }
    }

    fn remote_close(&mut self, scid: u32) {
        let Some(entry) = self.subchannels.get_mut(&scid) else {
            return;
        };
        entry.remote_closed = true;
        entry.shared.remote_close();
        if entry.local_closed {
            self.subchannels.remove(&scid);
        }
    }

    // ---- shutdown ----

    async fn shutdown(mut self, outcome: Outcome) {
        let (reason, mood, reply, result) = match outcome {
            Outcome::Stop(reply) => (
                "dilation was closed".to_owned(),
                Mood::Happy,
                Some(reply),
                Ok(()),
            ),
            Outcome::Abandoned => ("dilation was closed".to_owned(), Mood::Happy, None, Ok(())),
            Outcome::Failed(err) => (err.to_string(), Mood::Errory, None, Err(err)),
        };
        self.phase = Phase::Lonely; // drops any connection and connector
        self.window.close();
        for entry in self.subchannels.values() {
            entry.shared.fail(&reason);
        }
        self.listeners.clear();
        self.status.send_modify(|s| {
            s.connection = None;
            s.stopped = Some(reason);
        });
        let closed = if self.mailbox_alive {
            self.wormhole.close(mood).await.map_err(DilationError::from)
        } else {
            Ok(())
        };
        if let Some(reply) = reply {
            let _ = reply.send(result.and(closed));
        }
    }
}

impl Entry {
    fn new(shared: Arc<Shared>) -> Entry {
        Entry {
            shared,
            local_closed: false,
            remote_closed: false,
            handle_alive: true,
        }
    }
}

/// The next event from the current phase: a finished handshake while connecting; a record,
/// a loss or a keepalive deadline while connected (records only while `!paused`); nothing
/// otherwise. Cancel-safe.
async fn phase_event(phase: &mut Phase, paused: bool, leader: bool) -> PhaseEvent {
    match phase {
        Phase::Connecting(connector) => PhaseEvent::Candidate(connector.next_candidate().await),
        Phase::Connected(active) => tokio::select! {
            event = active.events.recv(), if !paused => match event {
                Some(Ok((record, charge))) => PhaseEvent::Record(record, charge),
                Some(Err(err)) => PhaseEvent::Lost(err),
                None => PhaseEvent::Lost(DilationError::Io("connection reader ended".into())),
            },
            failed = &mut active.writer_failed => PhaseEvent::Lost(
                failed.unwrap_or_else(|_| DilationError::Io("connection writer ended".into())),
            ),
            () = sleep_until(active.next_ping), if leader => PhaseEvent::PingDue,
        },
        _ => std::future::pending().await,
    }
}

impl Active {
    /// Starts the reader and writer tasks for a selected connection. The leader's first
    /// ping goes out at once, as upstream's does.
    fn spawn(connection: L2Connection, budget: Arc<Budget>) -> Active {
        let L2Connection { reader, writer, .. } = connection;
        let (events_tx, events) = mpsc::channel(RECORD_QUEUE);
        let (to_writer, writer_rx) = mpsc::unbounded_channel();
        let control = Arc::new(Control::default());
        let backlog = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (failed_tx, writer_failed) = oneshot::channel();
        let now = Instant::now();
        Active {
            to_writer,
            control: Arc::clone(&control),
            backlog: Arc::clone(&backlog),
            events,
            writer_failed,
            tasks: [
                tokio::spawn(read_records(reader, events_tx, budget)),
                tokio::spawn(write_records(
                    writer, writer_rx, control, failed_tx, backlog,
                )),
            ],
            last_rx: now,
            next_ping: now,
        }
    }

    /// Hands a sequenced record to the writer.
    fn push(&self, record: Arc<Record>) {
        if self.to_writer.send(record).is_ok() {
            self.backlog
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Reader task: decrypted records (with their budget charges) to the manager, then the
/// error that ended the connection. Waits for budget room before reading each frame.
async fn read_records(
    mut reader: RecordReader,
    events: mpsc::Sender<Result<(Record, Charge), DilationError>>,
    budget: Arc<Budget>,
) {
    loop {
        let next = reader.next_charged(&budget).await;
        let failed = next.is_err();
        if events.send(next).await.is_err() || failed {
            return;
        }
    }
}

/// Writer task: whatever is in the control slots, then up to a batch of sequenced records
/// in order, then a flush; repeated whenever either input has something.
async fn write_records(
    mut writer: RecordWriter,
    mut sequenced: mpsc::UnboundedReceiver<Arc<Record>>,
    control: Arc<Control>,
    failed: oneshot::Sender<DilationError>,
    backlog: Arc<std::sync::atomic::AtomicUsize>,
) {
    let mut batch = Vec::with_capacity(WRITE_BATCH);
    loop {
        // Both branches are cancel-safe: a stored Notify permit survives, and recv_many
        // takes nothing unless it returns.
        tokio::select! {
            biased;
            () = control.wake.notified() => {}
            taken = sequenced.recv_many(&mut batch, WRITE_BATCH) => {
                if taken == 0 {
                    return;
                }
                backlog.fetch_sub(taken, std::sync::atomic::Ordering::SeqCst);
            }
        }
        if let Err(err) = write_batch(&mut writer, control.take(), batch.drain(..)).await {
            let _ = failed.send(err);
            return;
        }
    }
}

async fn write_batch(
    writer: &mut RecordWriter,
    control: Vec<Record>,
    sequenced: impl Iterator<Item = Arc<Record>>,
) -> Result<(), DilationError> {
    for record in &control {
        writer.send(record).await?;
    }
    for record in sequenced {
        writer.send(&record).await?;
    }
    writer.flush().await
}
