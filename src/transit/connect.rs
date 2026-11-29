//! [`Transit`]: listen, advertise hints, then race every way of reaching the peer and keep
//! the first connection that completes the handshake.
//!
//! The race mirrors upstream `transit.Common._connect`:
//!
//! - inbound connections to our listener and outbound connections to every peer direct hint
//!   start immediately;
//! - relay connections start after a head start (2 s by default) if there was at least one
//!   direct hint to try, otherwise at once; each lower relay priority tier waits a further
//!   head start;
//! - the **sender** writes `go\n` on the first connection to finish the handshake; the
//!   **receiver** takes the first connection on which `go\n` arrives;
//! - everything else is dropped (closed), and the whole race gives up after a timeout.
//!
//! With a Tor dialer there is no listener (interfaces are not even looked at), our message
//! holds only relays, and the peer's direct and Tor hints are tried only where the dialer
//! permits them (public addresses).
//!
//! Every candidate runs in a task owned by a `JoinSet` that lives only as long as
//! [`Transit::connect`], so returning (success, failure or the caller dropping the future)
//! aborts all of them: nothing outlives the race.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinError, JoinSet};
use tokio::time::{Instant, sleep, sleep_until, timeout};

use super::handshake::{GO, Handshakes, negotiate};
use super::hints::{DirectHint, Hint, RelayHint, TransitMessage, local_addresses};
use crate::net::{Dialer, Stream, Trust};

use super::{
    ConnectionPath, PathKind, RecordPipe, TransitConfig, TransitError, TransitKey, TransitRole,
};

/// At most this many peer direct hints are dialled: a peer must not be able to make us open
/// thousands of sockets. Real clients send one per interface.
const MAX_DIRECT_ATTEMPTS: usize = 32;
/// At most this many distinct relay addresses are dialled.
const MAX_RELAY_ATTEMPTS: usize = 8;
/// At most this many failure reasons are kept for the final error message.
const MAX_REPORTED_FAILURES: usize = 8;
/// Pause after a failed `accept` (e.g. out of file descriptors) so the loop cannot spin.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
/// Listen backlog: enough for every peer hint plus the relay connecting at once.
const LISTEN_BACKLOG: i32 = 64;
/// At most this many inbound connections negotiate at once (finding 3). Anyone who can reach
/// the listener can connect, code or no code, and a silent connection would otherwise hold a
/// task and a socket for the whole handshake timeout. Excess connections are closed on
/// accept; outbound attempts are not affected, so a flood cannot stop us reaching the peer.
/// A real peer opens one inbound connection per hint of ours (a handful).
const MAX_INBOUND_HANDSHAKES: usize = 16;

/// One transit attempt for one role: create it (which starts listening), send
/// [`message`](Transit::message) to the peer, then [`connect`](Transit::connect) with the
/// peer's message to get a [`RecordPipe`].
#[derive(Debug)]
pub struct Transit {
    role: TransitRole,
    /// 8 random bytes as hex; tells the relay our two connections apart from the peer's.
    side: String,
    config: TransitConfig,
    listeners: Option<Listeners>,
    our_direct_hints: Vec<DirectHint>,
}

impl Transit {
    /// Prepares a transit for `role`. Unless direct connections are disabled, or we connect
    /// through Tor, this binds ephemeral listening ports (IPv4, plus IPv6 where the host has it), so the hints in
    /// [`message`](Self::message) are valid from now on. Connections that arrive before
    /// [`connect`](Self::connect) wait in the kernel's backlog.
    pub async fn new(role: TransitRole, config: TransitConfig) -> Result<Transit, TransitError> {
        let side = hex::encode(rand::random::<[u8; 8]>());
        let listen = config.allow_direct && !config.dialer.is_tor();
        let (listeners, our_direct_hints) = if listen {
            let listeners = Listeners::bind(0)?;
            let addresses = config
                .advertise_addresses
                .clone()
                .unwrap_or_else(|| local_addresses(listeners.v6_port.is_some()));
            let hints = addresses
                .into_iter()
                .filter_map(|ip| {
                    listeners
                        .port_for(ip)
                        .map(|port| DirectHint::new(ip.to_string(), port))
                })
                .collect();
            (Some(listeners), hints)
        } else {
            (None, Vec::new())
        };
        Ok(Transit {
            role,
            side,
            config,
            listeners,
            our_direct_hints,
        })
    }

    /// Our `"transit"` message for the peer: our direct hints (if direct is allowed) and our
    /// relays (if relaying is allowed).
    pub fn message(&self) -> TransitMessage {
        let mut hints: Vec<Hint> = self
            .our_direct_hints
            .iter()
            .cloned()
            .map(Hint::Direct)
            .collect();
        if self.config.allow_relay {
            hints.extend(self.config.relays.iter().cloned().map(Hint::Relay));
        }
        TransitMessage {
            abilities: TransitMessage::our_abilities(),
            hints,
        }
    }

    /// The IPv4 port we listen on, if we listen. Mostly for tests and diagnostics.
    pub fn listening_port(&self) -> Option<u16> {
        self.listeners.as_ref().map(|l| l.v4_port)
    }

    /// Races every way of reaching the peer and returns the winning connection as a
    /// [`RecordPipe`] (see the module docs for the rules). Fails with
    /// [`TransitError::NoConnection`] once every attempt has failed and there is no listener
    /// left to wait on, or [`TransitError::Timeout`] after `config.connect_timeout`.
    pub async fn connect(
        self,
        key: &TransitKey,
        peer: &TransitMessage,
    ) -> Result<RecordPipe, TransitError> {
        let attempts = plan_attempts(&self.config, peer);
        if attempts.is_empty() && self.listeners.is_none() {
            return Err(TransitError::NoConnection(
                "no usable hints and not listening (direct and relay both unavailable)".into(),
            ));
        }
        let mut race = Race::new(
            Handshakes::new(key, self.role, &self.side),
            self.config.handshake_timeout,
            self.config.dialer.clone(),
        );
        for attempt in attempts {
            race.spawn_outbound(attempt);
        }
        let deadline = Instant::now() + self.config.connect_timeout;
        loop {
            tokio::select! {
                joined = race.tasks.join_next(), if !race.tasks.is_empty() => {
                    if let Some(candidate) = race.take_candidate(joined) {
                        match self.finish(candidate, key).await {
                            Ok(pipe) => return Ok(pipe),
                            Err(error) => race.record_failure(error.to_string()),
                        }
                    }
                    if race.tasks.is_empty() && self.listeners.is_none() {
                        return Err(TransitError::NoConnection(race.summary()));
                    }
                }
                accepted = accept(self.listeners.as_ref()), if self.listeners.is_some() => match accepted {
                    Ok((stream, remote)) => race.spawn_inbound(stream, remote),
                    Err(error) => {
                        race.record_failure(format!("accepting a connection: {error}"));
                        sleep(ACCEPT_ERROR_BACKOFF).await;
                    }
                },
                () = sleep_until(deadline) => {
                    return Err(TransitError::Timeout { seconds: self.config.connect_timeout.as_secs(), detail: race.summary() });
                }
            }
        }
    }

    /// Turns a negotiated candidate into the pipe. The sender commits to it with `go\n`; the
    /// receiver has already seen `go\n` on it.
    async fn finish(
        &self,
        candidate: Candidate,
        key: &TransitKey,
    ) -> Result<RecordPipe, TransitError> {
        let Candidate { mut stream, path } = candidate;
        if self.role == TransitRole::Sender {
            stream
                .write_all(GO)
                .await
                .map_err(|e| TransitError::io(format!("sending go on {path}"), e))?;
        }
        // Small records (the final ack) should not wait for Nagle; big ones fill segments anyway.
        stream.set_nodelay();
        let (read, write) = stream.into_split();
        Ok(RecordPipe::new(read, write, self.role, key, path))
    }
}

// ---- Listening ----

/// Our listening sockets: always IPv4, plus an IPv6-only socket when the host has IPv6.
///
/// Deliberately **not** one dual-stack `[::]` socket. When the kernel picks an ephemeral port
/// for a dual-stack socket it only checks IPv6 bindings, so on macOS it hands out ports that
/// another process holds on an IPv4 address such as `127.0.0.1` (measured: 398 of 20000
/// binds landed on one of 400 ports held on 127.0.0.1; IPv4 `0.0.0.0:0` binds: 0). IPv4
/// connections to that port then reach the other process, and our hint points at a
/// stranger. This was the intermittent 30 s interop failure: Python dialled our
/// `127.0.0.1:P` hint and got `HTTP/1.1 400 Bad Request` from a local web server. A real
/// IPv4 socket gets the kernel's full IPv4 conflict check.
/// Our listening sockets. `pub(crate)` so the dilation connector can reuse them.
#[derive(Debug)]
pub(crate) struct Listeners {
    v4: TcpListener,
    v4_port: u16,
    v6: Option<TcpListener>,
    v6_port: Option<u16>,
}

impl Listeners {
    /// Binds the IPv4 listener on `port` (0 = ephemeral; tests pass a fixed port) and, best
    /// effort, an IPv6-only listener on an ephemeral port of its own (its port need not match:
    /// each hint carries its port).
    pub(crate) fn bind(port: u16) -> Result<Listeners, TransitError> {
        let open = |e| TransitError::io("opening a listening socket", e);
        let v4 = bind_socket(
            Domain::IPV4,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
        )
        .map_err(open)?;
        let v4_port = v4.local_addr().map_err(open)?.port();
        let v6 = bind_socket(Domain::IPV6, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))).ok();
        let v6_port = v6
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.port());
        Ok(Listeners {
            v4,
            v4_port,
            v6,
            v6_port,
        })
    }

    /// Whether the IPv6 listener exists (the host has IPv6).
    pub(crate) fn has_ipv6(&self) -> bool {
        self.v6_port.is_some()
    }

    /// The port a hint for `ip` should carry, or `None` if we cannot accept that family.
    pub(crate) fn port_for(&self, ip: IpAddr) -> Option<u16> {
        match ip {
            IpAddr::V4(_) => Some(self.v4_port),
            IpAddr::V6(_) => self.v6_port,
        }
    }

    /// Accepts from whichever listener has a connection first.
    pub(crate) async fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        match &self.v6 {
            Some(v6) => tokio::select! {
                accepted = self.v4.accept() => accepted,
                accepted = v6.accept() => accepted,
            },
            None => self.v4.accept().await,
        }
    }
}

/// Binds a listening socket. IPv6 sockets are IPv6-only (see [`Listeners`] for why). No
/// `SO_REUSEADDR`: we never want to share a port.
fn bind_socket(domain: Domain, address: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if domain == Domain::IPV6 {
        socket.set_only_v6(true)?;
    }
    socket.bind(&address.into())?;
    socket.listen(LISTEN_BACKLOG)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

/// Accepts from `listeners`; never resolves without any (its select branch is disabled then).
async fn accept(listeners: Option<&Listeners>) -> std::io::Result<(TcpStream, SocketAddr)> {
    match listeners {
        Some(listeners) => listeners.accept().await,
        None => std::future::pending().await,
    }
}

// ---- Planning ----

/// One outbound connection to try.
#[derive(Debug, Clone, PartialEq)]
struct Attempt {
    target: DirectHint,
    via_relay: bool,
    /// The target came in a `tor-tcp-v1` hint (shown as `tor:` rather than `tcp:`).
    tor_hint: bool,
    /// Who chose the target; our own relays are [`Trust::Configured`].
    trust: Trust,
    delay: Duration,
}

/// Decides which outbound connections to make and when (upstream `_connect`): all peer
/// direct hints at once; relays (ours plus the peer's, de-duplicated) in priority tiers,
/// highest first, each tier one `relay_delay` after the previous, the first tier delayed only
/// if there was a direct hint to give a head start to. Tor hints count as direct hints with
/// a Tor dialer and are skipped otherwise. Targets the dialer does not permit are left out
/// before anything is counted, so they neither delay the relays nor use up the limits.
fn plan_attempts(config: &TransitConfig, peer: &TransitMessage) -> Vec<Attempt> {
    let mut attempts = Vec::new();
    if config.allow_direct {
        let dialer = &config.dialer;
        let usable = peer.hints.iter().filter_map(|hint| match hint {
            Hint::Direct(target) => Some((target.clone(), false)),
            Hint::Tor(target) if dialer.is_tor() => Some((target.clone(), true)),
            _ => None,
        });
        let permitted = usable.filter(|(target, _)| dialer.permits(&target.hostname, Trust::Peer));
        for (target, tor_hint) in dedup(permitted, MAX_DIRECT_ATTEMPTS) {
            attempts.push(Attempt {
                target,
                via_relay: false,
                tor_hint,
                trust: Trust::Peer,
                delay: Duration::ZERO,
            });
        }
    }
    if !config.allow_relay {
        return attempts;
    }
    let routes =
        |relay: &RelayHint, trust| relay.hints.clone().into_iter().map(move |h| (h, trust));
    // Ours come first, so a relay both sides name keeps our trust in it.
    let ours = config
        .relays
        .iter()
        .flat_map(|relay| routes(relay, Trust::Configured));
    let theirs = peer
        .relay_hints()
        .flat_map(|relay| routes(relay, Trust::Peer));
    let permitted = ours
        .chain(theirs)
        .filter(|(target, trust)| config.dialer.permits(&target.hostname, *trust));
    let mut relays = dedup(permitted, MAX_RELAY_ATTEMPTS);
    relays.sort_by(|(a, _), (b, _)| b.priority.total_cmp(&a.priority));
    let mut delay = if attempts.is_empty() {
        Duration::ZERO
    } else {
        config.relay_delay
    };
    let mut tier_priority = relays.first().map(|(relay, _)| relay.priority);
    for (target, trust) in relays {
        if Some(target.priority) != tier_priority {
            tier_priority = Some(target.priority);
            delay += config.relay_delay;
        }
        attempts.push(Attempt {
            target,
            via_relay: true,
            tor_hint: false,
            trust,
            delay,
        });
    }
    attempts
}

/// Keeps the first occurrence of each host:port (and whatever goes with it), up to `limit`
/// entries.
fn dedup<T>(hints: impl Iterator<Item = (DirectHint, T)>, limit: usize) -> Vec<(DirectHint, T)> {
    let mut kept: Vec<(DirectHint, T)> = Vec::new();
    for (hint, extra) in hints {
        if kept.len() == limit {
            break;
        }
        if !kept
            .iter()
            .any(|(k, _)| k.hostname == hint.hostname && k.port == hint.port)
        {
            kept.push((hint, extra));
        }
    }
    kept
}

// ---- The race ----

/// A connection that has completed negotiation (and, for the receiver, seen `go`).
struct Candidate {
    stream: Stream,
    path: ConnectionPath,
}

/// What a candidate task ends with: a negotiated connection, or its description and error.
type AttemptResult = Result<Candidate, (String, TransitError)>;

/// The candidate tasks plus what we learned from the ones that failed.
struct Race {
    tasks: JoinSet<AttemptResult>,
    handshakes: Arc<Handshakes>,
    handshake_timeout: Duration,
    dialer: Dialer,
    failures: Vec<String>,
    failure_count: usize,
    /// Inbound negotiations currently running, against [`MAX_INBOUND_HANDSHAKES`].
    inbound_active: Arc<AtomicUsize>,
}

/// Holds one inbound slot for as long as its task lives; dropping it (task finished or
/// aborted with the race) gives the slot back.
struct InboundSlot(Arc<AtomicUsize>);

impl Drop for InboundSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Race {
    fn new(handshakes: Handshakes, handshake_timeout: Duration, dialer: Dialer) -> Self {
        Race {
            tasks: JoinSet::new(),
            handshakes: Arc::new(handshakes),
            handshake_timeout,
            dialer,
            failures: Vec::new(),
            failure_count: 0,
            inbound_active: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Starts an outbound attempt: wait out its delay, connect, negotiate.
    fn spawn_outbound(&mut self, attempt: Attempt) {
        let handshakes = Arc::clone(&self.handshakes);
        let limit = self.handshake_timeout;
        let dialer = self.dialer.clone();
        let via_tor = dialer.is_tor();
        let description = describe(&attempt, via_tor);
        self.tasks.spawn(async move {
            sleep(attempt.delay).await;
            let fail = |e| (description.clone(), e);
            let DirectHint { hostname, port, .. } = &attempt.target;
            let dial = dialer.connect(hostname, *port, attempt.trust);
            let mut stream = match timeout(limit, dial).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => return Err(fail(TransitError::io("connecting", e))),
                Err(_) => return Err(fail(TransitError::Handshake("timed out connecting".into()))),
            };
            negotiate_within(limit, &mut stream, &handshakes, attempt.via_relay)
                .await
                .map_err(fail)?;
            let kind = if attempt.via_relay {
                PathKind::Relay
            } else {
                PathKind::Direct
            };
            let path = ConnectionPath {
                kind,
                via_tor,
                remote: stream.peer_addr().filter(|_| !via_tor),
                inbound: false,
                description: description.clone(),
            };
            Ok(Candidate { stream, path })
        });
    }

    /// Negotiates on a connection our listener accepted, unless [`MAX_INBOUND_HANDSHAKES`]
    /// are already running: then the connection is dropped (closed) immediately.
    fn spawn_inbound(&mut self, stream: TcpStream, remote: SocketAddr) {
        if self.inbound_active.load(Ordering::SeqCst) >= MAX_INBOUND_HANDSHAKES {
            drop(stream);
            return;
        }
        self.inbound_active.fetch_add(1, Ordering::SeqCst);
        let slot = InboundSlot(Arc::clone(&self.inbound_active));
        let handshakes = Arc::clone(&self.handshakes);
        let limit = self.handshake_timeout;
        // Normalise any IPv4-mapped form (::ffff:a.b.c.d) to a.b.c.d for display.
        let remote = SocketAddr::new(remote.ip().to_canonical(), remote.port());
        let description = match remote.ip() {
            IpAddr::V6(ip) => format!("<-[{ip}]:{}", remote.port()),
            IpAddr::V4(ip) => format!("<-{ip}:{}", remote.port()),
        };
        self.tasks.spawn(async move {
            let _slot = slot;
            let mut stream = Stream::Tcp(stream);
            negotiate_within(limit, &mut stream, &handshakes, false)
                .await
                .map_err(|e| (description.clone(), e))?;
            let path = ConnectionPath {
                kind: PathKind::Direct,
                via_tor: false,
                remote: Some(remote),
                inbound: true,
                description,
            };
            Ok(Candidate { stream, path })
        });
    }

    /// Unpacks a finished task: the candidate if it succeeded, otherwise records why not.
    fn take_candidate(
        &mut self,
        joined: Option<Result<AttemptResult, JoinError>>,
    ) -> Option<Candidate> {
        match joined? {
            Ok(Ok(candidate)) => Some(candidate),
            Ok(Err((description, error))) => {
                self.record_failure(format!("{description}: {error}"));
                None
            }
            Err(join_error) => {
                self.record_failure(format!("connection task failed: {join_error}"));
                None
            }
        }
    }

    fn record_failure(&mut self, reason: String) {
        self.failure_count += 1;
        if self.failures.len() < MAX_REPORTED_FAILURES {
            self.failures.push(reason);
        }
    }

    /// One line describing what was tried, for the final error.
    fn summary(&self) -> String {
        if self.failures.is_empty() {
            return "no connection attempt completed".into();
        }
        let more = self.failure_count - self.failures.len();
        let tail = if more > 0 {
            format!("; and {more} more")
        } else {
            String::new()
        };
        format!(
            "{} failed: {}{tail}",
            self.failure_count,
            self.failures.join("; ")
        )
    }
}

/// Upstream's `describe_hint_obj`: `->tcp:h:p` or `->relay:tcp:h:p`, with `tor` in front over
/// Tor and `tor:` in place of `tcp:` for a Tor hint.
fn describe(attempt: &Attempt, via_tor: bool) -> String {
    let tor = if via_tor { "tor" } else { "" };
    let relay = if attempt.via_relay { "relay:" } else { "" };
    let mut target = attempt.target.to_string();
    if attempt.tor_hint {
        target = target.replacen("tcp:", "tor:", 1);
    }
    format!("{tor}->{relay}{target}")
}

/// [`negotiate`] bounded by `limit`, so a peer that connects and then says nothing (or
/// trickles bytes) is dropped.
async fn negotiate_within(
    limit: Duration,
    stream: &mut Stream,
    handshakes: &Handshakes,
    via_relay: bool,
) -> Result<(), TransitError> {
    match timeout(limit, negotiate(stream, handshakes, via_relay)).await {
        Ok(result) => result,
        Err(_) => Err(TransitError::Handshake(format!(
            "no handshake within {}s",
            limit.as_secs_f32()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay(host: &str, port: u16, priority: f64) -> RelayHint {
        RelayHint {
            hints: vec![DirectHint {
                hostname: host.into(),
                port,
                priority,
            }],
        }
    }

    fn config(relays: Vec<RelayHint>) -> TransitConfig {
        TransitConfig {
            relays,
            ..TransitConfig::default()
        }
    }

    #[test]
    fn relays_start_at_once_without_direct_hints() {
        let peer = TransitMessage {
            abilities: vec![],
            hints: vec![],
        };
        let plan = plan_attempts(&config(vec![relay("r", 1, 0.0)]), &peer);
        assert_eq!(
            plan,
            vec![Attempt {
                target: DirectHint::new("r", 1),
                via_relay: true,
                tor_hint: false,
                trust: Trust::Configured,
                delay: Duration::ZERO
            }]
        );
    }

    #[test]
    fn relays_get_a_head_start_and_tiers() {
        let peer = TransitMessage {
            abilities: vec![],
            hints: vec![
                Hint::Direct(DirectHint::new("10.0.0.1", 5)),
                Hint::Direct(DirectHint::new("10.0.0.1", 5)), // duplicate: dialled once
                Hint::Relay(relay("low", 2, -1.0)),
                Hint::Relay(relay("ours", 1, 0.0)), // same as ours: dialled once
                Hint::Tor(DirectHint::new("x.onion", 80)),
            ],
        };
        let plan = plan_attempts(
            &config(vec![relay("ours", 1, 0.0), relay("high", 3, 5.0)]),
            &peer,
        );
        let summary: Vec<(&str, bool, u64)> = plan
            .iter()
            .map(|a| (a.target.hostname.as_str(), a.via_relay, a.delay.as_secs()))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("10.0.0.1", false, 0),
                ("high", true, 2),
                ("ours", true, 4),
                ("low", true, 6)
            ]
        );
    }

    #[test]
    fn switches_disable_their_paths() {
        let peer = TransitMessage {
            abilities: vec![],
            hints: vec![
                Hint::Direct(DirectHint::new("10.0.0.1", 5)),
                Hint::Relay(relay("r", 1, 0.0)),
            ],
        };
        let relay_only = TransitConfig {
            allow_direct: false,
            ..config(vec![])
        };
        assert!(
            plan_attempts(&relay_only, &peer)
                .iter()
                .all(|a| a.via_relay && a.delay == Duration::ZERO)
        );
        let direct_only = TransitConfig {
            allow_relay: false,
            ..config(vec![relay("ours", 1, 0.0)])
        };
        assert!(
            plan_attempts(&direct_only, &peer)
                .iter()
                .all(|a| !a.via_relay)
        );
    }

    #[test]
    fn peer_cannot_make_us_dial_unboundedly() {
        let hints = (0..1000)
            .map(|i| Hint::Direct(DirectHint::new(format!("10.0.{}.{}", i / 250, i % 250), 1)))
            .collect();
        let peer = TransitMessage {
            abilities: vec![],
            hints,
        };
        assert_eq!(
            plan_attempts(&config(vec![]), &peer).len(),
            MAX_DIRECT_ATTEMPTS
        );
    }

    #[tokio::test]
    async fn message_reflects_config() {
        let loopback = Some(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        let both = Transit::new(
            TransitRole::Sender,
            TransitConfig {
                advertise_addresses: loopback.clone(),
                ..config(vec![relay("r", 1, 0.0)])
            },
        )
        .await
        .expect("transit");
        let port = both.listening_port().expect("listening");
        assert_eq!(
            both.message().hints,
            vec![
                Hint::Direct(DirectHint::new("127.0.0.1", port)),
                Hint::Relay(relay("r", 1, 0.0))
            ]
        );

        let relay_only = Transit::new(
            TransitRole::Sender,
            TransitConfig {
                allow_direct: false,
                ..config(vec![relay("r", 1, 0.0)])
            },
        )
        .await
        .expect("transit");
        assert_eq!(relay_only.listening_port(), None);
        assert_eq!(
            relay_only.message().hints,
            vec![Hint::Relay(relay("r", 1, 0.0))]
        );
    }

    #[tokio::test]
    async fn nothing_to_try_fails_at_once() {
        let transit = Transit::new(
            TransitRole::Receiver,
            TransitConfig {
                allow_direct: false,
                ..config(vec![])
            },
        )
        .await
        .expect("transit");
        let err = transit
            .connect(&TransitKey::new([0; 32]), &TransitMessage::default())
            .await
            .expect_err("nothing to try");
        assert!(matches!(err, TransitError::NoConnection(_)), "{err}");
    }

    #[tokio::test]
    async fn listeners_accept_ipv4_and_ipv6_loopback() {
        let transit = Transit::new(TransitRole::Receiver, TransitConfig::default())
            .await
            .expect("transit");
        let listeners = transit.listeners.as_ref().expect("listening");
        TcpStream::connect((Ipv4Addr::LOCALHOST, listeners.v4_port))
            .await
            .expect("IPv4 loopback reaches our IPv4 listener");
        if let Some(v6_port) = listeners.v6_port {
            TcpStream::connect((Ipv6Addr::LOCALHOST, v6_port))
                .await
                .expect("IPv6 loopback reaches our IPv6 listener");
        }
    }

    /// Enough ephemeral binds to sweep the whole ephemeral range at least once (macOS
    /// allocates sequentially over 49152–65535; Linux's default range is 28232 ports).
    const RANGE_SWEEP: usize = 30_000;

    /// Counts how many of `RANGE_SWEEP` kernel-chosen ports for `domain` (dual-stack if
    /// `dual`) land on a port in `held`.
    fn ephemeral_collisions(domain: Domain, dual: bool, held: &[u16]) -> usize {
        let address = match domain {
            Domain::IPV4 => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            _ => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        };
        (0..RANGE_SWEEP)
            .filter(|_| {
                let socket =
                    Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).expect("socket");
                if dual {
                    socket.set_only_v6(false).expect("dual-stack");
                }
                socket.bind(&address.into()).expect("ephemeral bind");
                let port = socket
                    .local_addr()
                    .ok()
                    .and_then(|a| a.as_socket())
                    .map(|a| a.port());
                port.is_some_and(|p| held.contains(&p))
            })
            .count()
    }

    /// Regression test for the intermittent 30 s interop hang. A local web server held
    /// 127.0.0.1:P, our dual-stack listener was handed P anyway, and Python dialling our
    /// 127.0.0.1:P hint got the web server. Our IPv4 listener socket must never land on a
    /// port held on 127.0.0.1, even when the kernel sweeps past every held port.
    #[tokio::test]
    async fn ephemeral_ipv4_ports_avoid_ports_held_on_loopback() {
        let strangers: Vec<_> = (0..64)
            .map(|_| std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind stranger"))
            .collect();
        let held: Vec<u16> = strangers
            .iter()
            .map(|s| s.local_addr().expect("addr").port())
            .collect();
        for _ in 0..RANGE_SWEEP {
            let ours = Listeners::bind(0).expect("bind our listeners");
            assert!(
                !held.contains(&ours.v4_port),
                "our IPv4 listener was given port {}, which a stranger holds on 127.0.0.1",
                ours.v4_port
            );
        }
        // The shape we used to bind, for the record: on macOS it lands on held ports.
        let dual = ephemeral_collisions(Domain::IPV6, true, &held);
        println!(
            "dual-stack [::]:0 landed on a held 127.0.0.1 port {dual} times in {RANGE_SWEEP} binds"
        );
    }
}
