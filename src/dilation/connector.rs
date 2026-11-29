//! One generation's connection race (upstream `_dilation/connector.py`): listen and publish
//! hints, dial the peer's hints as they arrive, and yield the first connection that
//! completes the handshake. The manager decides what to do with it (the leader sends its
//! KCM and keeps it; the follower keeps the one the leader picked).
//!
//! Listening sockets and every attempt belong to the [`Connector`]; dropping it (the
//! manager does when the generation is decided or abandoned) closes the listeners and
//! aborts every attempt, which is how "drop all other connections" happens.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::sleep;

use super::DilationError;
use crate::net::{Dialer, Trust};

use super::connection::{self, L2Connection, Params};
use crate::transit::Listeners;
use crate::transit::hints::{DirectHint, Hint, RelayHint, local_addresses};

/// At most this many direct hints are dialled per generation.
const MAX_DIRECT_ATTEMPTS: usize = 32;
/// At most this many relay routes are dialled per generation.
const MAX_RELAY_ATTEMPTS: usize = 8;
/// At most this many inbound connections may be handshaking at once; more are closed on
/// accept. Outbound attempts have their own capacity (finding r2#4): they are already
/// bounded by the per-generation dial caps above, so a flood of silent inbound connections
/// from a stranger can never crowd out, or make us forget, a route to the real peer.
const MAX_INBOUND_IN_FLIGHT: usize = 32;
/// At most this many failure reasons are kept for diagnostics.
const MAX_FAILURES: usize = 8;
/// Pause after a failed `accept` so a persistent error cannot spin the loop.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// How a generation connects; a copy of the relevant [`super::DilationConfig`] fields.
#[derive(Debug, Clone)]
pub struct Settings {
    pub relays: Vec<RelayHint>,
    /// Ignored (off) with a Tor dialer.
    pub listen: bool,
    pub advertise_addresses: Option<Vec<IpAddr>>,
    pub relay_delay: Duration,
    /// The wormhole's own dialer, so dilation uses the network its mailbox connection does.
    pub dialer: Dialer,
}

type AttemptResult = Result<L2Connection, (String, DilationError)>;

/// The race for one generation.
pub struct Connector {
    params: Arc<Params>,
    settings: Settings,
    listeners: Option<Listeners>,
    /// Our dials; at most `MAX_DIRECT_ATTEMPTS + MAX_RELAY_ATTEMPTS` per generation.
    outbound: JoinSet<AttemptResult>,
    /// Handshakes on accepted connections, at most [`MAX_INBOUND_IN_FLIGHT`].
    inbound: JoinSet<AttemptResult>,
    /// Every host:port already dialled this generation, so repeated hints are ignored.
    dialled: Vec<(String, u16, bool)>,
    made_direct: bool,
    failures: Vec<String>,
}

impl Connector {
    /// Starts a generation: binds listeners (when listening), dials our own relays, and
    /// returns the hints to publish in a `connection-hints` message.
    pub fn start(
        params: Params,
        mut settings: Settings,
    ) -> Result<(Connector, Vec<Hint>), DilationError> {
        settings.listen &= !settings.dialer.is_tor();
        let mut hints = Vec::new();
        let listeners = if settings.listen {
            let listeners = Listeners::bind(0).map_err(|e| DilationError::Io(e.to_string()))?;
            let addresses = settings
                .advertise_addresses
                .clone()
                .unwrap_or_else(|| local_addresses(listeners.has_ipv6()));
            for ip in addresses {
                if let Some(port) = listeners.port_for(ip) {
                    hints.push(Hint::Direct(DirectHint::new(ip.to_string(), port)));
                }
            }
            Some(listeners)
        } else {
            None
        };
        hints.extend(settings.relays.iter().cloned().map(Hint::Relay));
        let mut connector = Connector {
            params: Arc::new(params),
            settings,
            listeners,
            outbound: JoinSet::new(),
            inbound: JoinSet::new(),
            dialled: Vec::new(),
            made_direct: false,
            failures: Vec::new(),
        };
        // Our own relays get the same head start for direct connections that peer relays do.
        let delay = if connector.settings.listen {
            connector.settings.relay_delay
        } else {
            Duration::ZERO
        };
        let own: Vec<DirectHint> = connector
            .settings
            .relays
            .iter()
            .flat_map(|r| r.hints.iter().cloned())
            .collect();
        for route in own {
            connector.dial(route, true, delay, Trust::Configured);
        }
        Ok((connector, hints))
    }

    /// Dials the peer's hints: direct ones at once; relays after `relay_delay` if any direct
    /// hint was dialled this generation (upstream `_use_hints`), otherwise at once.
    pub fn got_hints(&mut self, hints: &[Hint]) {
        let (direct, relays) = super::messages::partition_hints(hints);
        for hint in direct {
            if self.dial(hint, false, Duration::ZERO, Trust::Peer) {
                self.made_direct = true;
            }
        }
        let delay = if self.made_direct {
            self.settings.relay_delay
        } else {
            Duration::ZERO
        };
        for route in relays {
            self.dial(route, true, delay, Trust::Peer);
        }
    }

    /// Waits for the next connection to finish its handshake. Failed attempts are recorded
    /// and the wait goes on: a later hint, or an inbound connection, may still succeed.
    /// Cancel-safe.
    pub async fn next_candidate(&mut self) -> L2Connection {
        loop {
            tokio::select! {
                accepted = accept(self.listeners.as_ref()) => match accepted {
                    Ok((stream, remote)) => self.spawn_inbound(stream, remote),
                    Err(_) => sleep(ACCEPT_ERROR_BACKOFF).await,
                },
                Some(done) = self.outbound.join_next(), if !self.outbound.is_empty() => {
                    if let Some(connection) = self.finished(done) {
                        return connection;
                    }
                }
                Some(done) = self.inbound.join_next(), if !self.inbound.is_empty() => {
                    if let Some(connection) = self.finished(done) {
                        return connection;
                    }
                }
            }
        }
    }

    /// The connection from a finished attempt, or `None` after recording why it failed.
    fn finished(
        &mut self,
        done: Result<AttemptResult, tokio::task::JoinError>,
    ) -> Option<L2Connection> {
        match done {
            Ok(Ok(connection)) => Some(connection),
            Ok(Err((description, err))) => {
                self.record_failure(description, err);
                None
            }
            Err(_) => None, // aborted or panicked; nothing to keep
        }
    }

    /// Recent failure reasons, for diagnostics.
    #[cfg(test)]
    pub fn failures(&self) -> &[String] {
        &self.failures
    }

    /// Starts one outbound attempt unless it is a repeat, over the limits, or not permitted by
    /// the dialer. Returns whether it was started.
    fn dial(&mut self, target: DirectHint, via_relay: bool, delay: Duration, trust: Trust) -> bool {
        let dialer = self.settings.dialer.clone();
        if !dialer.permits(&target.hostname, trust) {
            return false;
        }
        let key = (target.hostname.clone(), target.port, via_relay);
        let kind_count = self.dialled.iter().filter(|d| d.2 == via_relay).count();
        let limit = if via_relay {
            MAX_RELAY_ATTEMPTS
        } else {
            MAX_DIRECT_ATTEMPTS
        };
        if self.dialled.contains(&key) || kind_count >= limit {
            return false;
        }
        self.dialled.push(key);
        let params = Arc::clone(&self.params);
        let tor = if dialer.is_tor() { "tor" } else { "" };
        let relay = if via_relay { "relay:" } else { "" };
        let description = format!("{tor}->{relay}{target}");
        self.outbound.spawn(async move {
            sleep(delay).await;
            let dial = dialer.connect(&target.hostname, target.port, trust);
            let stream = tokio::time::timeout(params.timeout, dial)
                .await
                .map_err(|_| DilationError::Handshake("timed out connecting".into()))
                .and_then(|r| r.map_err(|e| DilationError::io("connecting", e)));
            let result = match stream {
                Ok(stream) => {
                    stream.set_nodelay();
                    connection::establish(stream, &params, via_relay, description.clone()).await
                }
                Err(err) => Err(err),
            };
            result.map_err(|err| (description, err))
        });
        true
    }

    fn spawn_inbound(&mut self, stream: TcpStream, remote: SocketAddr) {
        if self.inbound.len() >= MAX_INBOUND_IN_FLIGHT {
            return; // dropping the stream refuses it
        }
        let _ = stream.set_nodelay(true);
        let remote = SocketAddr::new(remote.ip().to_canonical(), remote.port());
        let description = match remote.ip() {
            IpAddr::V6(ip) => format!("<-tcp:[{ip}]:{}", remote.port()),
            IpAddr::V4(ip) => format!("<-tcp:{ip}:{}", remote.port()),
        };
        let params = Arc::clone(&self.params);
        self.inbound.spawn(async move {
            connection::establish(stream, &params, false, description.clone())
                .await
                .map_err(|err| (description, err))
        });
    }

    fn record_failure(&mut self, description: String, err: DilationError) {
        if self.failures.len() == MAX_FAILURES {
            self.failures.remove(0);
        }
        self.failures.push(format!("{description}: {err}"));
    }
}

/// Accepts from `listeners`; never resolves without any.
async fn accept(listeners: Option<&Listeners>) -> std::io::Result<(TcpStream, SocketAddr)> {
    match listeners {
        Some(listeners) => listeners.accept().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dilation::Role;
    use crate::dilation::record::Record;
    use std::net::Ipv4Addr;

    fn params(role: Role) -> Params {
        Params {
            role,
            key: [3; 32],
            side: if role == Role::Leader {
                "f".repeat(16)
            } else {
                "0".repeat(16)
            },
            timeout: Duration::from_secs(5),
        }
    }

    fn settings(listen: bool) -> Settings {
        Settings {
            relays: Vec::new(),
            listen,
            advertise_addresses: Some(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            relay_delay: Duration::from_millis(100),
            dialer: Dialer::direct(),
        }
    }

    /// Not visible end to end: a peer that also uses Tor would never dial the leaked address.
    #[tokio::test]
    async fn over_tor_nothing_listens_and_only_relays_are_offered() {
        let socks = crate::testing::tor::FakeSocks::start(crate::testing::tor::Script::NoAuth);
        let proxy = crate::net::socks::SocksProxy::new(socks.await.endpoint());
        let relay = RelayHint {
            hints: vec![DirectHint::new("relay.wormhole-test.invalid", 4001)],
        };
        let settings = Settings {
            relays: vec![relay.clone()],
            dialer: Dialer::tor(proxy),
            ..settings(true)
        };
        let (mut connector, hints) = Connector::start(params(Role::Leader), settings).unwrap();
        assert!(connector.listeners.is_none());
        assert_eq!(hints, [Hint::Relay(relay)]);
        connector.got_hints(&[Hint::Direct(DirectHint::new("192.168.1.5", 80))]);
        assert!(!connector.made_direct, "a private hint is not dialled");
    }

    #[tokio::test]
    async fn leader_and_follower_find_each_other_directly() {
        let (mut leader, leader_hints) =
            Connector::start(params(Role::Leader), settings(true)).unwrap();
        let (mut follower, follower_hints) =
            Connector::start(params(Role::Follower), settings(true)).unwrap();
        assert_eq!(leader_hints.len(), 1);
        leader.got_hints(&follower_hints);
        follower.got_hints(&leader_hints);
        let leader_side = async {
            let mut chosen = leader.next_candidate().await;
            chosen.writer.send(&Record::Kcm).await.unwrap();
            chosen.writer.send(&Record::Ping([5; 4])).await.unwrap();
            chosen
        };
        let (_chosen, mut selected) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(leader_side, follower.next_candidate())
        })
        .await
        .unwrap();
        assert_eq!(selected.reader.next().await.unwrap(), Record::Ping([5; 4]));
    }

    #[tokio::test]
    async fn bad_and_repeated_hints_are_survived() {
        let (mut connector, _) = Connector::start(params(Role::Leader), settings(false)).unwrap();
        // A port nobody listens on: the attempt fails, the connector keeps waiting.
        let closed = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let hint = Hint::Direct(DirectHint::new("127.0.0.1", port));
        connector.got_hints(&[hint.clone(), hint.clone()]);
        connector.got_hints(&[hint]);
        assert_eq!(connector.dialled.len(), 1);
        let waited =
            tokio::time::timeout(Duration::from_millis(500), connector.next_candidate()).await;
        assert!(waited.is_err());
        assert_eq!(connector.failures().len(), 1);
    }

    /// Finding r2#4: hints that arrive while silent inbound connections occupy every
    /// handshake slot must still be dialled; they used to be dropped for good.
    #[tokio::test]
    async fn hints_arriving_under_an_inbound_flood_are_dialled() {
        let (mut leader, leader_hints) =
            Connector::start(params(Role::Leader), settings(true)).unwrap();
        let Hint::Direct(ours) = &leader_hints[0] else {
            panic!("expected a direct hint");
        };
        // Connect while the leader accepts (the listen backlog is small); each silent
        // connection then holds a handshake slot until the 5 s handshake timeout.
        let port = ours.port;
        let flooding = tokio::spawn(async move {
            let mut flood = Vec::new();
            for _ in 0..80 {
                if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
                    flood.push(stream);
                }
            }
            flood
        });
        let _ = tokio::time::timeout(Duration::from_millis(800), leader.next_candidate()).await;
        let flood = flooding.await.unwrap();
        assert!(flood.len() >= 70, "only {} flood connections", flood.len());

        let (mut follower, follower_hints) =
            Connector::start(params(Role::Follower), settings(true)).unwrap();
        leader.got_hints(&follower_hints);
        let leader_side = async {
            let mut chosen = leader.next_candidate().await;
            chosen.writer.send(&Record::Kcm).await.unwrap();
            chosen
        };
        let raced = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(leader_side, follower.next_candidate())
        })
        .await;
        assert!(
            raced.is_ok(),
            "the peer's hint was dropped during the flood"
        );
        drop(flood);
    }
}
