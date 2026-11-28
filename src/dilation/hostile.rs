//! Tests against a hostile or broken dilation peer (review round 2).
//!
//! The victim is a real [`Dilated`] (its manager, connector and subchannels); the peer is
//! hand-driven from here: it does the `please` exchange over the mailbox itself, dials the
//! victim's direct hint, runs the follower's half of the handshake, and then sends exactly
//! the records (or raw bytes) a test wants, reading only when the test says so. Two
//! well-behaved Rust peers cannot produce these situations.

use std::time::Duration;

use super::connection::{self, L2Connection, Params};
use super::messages::L1Message;
use super::{Dilated, DilationConfig, DilationStatus, Role};
use crate::core::{Incoming, Wormhole, WormholeConfig};
use crate::testing::mailbox::MockMailbox;
use crate::transit::hints::Hint;

/// Generous bound for anything that should happen promptly on localhost.
pub const PROMPT: Duration = Duration::from_secs(20);
/// The raw peer's socket receive buffer.
const PEER_RECEIVE_BUFFER: u32 = 16 << 10;

/// The hand-driven peer: the follower end of the victim's selected connection.
pub struct RawPeer {
    pub connection: L2Connection,
    /// Kept so the mailbox stays open (the victim treats its loss as the end of new
    /// connections, not of this one).
    _wormhole: Wormhole,
    _server: MockMailbox,
}

/// A victim with `config` (it always leads) connected to a [`RawPeer`].
pub async fn victim_and_peer(config: DilationConfig) -> (Dilated, RawPeer) {
    let server = MockMailbox::start().await;
    let mut config_victim = WormholeConfig::new(server.url());
    super::enable(&mut config_victim);
    let mut config_peer = WormholeConfig::new(server.url());
    super::enable(&mut config_peer);
    let pending = Wormhole::create(config_victim, 2).await.unwrap();
    let code = pending.code().to_owned();
    let (victim, peer) = tokio::join!(pending.establish(), Wormhole::join(config_peer, &code));
    let mut peer = peer.unwrap();
    let config = DilationConfig {
        side_for_tests: Some("f".repeat(16)),
        advertise_addresses: Some(vec!["127.0.0.1".parse().unwrap()]),
        ..config
    };
    let dilated = super::dilate(victim.unwrap(), config).await.unwrap();
    let connection = tokio::time::timeout(PROMPT, follow(&mut peer))
        .await
        .expect("the raw peer could not connect");
    tokio::time::timeout(PROMPT, dilated.when_dilated())
        .await
        .unwrap()
        .unwrap();
    let peer = RawPeer {
        connection,
        _wormhole: peer,
        _server: server,
    };
    (dilated, peer)
}

/// The follower's side of the L1 exchange and of one connection to the victim's first
/// direct hint.
async fn follow(wormhole: &mut Wormhole) -> L2Connection {
    let side = "0".repeat(16);
    let please = L1Message::Please {
        side: side.clone(),
        use_version: Some("ged".into()),
    };
    wormhole.send_dilate(&please.encode()).await.unwrap();
    let target = loop {
        let Incoming::Dilate(bytes) = wormhole.receive_any().await.unwrap() else {
            continue;
        };
        if let L1Message::Hints(hints) = L1Message::parse(&bytes).unwrap()
            && let Some(Hint::Direct(direct)) = hints.into_iter().next()
        {
            break direct;
        }
    };
    let params = Params {
        role: Role::Follower,
        key: super::noise::dilation_key(&*wormhole),
        side,
        timeout: PROMPT,
    };
    // A small, fixed receive buffer (no autotuning), so a test that stops reading finds
    // out quickly how much the victim queues behind a blocked socket.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(PEER_RECEIVE_BUFFER).unwrap();
    let address = format!("{}:{}", target.hostname, target.port);
    let stream = socket.connect(address.parse().unwrap()).await.unwrap();
    connection::establish(stream, &params, false, "raw peer".into())
        .await
        .unwrap()
}

/// Waits until the victim's status satisfies `done`, or fails the test after `limit`.
pub async fn wait_status(
    dilated: &Dilated,
    limit: Duration,
    done: impl FnMut(&DilationStatus) -> bool,
) -> DilationStatus {
    let mut status = dilated.status();
    tokio::time::timeout(limit, status.wait_for(done))
        .await
        .expect("the victim never reached the expected state")
        .unwrap()
        .clone()
}

// ---- Tests ----

use tokio::io::AsyncWriteExt;

/// Finding r2#5: a record larger than we can hold (a Python app may write one in a single
/// call) is a terminal, visible error. It used to count as a lost connection, and the peer
/// replayed the same record on every reconnection, forever.
#[tokio::test]
async fn an_oversized_record_stops_dilation_visibly() {
    let (victim, mut peer) = victim_and_peer(DilationConfig::default()).await;
    let too_long = u32::try_from(super::noise::MAX_FRAME_LEN + 1).unwrap();
    let stream = peer.connection.writer.stream_for_tests();
    stream.write_all(&too_long.to_be_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let status = wait_status(&victim, Duration::from_secs(5), |s| s.stopped.is_some()).await;
    let reason = status.stopped.unwrap();
    assert!(reason.contains("too large"), "{reason}");
    assert_eq!(status.connections_made, 1, "no reconnection was attempted");
}

// ---- r2#1: inbound memory ----

use super::record::Record;

/// Accepts every `name` subchannel on `victim` and holds it without ever reading.
async fn hoard(victim: &Dilated, name: &str) {
    let mut listener = victim.listen(name).await.unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Some(channel) = listener.accept().await {
            held.push(channel);
        }
    });
}

/// Sends `records` until the victim stops taking them (a send stalls for a second), and
/// returns how many record bytes it took. Once the victim stops reading, the rest sits in
/// the two sockets' buffers, which is what the bound in the tests allows for.
async fn absorbed(peer: &mut RawPeer, records: impl IntoIterator<Item = Record>) -> usize {
    let mut taken = 0;
    for record in records {
        let len = record.encode().len();
        let sent =
            tokio::time::timeout(Duration::from_secs(1), peer.connection.writer.send(&record))
                .await;
        match sent {
            Ok(Ok(())) => taken += len,
            _ => break,
        }
    }
    taken
}

/// The receive budget the absorption tests give the victim.
const SMALL_BUDGET: usize = 2 << 20;

/// Bytes the victim may take in the absorption tests: its budget plus generous room for
/// both loopback sockets' buffers. Without a budget it takes 50+ MiB.
const ABSORB_LIMIT: usize = 24 << 20;

fn data(seqnum: u32, scid: u32, len: usize) -> Record {
    Record::Data {
        seqnum,
        scid,
        data: vec![0x5a; len],
    }
}

fn open(seqnum: u32, scid: u32, name: &str) -> Record {
    Record::Open {
        seqnum,
        scid,
        subprotocol: name.into(),
    }
}

/// Finding r2#1: an unread subchannel pauses dispatch, but the reader used to keep reading
/// until its 64-record queue was full: 64 near-limit records is gigabytes. Records waiting
/// for the manager now count against one byte budget, and the reader waits for room.
#[tokio::test]
async fn queued_records_are_bounded_by_bytes() {
    let config = DilationConfig {
        receive_buffer: 64 << 10,
        receive_budget: SMALL_BUDGET,
        ..DilationConfig::default()
    };
    let (victim, mut peer) = victim_and_peer(config).await;
    hoard(&victim, "sink").await;
    let flood = std::iter::once(open(0, 2, "sink")).chain((1..80).map(|n| data(n, 2, 1 << 20)));
    let taken = absorbed(&mut peer, flood).await;
    assert!(taken < ABSORB_LIMIT, "the victim took {taken} bytes");
}

/// Finding r2#1: many subchannels each kept just below their own pause threshold used to
/// add up without limit.
#[tokio::test]
async fn buffers_across_subchannels_are_bounded_together() {
    let config = DilationConfig {
        receive_budget: SMALL_BUDGET,
        ..DilationConfig::default()
    };
    let (victim, mut peer) = victim_and_peer(config).await;
    hoard(&victim, "sink").await;
    let below_threshold = 1000 << 10; // the default receive_buffer is 1 MiB
    let flood = (0..60u32).flat_map(|n| {
        let scid = 2 + 2 * n;
        [
            open(2 * n, scid, "sink"),
            data(2 * n + 1, scid, below_threshold),
        ]
    });
    let taken = absorbed(&mut peer, flood).await;
    assert!(taken < ABSORB_LIMIT, "the victim took {taken} bytes");
}

/// Finding r2#1: a subprotocol name is a short label; a long one is refused (CLOSE back)
/// rather than retained while it waits for a listener.
#[tokio::test]
async fn long_subprotocol_names_are_refused() {
    let (_victim, mut peer) = victim_and_peer(DilationConfig::default()).await;
    let name = "n".repeat(300);
    peer.connection
        .writer
        .send(&open(0, 2, &name))
        .await
        .unwrap();
    let refused = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Record::Close { scid: 2, .. } = peer.connection.reader.next().await.unwrap() {
                return;
            }
        }
    })
    .await;
    assert!(
        refused.is_ok(),
        "a 300-byte name was kept waiting for a listener"
    );
}

// ---- r2#2: control traffic and the replay queue ----

use super::manager::{Command, Inspection};

async fn inspect(victim: &Dilated) -> Inspection {
    victim
        .request(|reply| Command::Inspect { reply })
        .await
        .unwrap()
}

/// Finding r2#2: a peer that never reads but keeps sending PINGs used to make us queue a
/// PONG (and an ACK) per record without limit behind a blocked socket. Answers now wait in
/// coalescing slots: at most one PONG, one PING and one ACK at a time.
#[tokio::test]
async fn pings_from_a_peer_that_never_reads_do_not_pile_up() {
    let (victim, mut peer) = victim_and_peer(DilationConfig::default()).await;
    // ~15 MB of PONGs: far more than the victim's send buffer can take.
    for n in 0u32..600_000 {
        let ping = Record::Ping(n.to_be_bytes());
        tokio::time::timeout(PROMPT, peer.connection.writer.send(&ping))
            .await
            .expect("the victim stopped reading")
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(500)).await; // let it process them all
    let seen = inspect(&victim).await;
    assert!(seen.writer_backlog <= 64, "{seen:?}");
}

/// Finding r2#2: refused opens are answered with a sequenced CLOSE that stays queued for
/// replay until ACKed. A peer that keeps opening, closing and never ACKing used to grow
/// that queue without limit while the subchannel count stayed small. OPEN/CLOSE now count
/// against the replay budget, and a peer that runs it out ends dilation.
#[tokio::test]
async fn refused_opens_that_are_never_acked_are_bounded() {
    let config = DilationConfig {
        send_window: 64 << 10,
        ..DilationConfig::default()
    };
    let (victim, mut peer) = victim_and_peer(config).await;
    let mut seqnum = 0;
    let mut send = async |record: Record| {
        peer.connection.writer.send(&record).await.unwrap();
    };
    for n in 0..256u32 {
        send(open(seqnum, 2 + 2 * n, "nobody")).await; // fill the pending-open table
        seqnum += 1;
    }
    for n in 256..3000u32 {
        let scid = 2 + 2 * n;
        send(open(seqnum, scid, "nobody")).await; // refused: CLOSE back
        send(Record::Close {
            seqnum: seqnum + 1,
            scid,
        })
        .await; // retires the entry; their CLOSE is never ACKed
        seqnum += 2;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let stopped = victim.status().borrow().stopped.clone();
    match stopped {
        Some(reason) => assert!(reason.contains("acknowledg"), "{reason}"),
        None => {
            let seen = inspect(&victim).await;
            panic!(
                "still running with {} records kept for replay",
                seen.replay_records
            );
        }
    }
}
