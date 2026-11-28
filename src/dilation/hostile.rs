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
    let stream = tokio::net::TcpStream::connect((target.hostname.as_str(), target.port))
        .await
        .unwrap();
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
