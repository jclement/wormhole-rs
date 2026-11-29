//! End-to-end transit over loopback: a sender and a receiver `Transit` exchange hints the way
//! the transfer layer will, race their connections (directly, through the in-process relay,
//! or both) and move records. No network beyond 127.0.0.1.

#![allow(clippy::disallowed_methods)] // tests may connect however they like

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use wormhole::testing::relay::TestRelay;
use wormhole::transit::{
    PathKind, RecordPipe, Transit, TransitConfig, TransitError, TransitKey, TransitRole,
};

/// A config that only advertises loopback (deterministic on any host) and uses `relay`.
fn config(relay: Option<&TestRelay>) -> TransitConfig {
    let base = TransitConfig {
        relays: Vec::new(),
        advertise_addresses: Some(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        relay_delay: Duration::from_millis(300),
        handshake_timeout: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(10),
        ..TransitConfig::default()
    };
    match relay {
        Some(relay) => base
            .with_relay(&relay.url())
            .expect("test relay url parses"),
        None => base,
    }
}

/// Runs both sides of the race to completion, as two wormhole peers would.
async fn connect_pair(
    sender: TransitConfig,
    receiver: TransitConfig,
    sender_key: [u8; 32],
    receiver_key: [u8; 32],
) -> (
    Result<RecordPipe, TransitError>,
    Result<RecordPipe, TransitError>,
) {
    let sender = Transit::new(TransitRole::Sender, sender)
        .await
        .expect("sender transit");
    let receiver = Transit::new(TransitRole::Receiver, receiver)
        .await
        .expect("receiver transit");
    // The hints travel through JSON, exactly as they would over the wormhole.
    let sender_message =
        serde_json::from_value(serde_json::to_value(sender.message()).expect("encode"))
            .expect("decode");
    let receiver_message =
        serde_json::from_value(serde_json::to_value(receiver.message()).expect("encode"))
            .expect("decode");
    let (sender_key, receiver_key) = (TransitKey::new(sender_key), TransitKey::new(receiver_key));
    tokio::join!(
        sender.connect(&sender_key, &receiver_message),
        receiver.connect(&receiver_key, &sender_message)
    )
}

/// Sends a record each way and checks both arrive intact.
async fn exchange(sender: &mut RecordPipe, receiver: &mut RecordPipe) {
    sender.send_record(b"from sender").await.expect("send");
    assert_eq!(
        receiver.receive_record().await.expect("receive"),
        b"from sender"
    );
    receiver
        .send_record(b"from receiver")
        .await
        .expect("send back");
    assert_eq!(
        sender.receive_record().await.expect("receive back"),
        b"from receiver"
    );
}

#[tokio::test]
async fn direct_only() {
    let (sender, receiver) = connect_pair(config(None), config(None), [1; 32], [1; 32]).await;
    let (mut sender, mut receiver) = (
        sender.expect("sender connects"),
        receiver.expect("receiver connects"),
    );
    assert_eq!(sender.path().kind, PathKind::Direct);
    assert_eq!(receiver.path().kind, PathKind::Direct);
    // Python's "Sending (->tcp:host:port).." / "(<-ip:port).." format, one side each way
    // or both outbound, depending on which connection won.
    for path in [sender.path(), receiver.path()] {
        let d = &path.description;
        assert!(
            d.starts_with("->tcp:127.0.0.1:") || d.starts_with("<-127.0.0.1:"),
            "{d}"
        );
        assert_eq!(path.inbound, d.starts_with("<-"));
        assert!(path.remote.is_some());
    }
    exchange(&mut sender, &mut receiver).await;
}

#[tokio::test]
async fn relay_only() {
    let relay = TestRelay::start().await.expect("relay");
    let relay_only = || TransitConfig {
        allow_direct: false,
        ..config(Some(&relay))
    };
    let (sender, receiver) = connect_pair(relay_only(), relay_only(), [2; 32], [2; 32]).await;
    let (mut sender, mut receiver) = (
        sender.expect("sender connects"),
        receiver.expect("receiver connects"),
    );
    assert_eq!(sender.path().kind, PathKind::Relay);
    assert_eq!(receiver.path().kind, PathKind::Relay);
    assert_eq!(sender.path().remote, Some(relay.address()));
    assert!(
        sender
            .path()
            .description
            .starts_with("->relay:tcp:127.0.0.1:"),
        "{}",
        sender.path()
    );
    exchange(&mut sender, &mut receiver).await;
    assert_eq!(relay.pairs(), 1);
}

#[tokio::test]
async fn direct_wins_when_both_are_available() {
    let relay = TestRelay::start().await.expect("relay");
    let (sender, receiver) =
        connect_pair(config(Some(&relay)), config(Some(&relay)), [3; 32], [3; 32]).await;
    let (mut sender, mut receiver) = (
        sender.expect("sender connects"),
        receiver.expect("receiver connects"),
    );
    assert_eq!(
        sender.path().kind,
        PathKind::Direct,
        "loopback must beat a relay that starts 300ms later"
    );
    assert_eq!(receiver.path().kind, PathKind::Direct);
    exchange(&mut sender, &mut receiver).await;
    assert_eq!(
        relay.pairs(),
        0,
        "the relay never got a head start, so it was never paired"
    );
}

#[tokio::test]
async fn relay_takes_over_when_direct_hints_are_dead() {
    let relay = TestRelay::start().await.expect("relay");
    // 192.0.2.0/24 is TEST-NET-1: packets go nowhere, so these direct attempts just hang.
    let unreachable = || TransitConfig {
        advertise_addresses: Some(vec!["192.0.2.1".parse().expect("ip")]),
        ..config(Some(&relay))
    };
    let started = Instant::now();
    let (sender, receiver) = connect_pair(unreachable(), unreachable(), [4; 32], [4; 32]).await;
    let (mut sender, mut receiver) = (
        sender.expect("sender connects"),
        receiver.expect("receiver connects"),
    );
    assert_eq!(sender.path().kind, PathKind::Relay);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "relay should win shortly after its 300ms delay"
    );
    exchange(&mut sender, &mut receiver).await;
}

#[tokio::test]
async fn wrong_key_fails_cleanly_without_hanging() {
    let relay = TestRelay::start().await.expect("relay");
    let quick = || TransitConfig {
        handshake_timeout: Duration::from_secs(1),
        connect_timeout: Duration::from_secs(2),
        ..config(Some(&relay))
    };
    let started = Instant::now();
    let (sender, receiver) = connect_pair(quick(), quick(), [5; 32], [6; 32]).await;
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "both sides must give up within the connect timeout"
    );
    let sender_error = sender.expect_err("sender must not connect with a different key");
    receiver.expect_err("receiver must not connect with a different key");
    assert!(
        matches!(sender_error, TransitError::Timeout { .. }),
        "{sender_error}"
    );
    assert!(
        sender_error.to_string().contains("different transit key"),
        "the error should say why: {sender_error}"
    );
    // Different keys mean different relay tokens: the relay never pairs them.
    assert_eq!(relay.pairs(), 0);
}

#[tokio::test]
async fn direct_only_with_nothing_reachable_reports_every_failure() {
    // One peer hint, a closed loopback port, refused at once. Our own listener keeps us
    // waiting for an inbound connection until the connect timeout, as upstream does.
    let sender_config = TransitConfig {
        allow_relay: false,
        ..config(None)
    };
    let closed_port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port();
    let peer: wormhole::transit::TransitMessage = serde_json::from_value(serde_json::json!({
        "abilities-v1": [{"type": "direct-tcp-v1"}],
        "hints-v1": [{"type": "direct-tcp-v1", "hostname": "127.0.0.1", "port": closed_port, "priority": 0.0}]
    }))
    .expect("peer message");
    let transit = Transit::new(
        TransitRole::Sender,
        TransitConfig {
            connect_timeout: Duration::from_millis(500),
            ..sender_config
        },
    )
    .await
    .expect("transit");
    let err = transit
        .connect(&TransitKey::new([0; 32]), &peer)
        .await
        .expect_err("nothing answers");
    assert!(matches!(err, TransitError::Timeout { .. }), "{err}");
    assert!(
        err.to_string()
            .contains(&format!("->tcp:127.0.0.1:{closed_port}")),
        "names the failed hint: {err}"
    );
}

#[tokio::test]
async fn listener_is_closed_once_connected() {
    let sender = Transit::new(TransitRole::Sender, config(None))
        .await
        .expect("sender transit");
    let receiver = Transit::new(TransitRole::Receiver, config(None))
        .await
        .expect("receiver transit");
    let receiver_port = receiver.listening_port().expect("receiver listens");
    let (sender_message, receiver_message) = (sender.message(), receiver.message());
    let key = TransitKey::new([7; 32]);
    let (s, r) = tokio::join!(
        sender.connect(&key, &receiver_message),
        receiver.connect(&key, &sender_message)
    );
    let (_s, _r) = (s.expect("sender"), r.expect("receiver"));
    // connect() consumed the Transit: its listener and every losing attempt are gone.
    let late = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, receiver_port)).await;
    assert!(
        late.is_err(),
        "nothing should be listening on {receiver_port} any more"
    );
}

#[tokio::test]
async fn peer_closing_mid_stream_is_reported_not_hung() {
    let (sender, receiver) = connect_pair(config(None), config(None), [8; 32], [8; 32]).await;
    let (mut sender, mut receiver) = (sender.expect("sender"), receiver.expect("receiver"));
    sender.send_record(b"one").await.expect("send");
    sender.send_record(b"two").await.expect("send");
    sender.close().await.expect("close");
    assert_eq!(receiver.receive_record().await.expect("one"), b"one");
    assert_eq!(receiver.receive_record().await.expect("two"), b"two");
    assert!(matches!(
        receiver.receive_record().await,
        Err(TransitError::Closed)
    ));

    // The other way round: the receiver vanishes, and the sender's writes start failing
    // instead of blocking forever once the kernel notices.
    let (sender, receiver) = connect_pair(config(None), config(None), [9; 32], [9; 32]).await;
    let mut sender = sender.expect("sender");
    drop(receiver.expect("receiver"));
    let chunk = vec![0u8; 64 * 1024];
    let outcome = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Err(e) = sender.send_record(&chunk).await {
                return e;
            }
        }
    })
    .await
    .expect("sending to a closed peer must fail, not hang");
    assert!(matches!(outcome, TransitError::Io { .. }), "{outcome}");
}

/// Streams `total` bytes from sender to receiver in `chunk`-sized records, using split halves
/// as the transfer layer will, and returns the throughput in MiB/s.
async fn stream_bytes(
    mut sender: RecordPipe,
    receiver: RecordPipe,
    total: usize,
    chunk: usize,
) -> f64 {
    let (mut reader, _receiver_writer, _) = receiver.into_split();
    let started = Instant::now();
    let send = async move {
        let data: Vec<u8> = (0..chunk).map(|i| (i % 251) as u8).collect();
        let mut hasher = Sha256::new();
        let mut sent = 0;
        while sent < total {
            let n = chunk.min(total - sent);
            sender.send_record(&data[..n]).await.expect("send chunk");
            hasher.update(&data[..n]);
            sent += n;
        }
        sender.close().await.expect("close");
        hasher.finalize()
    };
    let receive = async move {
        let mut hasher = Sha256::new();
        let mut received = 0;
        while received < total {
            let record = reader.receive_record().await.expect("receive chunk");
            received += record.len();
            hasher.update(&record);
        }
        assert_eq!(received, total);
        hasher.finalize()
    };
    let (sent_hash, received_hash) = tokio::join!(send, receive);
    assert_eq!(
        sent_hash, received_hash,
        "received bytes differ from sent bytes"
    );
    (total as f64 / (1024.0 * 1024.0)) / started.elapsed().as_secs_f64()
}

const LARGE_TRANSFER: usize = 64 * 1024 * 1024;
const LARGE_RECORD: usize = 256 * 1024;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_transfer_direct() {
    let (sender, receiver) = connect_pair(config(None), config(None), [10; 32], [10; 32]).await;
    let rate = stream_bytes(
        sender.expect("sender"),
        receiver.expect("receiver"),
        LARGE_TRANSFER,
        LARGE_RECORD,
    )
    .await;
    println!("direct: 64 MiB in 256 KiB records at {rate:.1} MiB/s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_transfer_relay() {
    let relay = TestRelay::start().await.expect("relay");
    let relay_only = || TransitConfig {
        allow_direct: false,
        ..config(Some(&relay))
    };
    let (sender, receiver) = connect_pair(relay_only(), relay_only(), [11; 32], [11; 32]).await;
    let rate = stream_bytes(
        sender.expect("sender"),
        receiver.expect("receiver"),
        LARGE_TRANSFER,
        LARGE_RECORD,
    )
    .await;
    println!("relay: 64 MiB in 256 KiB records at {rate:.1} MiB/s");
}

/// Review finding 3: anyone who can reach our listener can open silent connections. Beyond a
/// small number of concurrent inbound handshakes they must be closed at once, and the real
/// peer must still get through (here via our outbound dial to its hint).
#[tokio::test]
async fn inbound_flood_is_capped_and_the_peer_still_connects() {
    use tokio::io::AsyncReadExt;
    const SILENT: usize = 40;
    let receiver = Transit::new(TransitRole::Receiver, config(None))
        .await
        .expect("receiver transit");
    let sender = Transit::new(TransitRole::Sender, config(None))
        .await
        .expect("sender transit");
    let receiver_message: wormhole::transit::TransitMessage =
        serde_json::from_value(serde_json::to_value(receiver.message()).unwrap()).unwrap();
    let sender_message: wormhole::transit::TransitMessage =
        serde_json::from_value(serde_json::to_value(sender.message()).unwrap()).unwrap();
    let port = receiver_message
        .direct_hints()
        .next()
        .expect("receiver advertises a direct hint")
        .port;
    let key = TransitKey::new([7; 32]);

    // The receiver's race is running (it accepts only while connecting).
    let receiver_key = key.clone();
    let race = tokio::spawn(async move { receiver.connect(&receiver_key, &sender_message).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut silent = Vec::new();
    for _ in 0..SILENT {
        silent.push(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("connect to the receiver's listener"),
        );
    }
    // Excess connections are closed by the receiver right away: reading sees EOF (or a
    // reset), long before the 5 s handshake timeout.
    let mut closed = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    for stream in &mut silent {
        let mut byte = [0u8; 1];
        // The receiver writes its handshake line first on accepted connections; drain it.
        loop {
            match tokio::time::timeout_at(deadline, stream.read(&mut byte)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    closed += 1;
                    break;
                }
                Ok(Ok(_)) => continue,
                Err(_) => break,
            }
        }
    }
    assert!(
        closed >= SILENT - 16,
        "only {closed} of {SILENT} silent inbound connections were refused"
    );

    // The legitimate sender still connects while the flood holds the inbound slots.
    let sender_pipe = tokio::time::timeout(
        Duration::from_secs(10),
        sender.connect(&key, &receiver_message),
    )
    .await
    .expect("sender connect timed out")
    .expect("sender connects despite the flood");
    let receiver_pipe = race
        .await
        .unwrap()
        .expect("receiver connects despite the flood");
    let (mut sender_pipe, mut receiver_pipe) = (sender_pipe, receiver_pipe);
    exchange(&mut sender_pipe, &mut receiver_pipe).await;
    drop(silent);
}
