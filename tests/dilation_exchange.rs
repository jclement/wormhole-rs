//! In-process integration tests for dilation: two Rust peers, the mock mailbox and the test
//! relay from `src/testing`, real TCP on 127.0.0.1. No network beyond loopback.

use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use wormhole::core::{Wormhole, WormholeConfig};
use wormhole::dilation::{self, Dilated, DilationConfig, DilationError, Role, Subchannel};
use wormhole::testing::mailbox::MockMailbox;
use wormhole::testing::relay::TestRelay;

/// Generous bound for anything that should happen promptly on localhost.
const PROMPT: Duration = Duration::from_secs(30);

fn config() -> DilationConfig {
    DilationConfig {
        advertise_addresses: Some(vec!["127.0.0.1".parse().unwrap()]),
        relay_delay: Duration::from_millis(200),
        ..DilationConfig::default()
    }
}

/// Two established wormholes on `server`, dilation advertised on both (or only on `a`).
async fn wormholes(server: &MockMailbox, b_can_dilate: bool) -> (Wormhole, Wormhole) {
    let mut config_a = WormholeConfig::new(server.url());
    dilation::enable(&mut config_a);
    let mut config_b = WormholeConfig::new(server.url());
    if b_can_dilate {
        dilation::enable(&mut config_b);
    }
    let pending = Wormhole::create(config_a, 2).await.unwrap();
    let code = pending.code().to_owned();
    let (a, b) = tokio::join!(pending.establish(), Wormhole::join(config_b, &code));
    (a.unwrap(), b.unwrap())
}

/// Two dilated peers with the given configs, connected.
async fn dilated_pair(a: DilationConfig, b: DilationConfig) -> (MockMailbox, Dilated, Dilated) {
    let server = MockMailbox::start().await;
    let (wa, wb) = wormholes(&server, true).await;
    let (da, db) = tokio::join!(dilation::dilate(wa, a), dilation::dilate(wb, b));
    let (da, db) = (da.unwrap(), db.unwrap());
    within(async { tokio::try_join!(da.when_dilated(), db.when_dilated()).unwrap() }).await;
    (server, da, db)
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(PROMPT, future)
        .await
        .expect("timed out")
}

/// Accepts every `name` subchannel on `peer` and echoes it back until EOF, then closes.
async fn serve_echo(peer: &Dilated, name: &str) {
    let mut listener = peer.listen(name).await.unwrap();
    tokio::spawn(async move {
        while let Some(channel) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(channel);
                tokio::io::copy(&mut read, &mut write).await.unwrap();
                write.shutdown().await.unwrap();
            });
        }
    });
}

/// Writes `data` and closes, while reading everything back; returns what came back.
async fn round_trip(channel: Subchannel, data: Vec<u8>) -> Vec<u8> {
    let (mut read, mut write) = tokio::io::split(channel);
    let writer = tokio::spawn(async move {
        write.write_all(&data).await.unwrap();
        write.shutdown().await.unwrap();
    });
    let mut back = Vec::new();
    read.read_to_end(&mut back).await.unwrap();
    writer.await.unwrap();
    back
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn role(peer: &Dilated) -> Role {
    peer.status()
        .borrow()
        .role
        .expect("role known once dilated")
}

#[tokio::test]
async fn subchannel_echo_both_directions() {
    let (_server, a, b) = dilated_pair(config(), config()).await;
    assert_ne!(role(&a), role(&b));
    serve_echo(&a, "echo").await;
    serve_echo(&b, "echo").await;
    // Each side opens one, so both the leader's (odd) and the follower's (even) ids are used.
    let (from_a, from_b) = tokio::join!(a.open("echo"), b.open("echo"));
    let (from_a, from_b) = (from_a.unwrap(), from_b.unwrap());
    assert_ne!(from_a.id() % 2, from_b.id() % 2);
    assert_eq!(from_a.subprotocol(), "echo");
    let (x, y) = within(async {
        tokio::join!(
            round_trip(from_a, b"hello from a".to_vec()),
            round_trip(from_b, b"hello from b".to_vec())
        )
    })
    .await;
    assert_eq!(x, b"hello from a");
    assert_eq!(y, b"hello from b");
    let connection = a.status().borrow().connection.clone().unwrap();
    assert!(connection.contains("tcp:127.0.0.1:"), "{connection}");
    within(a.close()).await.unwrap();
}

#[tokio::test]
async fn many_subchannels_at_once() {
    let (_server, a, b) = dilated_pair(config(), config()).await;
    serve_echo(&b, "echo").await;
    let mut tasks = Vec::new();
    for i in 0..60u8 {
        let channel = a.open("echo").await.unwrap();
        tasks.push(tokio::spawn(round_trip(
            channel,
            pattern(10_000 + i as usize * 997, i),
        )));
    }
    for (i, task) in tasks.into_iter().enumerate() {
        let back = within(task).await.unwrap();
        assert_eq!(back, pattern(10_000 + i * 997, i as u8), "subchannel {i}");
    }
}

#[tokio::test]
async fn large_transfer_with_backpressure() {
    // Small windows force many waits on both the send window and the receive buffer.
    let small = DilationConfig {
        send_window: 256 * 1024,
        receive_buffer: 128 * 1024,
        ..config()
    };
    let (_server, a, b) = dilated_pair(small.clone(), small).await;
    let mut listener = b.listen("bulk").await.unwrap();
    let data = pattern(24 * 1024 * 1024, 7);
    let expected = Sha256::digest(&data);
    let sender = tokio::spawn({
        let mut channel = a.open("bulk").await.unwrap();
        async move {
            channel.write_all(&data).await.unwrap();
            channel.shutdown().await.unwrap();
            channel // keep it alive until the reader is done
        }
    });
    let mut channel = within(listener.accept()).await.unwrap();
    let (count, digest) = within(read_digest(&mut channel)).await;
    assert_eq!(count, 24 * 1024 * 1024);
    assert_eq!(digest, expected.to_vec());
    drop(sender.await.unwrap());
}

async fn read_digest(channel: &mut (impl AsyncRead + Unpin)) -> (usize, Vec<u8>) {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 50_000];
    let mut count = 0;
    loop {
        let n = channel.read(&mut buf).await.unwrap();
        if n == 0 {
            return (count, hasher.finalize().to_vec());
        }
        count += n;
        hasher.update(&buf[..n]);
    }
}

/// Writes `data` in paced chunks (so the transfer spans the kills) and closes, while
/// reading everything back; returns what came back.
async fn paced_round_trip(channel: Subchannel, data: Vec<u8>) -> Vec<u8> {
    let (mut read, mut write) = tokio::io::split(channel);
    let writer = tokio::spawn(async move {
        for chunk in data.chunks(64 * 1024) {
            write.write_all(chunk).await.unwrap();
            tokio::time::sleep(Duration::from_millis(4)).await;
        }
        write.shutdown().await.unwrap();
    });
    let mut back = Vec::new();
    read.read_to_end(&mut back).await.unwrap();
    writer.await.unwrap();
    back
}

/// Kills the connection several times mid-stream from the leader's or the follower's side
/// and checks that every byte arrives exactly once, in order, both ways.
async fn survive_kills(kill_from_leader: bool) {
    let small = DilationConfig {
        send_window: 512 * 1024,
        ..config()
    };
    let (_server, a, b) = dilated_pair(small.clone(), small).await;
    serve_echo(&b, "echo").await;
    let killer = if (role(&a) == Role::Leader) == kill_from_leader {
        &a
    } else {
        &b
    };
    let data = pattern(12 * 1024 * 1024, 3);
    let channel = a.open("echo").await.unwrap();
    let transfer = tokio::spawn(paced_round_trip(channel, data.clone()));
    let mut status = a.status();
    for kill in 1..=3u64 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!transfer.is_finished(), "kill {kill} must land mid-stream");
        killer.kill_connection_for_tests();
        within(status.wait_for(|s| s.connections_made > kill && s.connection.is_some()))
            .await
            .unwrap();
    }
    assert!(
        !transfer.is_finished(),
        "the transfer must outlast the kills"
    );
    let back = within(transfer).await.unwrap();
    assert_eq!(back.len(), data.len());
    assert!(back == data, "echoed bytes differ after reconnections");
    let s = a.status().borrow().clone();
    assert!(s.generation >= 4, "{s:?}");
    assert!(s.last_loss.is_some() || killer.status().borrow().last_loss.is_some());
}

#[tokio::test]
async fn reconnects_without_loss_when_leader_drops_the_connection() {
    survive_kills(true).await;
}

#[tokio::test]
async fn reconnects_without_loss_when_follower_drops_the_connection() {
    survive_kills(false).await;
}

#[tokio::test]
async fn relay_only_connection() {
    let relay = TestRelay::start().await.unwrap();
    let relayed = DilationConfig {
        listen: false,
        ..config()
    }
    .with_relay(&relay.url())
    .unwrap();
    let (_server, a, b) = dilated_pair(relayed.clone(), relayed).await;
    let connection = a.status().borrow().connection.clone().unwrap();
    assert!(connection.starts_with("->relay:"), "{connection}");
    assert!(relay.pairs() >= 1);
    serve_echo(&b, "echo").await;
    let back = within(round_trip(
        a.open("echo").await.unwrap(),
        pattern(300_000, 1),
    ))
    .await;
    assert_eq!(back, pattern(300_000, 1));
}

#[tokio::test]
async fn half_close_lets_the_other_side_answer() {
    let (_server, a, b) = dilated_pair(config(), config()).await;
    let mut listener = b.listen("ask").await.unwrap();
    let mut asker = a.open("ask").await.unwrap();
    asker.write_all(b"question").await.unwrap();
    asker.shutdown().await.unwrap();
    assert!(
        asker.write_all(b"more").await.is_err(),
        "no writes after shutdown"
    );
    let mut answerer = within(listener.accept()).await.unwrap();
    let mut question = Vec::new();
    within(answerer.read_to_end(&mut question)).await.unwrap();
    assert_eq!(question, b"question");
    answerer.write_all(b"answer").await.unwrap(); // still allowed: only the peer closed
    answerer.shutdown().await.unwrap();
    let mut answer = Vec::new();
    within(asker.read_to_end(&mut answer)).await.unwrap();
    assert_eq!(answer, b"answer");
}

#[tokio::test]
async fn opens_before_listen_wait_for_the_listener() {
    let (_server, a, b) = dilated_pair(config(), config()).await;
    let mut early = a.open("later").await.unwrap();
    early
        .write_all(b"queued before anyone listened")
        .await
        .unwrap();
    early.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut listener = b.listen("later").await.unwrap();
    assert!(matches!(
        b.listen("later").await,
        Err(DilationError::AlreadyListening(_))
    ));
    let mut channel = within(listener.accept()).await.unwrap();
    let mut got = Vec::new();
    within(channel.read_to_end(&mut got)).await.unwrap();
    assert_eq!(got, b"queued before anyone listened");
}

#[tokio::test]
async fn peer_without_dilation_is_refused() {
    let server = MockMailbox::start().await;
    let (a, _b) = wormholes(&server, false).await;
    assert!(matches!(
        dilation::dilate(a, config()).await,
        Err(DilationError::PeerCannotDilate)
    ));
}

#[tokio::test]
async fn close_fails_outstanding_subchannels() {
    let (_server, a, b) = dilated_pair(config(), config()).await;
    let _listener = b.listen("x").await.unwrap();
    let mut channel = a.open("x").await.unwrap();
    within(a.close()).await.unwrap();
    let mut buf = [0u8; 4];
    assert!(channel.read(&mut buf).await.is_err());
    assert!(channel.write_all(b"late").await.is_err());
}

/// A minimal transit relay whose existing pairs can be frozen: bytes stop flowing but the
/// sockets stay open, like a NAT that silently dropped its mapping. Only the leader's
/// keepalive can notice that.
struct FreezableRelay {
    url: String,
    /// Pairs with an index below this stop forwarding.
    frozen_below: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    pairs: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl FreezableRelay {
    async fn start() -> FreezableRelay {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("tcp:127.0.0.1:{}", listener.local_addr().unwrap().port());
        let frozen_below = Arc::new(AtomicUsize::new(0));
        let pairs = Arc::new(AtomicUsize::new(0));
        let (frozen, count) = (frozen_below.clone(), pairs.clone());
        tokio::spawn(async move {
            let waiting = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::<
                String,
                (tokio::net::TcpStream, String),
            >::new()));
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (waiting, frozen, count) = (waiting.clone(), frozen.clone(), count.clone());
                tokio::spawn(async move {
                    let line = read_line(&mut stream).await;
                    let mut words = line.split_whitespace().skip(2);
                    let token = words.next().unwrap_or_default().to_owned();
                    let side = words.nth(2).unwrap_or_default().to_owned();
                    let mut waiting = waiting.lock().await;
                    match waiting.remove(&token) {
                        Some((mut other, other_side)) if other_side != side => {
                            drop(waiting);
                            let index = count.fetch_add(1, Ordering::SeqCst);
                            stream.write_all(b"ok\n").await.unwrap();
                            other.write_all(b"ok\n").await.unwrap();
                            let (ra, wa) = stream.into_split();
                            let (rb, wb) = other.into_split();
                            tokio::spawn(pipe(ra, wb, index, frozen.clone()));
                            tokio::spawn(pipe(rb, wa, index, frozen));
                        }
                        _ => {
                            waiting.insert(token, (stream, side));
                        }
                    }
                });
            }
        });
        FreezableRelay {
            url,
            frozen_below,
            pairs,
        }
    }

    fn freeze_existing(&self) {
        use std::sync::atomic::Ordering;
        self.frozen_below
            .store(self.pairs.load(Ordering::SeqCst), Ordering::SeqCst);
    }
}

async fn read_line(stream: &mut tokio::net::TcpStream) -> String {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while stream.read_exact(&mut byte).await.is_ok() && byte[0] != b'\n' {
        line.push(byte[0]);
    }
    String::from_utf8_lossy(&line).into_owned()
}

async fn pipe(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    index: usize,
    frozen_below: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        if index < frozen_below.load(std::sync::atomic::Ordering::SeqCst) {
            // Frozen: swallow everything from now on, keep both sockets open.
            std::future::pending::<()>().await;
        }
        if to.write_all(&buf[..n]).await.is_err() {
            return;
        }
    }
}

#[tokio::test]
async fn leader_keepalive_replaces_a_silently_dead_connection() {
    let relay = FreezableRelay::start().await;
    let quick = DilationConfig {
        listen: false,
        ping_interval: Duration::from_millis(200),
        ..config()
    }
    .with_relay(&relay.url)
    .unwrap();
    let (_server, a, b) = dilated_pair(quick.clone(), quick).await;
    serve_echo(&b, "echo").await;
    let channel = a.open("echo").await.unwrap();
    let transfer = tokio::spawn(paced_round_trip(channel, pattern(4 * 1024 * 1024, 9)));
    tokio::time::sleep(Duration::from_millis(100)).await;
    relay.freeze_existing();
    let mut status = a.status();
    within(status.wait_for(|s| s.connections_made >= 2 && s.connection.is_some()))
        .await
        .unwrap();
    let back = within(transfer).await.unwrap();
    assert!(back == pattern(4 * 1024 * 1024, 9));
    let leader = if role(&a) == Role::Leader { &a } else { &b };
    let loss = leader.status().borrow().last_loss.clone();
    assert_eq!(loss.as_deref(), Some("no traffic for two ping intervals"));
}

/// Finding r2#3: an OPEN refused because too many opens are already waiting must not leave
/// an orphan that buffers data nobody can read. Data on the refused channel (sent before
/// its sender saw the refusal) used to fill its buffer and pause the whole connection, so
/// an unrelated subchannel never got through.
#[tokio::test]
async fn refused_open_cannot_stall_other_subchannels() {
    const PENDING_CAP: usize = 256; // the manager's MAX_PENDING_OPENS
    let small = DilationConfig {
        receive_buffer: 4 * 1024,
        ..config()
    };
    let (_server, a, b) = dilated_pair(small.clone(), small).await;
    let mut waiting = Vec::new();
    for _ in 0..PENDING_CAP {
        waiting.push(b.open("nobody-listens").await.unwrap());
    }
    // The peer refuses this one, but our half-close side may still write.
    let mut refused = b.open("nobody-listens").await.unwrap();
    refused.write_all(&pattern(64 * 1024, 7)).await.unwrap();

    serve_echo(&a, "echo").await;
    let data = pattern(100_000, 3);
    let back = tokio::time::timeout(Duration::from_secs(10), async {
        round_trip(b.open("echo").await.unwrap(), data.clone()).await
    })
    .await
    .expect("an unrelated subchannel stalled behind the refused one");
    assert_eq!(back, data);
    drop(waiting);
}
