//! An in-process transit relay that behaves like magic-wormhole-transit-relay's TCP side
//! (`transit_server.py` + `server_state.py`), for tests that need relay connections without
//! network or docker.
//!
//! The protocol it implements:
//!
//! - a client's first line (at most 1024 bytes, `\n`-terminated) must be
//!   `please relay <64 word chars> for side <16 word chars>` or the legacy
//!   `please relay <64 word chars>`; anything else gets `bad handshake\n` and a hang-up;
//! - the connection then waits for a partner with the same token and a different side (a
//!   legacy, side-less connection matches anything with the same token). Sending data before
//!   being paired gets `impatient\n` and a hang-up;
//! - when paired, both get `ok\n`, any other waiting connections for that token are dropped
//!   ("redundant"), and bytes are piped both ways;
//! - when either end disconnects, the other is closed too: the relay does not half-close.
//!
//! Like upstream, it never times out a lonely connection.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

/// Upstream's `TransitConnection.MAX_LENGTH`: the longest first line accepted.
const MAX_LINE_LEN: usize = 1024;
const TOKEN_LEN: usize = 64;
const SIDE_LEN: usize = 16;

/// What a client asked for in its first line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayRequest {
    pub token: String,
    /// `None` for the legacy form without `for side`.
    pub side: Option<String>,
}

/// Parses a first line (without its `\n`), exactly as upstream's two regexes do:
/// `^please relay (\w{64})$` and `^please relay (\w{64}) for side (\w{16})$`, where `\w`
/// on bytes is `[A-Za-z0-9_]`.
pub fn parse_relay_request(line: &[u8]) -> Option<RelayRequest> {
    let rest = line.strip_prefix(b"please relay ")?;
    let (token, rest) = split_word(rest, TOKEN_LEN)?;
    if rest.is_empty() {
        return Some(RelayRequest { token, side: None });
    }
    let rest = rest.strip_prefix(b" for side ")?;
    let (side, rest) = split_word(rest, SIDE_LEN)?;
    rest.is_empty().then_some(RelayRequest {
        token,
        side: Some(side),
    })
}

/// Takes exactly `len` word characters off the front of `input`, refusing if the next byte
/// is also a word character (so `\w{64}` cannot match a 65-character token).
fn split_word(input: &[u8], len: usize) -> Option<(String, &[u8])> {
    let is_word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    if input.len() < len || !input[..len].iter().all(is_word) {
        return None;
    }
    if input.get(len).is_some_and(is_word) {
        return None;
    }
    let word = String::from_utf8(input[..len].to_vec()).ok()?;
    Some((word, &input[len..]))
}

/// A connection waiting for its partner. The partner hands over its stream through `deliver`.
struct Waiting {
    id: u64,
    side: Option<String>,
    deliver: oneshot::Sender<TcpStream>,
}

#[derive(Default)]
struct Shared {
    pending: Mutex<HashMap<String, Vec<Waiting>>>,
    next_id: AtomicU64,
    /// Number of pairs ever made; lets tests assert the relay was (or was not) used.
    pairs: AtomicUsize,
}

/// A running relay on 127.0.0.1. Dropping it stops the listener and every connection.
pub struct TestRelay {
    address: SocketAddr,
    shared: Arc<Shared>,
    _tasks: JoinSet<()>,
}

impl TestRelay {
    /// Starts a relay on an ephemeral loopback port.
    pub async fn start() -> std::io::Result<TestRelay> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let shared = Arc::new(Shared::default());
        let mut tasks = JoinSet::new();
        tasks.spawn(accept_loop(listener, Arc::clone(&shared)));
        Ok(TestRelay {
            address,
            shared,
            _tasks: tasks,
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// This relay in the `tcp:host:port` syntax `TransitConfig::with_relay` takes.
    pub fn url(&self) -> String {
        format!("tcp:{}:{}", self.address.ip(), self.address.port())
    }

    /// How many connection pairs the relay has joined so far.
    pub fn pairs(&self) -> usize {
        self.shared.pairs.load(Ordering::SeqCst)
    }
}

/// Accepts connections forever; each runs in a task owned by this loop's `JoinSet`, so
/// aborting the loop (dropping the relay) tears all of them down.
async fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    connections.spawn(serve(stream, Arc::clone(&shared)));
                }
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

/// One client connection, from its first line to the end of relaying.
async fn serve(mut stream: TcpStream, shared: Arc<Shared>) {
    let Some(request) = read_request(&mut stream).await else {
        let _ = stream.write_all(b"bad handshake\n").await;
        return;
    };
    let id = shared.next_id.fetch_add(1, Ordering::SeqCst);
    match register(&shared, id, &request, stream) {
        Registered::Paired => {}
        Registered::Waiting(stream, partner) => {
            wait_for_partner(stream, partner, &shared, id, &request).await
        }
    }
}

/// Reads the first line one byte at a time, so nothing after the `\n` is consumed (upstream
/// treats such bytes as "impatient" data). `None` for an over-long, unterminated or invalid
/// line.
async fn read_request(stream: &mut TcpStream) -> Option<RelayRequest> {
    let mut line = Vec::with_capacity(160);
    loop {
        let byte = stream.read_u8().await.ok()?;
        if byte == b'\n' {
            return parse_relay_request(&line);
        }
        if line.len() == MAX_LINE_LEN {
            return None;
        }
        line.push(byte);
    }
}

enum Registered {
    /// We found a waiting partner and handed it our stream; it does the piping.
    Paired,
    /// No partner yet: wait on this receiver for one to hand us its stream.
    Waiting(TcpStream, oneshot::Receiver<TcpStream>),
}

/// Matches `stream` against the waiting connections for its token (upstream
/// `PendingRequests.register`), or queues it.
fn register(shared: &Shared, id: u64, request: &RelayRequest, mut stream: TcpStream) -> Registered {
    let mut pending = shared
        .pending
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let waiting = pending.entry(request.token.clone()).or_default();
    while let Some(index) = waiting
        .iter()
        .position(|w| sides_match(&w.side, &request.side))
    {
        let partner = waiting.remove(index);
        match partner.deliver.send(stream) {
            Ok(()) => {
                // Any other connections for this token are redundant: dropping their senders
                // makes them hang up.
                pending.remove(&request.token);
                shared.pairs.fetch_add(1, Ordering::SeqCst);
                return Registered::Paired;
            }
            // That partner already went away; take our stream back and keep looking.
            Err(returned) => stream = returned,
        }
    }
    let (deliver, receive) = oneshot::channel();
    waiting.push(Waiting {
        id,
        side: request.side.clone(),
        deliver,
    });
    Registered::Waiting(stream, receive)
}

/// Two requests may pair if either is legacy (no side) or their sides differ.
fn sides_match(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a != b,
        _ => true,
    }
}

/// Waits until a partner hands over its stream (then relays), the client sends data early
/// (impatient), the client hangs up (lonely), or the token's queue is dropped (redundant).
async fn wait_for_partner(
    mut stream: TcpStream,
    partner: oneshot::Receiver<TcpStream>,
    shared: &Shared,
    id: u64,
    request: &RelayRequest,
) {
    let mut probe = [0u8; 1];
    tokio::select! {
        delivered = partner => {
            if let Ok(other) = delivered {
                relay_pair(stream, other).await;
            }
        }
        read = stream.read(&mut probe) => {
            unregister(shared, id, &request.token);
            if matches!(read, Ok(n) if n > 0) {
                let _ = stream.write_all(b"impatient\n").await;
            }
        }
    }
}

fn unregister(shared: &Shared, id: u64, token: &str) {
    let mut pending = shared
        .pending
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(waiting) = pending.get_mut(token) {
        waiting.retain(|w| w.id != id);
        if waiting.is_empty() {
            pending.remove(token);
        }
    }
}

/// Sends `ok\n` to both ends and pipes bytes until either side finishes, then closes both.
async fn relay_pair(mut first: TcpStream, mut second: TcpStream) {
    if first.write_all(b"ok\n").await.is_err() || second.write_all(b"ok\n").await.is_err() {
        return;
    }
    let (mut first_read, mut first_write) = first.split();
    let (mut second_read, mut second_write) = second.split();
    tokio::select! {
        _ = tokio::io::copy(&mut first_read, &mut second_write) => {}
        _ = tokio::io::copy(&mut second_read, &mut first_write) => {}
    }
    let _ = first_write.shutdown().await;
    let _ = second_write.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn parses_both_request_forms() {
        let sided = format!("please relay {TOKEN} for side 0123456789abcdef");
        assert_eq!(
            parse_relay_request(sided.as_bytes()),
            Some(RelayRequest {
                token: TOKEN.into(),
                side: Some("0123456789abcdef".into())
            })
        );
        let legacy = format!("please relay {TOKEN}");
        assert_eq!(
            parse_relay_request(legacy.as_bytes()),
            Some(RelayRequest {
                token: TOKEN.into(),
                side: None
            })
        );
    }

    #[test]
    fn rejects_near_misses() {
        for line in [
            format!("please relay {TOKEN}x"),
            format!("please relay {}", &TOKEN[1..]),
            format!("please relay {TOKEN} for side 0123"),
            format!("please relay {TOKEN} for side 0123456789abcdef0"),
            format!("please relay {TOKEN} for side 0123456789abcde-"),
            format!("please  relay {TOKEN}"),
            format!("please relay {TOKEN} "),
            String::new(),
        ] {
            assert_eq!(parse_relay_request(line.as_bytes()), None, "{line:?}");
        }
    }

    #[test]
    fn side_rules() {
        let a = Some("a".to_string());
        let b = Some("b".to_string());
        assert!(sides_match(&a, &b));
        assert!(!sides_match(&a, &a));
        assert!(sides_match(&None, &a) && sides_match(&a, &None) && sides_match(&None, &None));
    }

    async fn client(relay: &TestRelay, line: &str) -> TcpStream {
        let mut stream = TcpStream::connect(relay.address())
            .await
            .expect("connect to relay");
        stream
            .write_all(line.as_bytes())
            .await
            .expect("write request");
        stream
    }

    async fn read_some(stream: &mut TcpStream, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await.expect("read");
        buf
    }

    #[tokio::test]
    async fn pairs_and_pipes_then_closes_the_partner() {
        let relay = TestRelay::start().await.expect("relay");
        let mut a = client(
            &relay,
            &format!("please relay {TOKEN} for side aaaaaaaaaaaaaaaa\n"),
        )
        .await;
        let mut b = client(
            &relay,
            &format!("please relay {TOKEN} for side bbbbbbbbbbbbbbbb\n"),
        )
        .await;
        assert_eq!(read_some(&mut a, 3).await, b"ok\n");
        assert_eq!(read_some(&mut b, 3).await, b"ok\n");
        a.write_all(b"hello").await.expect("write");
        assert_eq!(read_some(&mut b, 5).await, b"hello");
        b.write_all(b"back").await.expect("write");
        assert_eq!(read_some(&mut a, 4).await, b"back");
        drop(a);
        let mut rest = Vec::new();
        b.read_to_end(&mut rest)
            .await
            .expect("partner is closed, not reset");
        assert!(rest.is_empty());
        assert_eq!(relay.pairs(), 1);
    }

    #[tokio::test]
    async fn same_side_does_not_pair_and_bad_lines_are_refused() {
        let relay = TestRelay::start().await.expect("relay");
        let mut bad = client(&relay, "GET / HTTP/1.1\n").await;
        assert_eq!(read_some(&mut bad, 14).await, b"bad handshake\n");

        let line = format!("please relay {TOKEN} for side aaaaaaaaaaaaaaaa\n");
        let mut a1 = client(&relay, &line).await;
        let _a2 = client(&relay, &line).await;
        // Same side never pairs; data sent while waiting is impatient.
        a1.write_all(b"x").await.expect("write");
        assert_eq!(read_some(&mut a1, 10).await, b"impatient\n");
        assert_eq!(relay.pairs(), 0);
    }

    #[tokio::test]
    async fn legacy_requests_pair_with_anything() {
        let relay = TestRelay::start().await.expect("relay");
        let mut a = client(&relay, &format!("please relay {TOKEN}\n")).await;
        let mut b = client(
            &relay,
            &format!("please relay {TOKEN} for side bbbbbbbbbbbbbbbb\n"),
        )
        .await;
        assert_eq!(read_some(&mut a, 3).await, b"ok\n");
        assert_eq!(read_some(&mut b, 3).await, b"ok\n");
    }

    #[tokio::test]
    async fn redundant_connections_are_dropped_on_pairing() {
        let relay = TestRelay::start().await.expect("relay");
        let line_a = format!("please relay {TOKEN} for side aaaaaaaaaaaaaaaa\n");
        let mut a1 = client(&relay, &line_a).await;
        let mut a2 = client(&relay, &line_a).await;
        // Let both register before the partner arrives.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut b = client(
            &relay,
            &format!("please relay {TOKEN} for side bbbbbbbbbbbbbbbb\n"),
        )
        .await;
        assert_eq!(read_some(&mut b, 3).await, b"ok\n");
        // Exactly one of a1/a2 got "ok"; the other is closed with nothing.
        let mut outputs = Vec::new();
        for stream in [&mut a1, &mut a2] {
            let mut buf = [0u8; 3];
            let n = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buf))
                .await
                .expect("no hang")
                .unwrap_or(0);
            outputs.push(buf[..n].to_vec());
        }
        outputs.sort();
        assert_eq!(outputs, vec![b"".to_vec(), b"ok\n".to_vec()]);
    }

    proptest::proptest! {
        #[test]
        fn request_parser_never_panics(line in proptest::collection::vec(proptest::num::u8::ANY, 0..200)) {
            if let Some(request) = parse_relay_request(&line) {
                proptest::prop_assert_eq!(request.token.len(), TOKEN_LEN);
            }
        }
    }
}
