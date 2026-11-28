//! The byte-exact handshakes that turn a fresh TCP connection into a transit connection.
//!
//! Every candidate connection (outbound direct, inbound, or via a relay) goes through:
//!
//! 1. relay only: we send `please relay <token> for side <side>\n`, the relay answers `ok\n`
//!    once the peer has connected with the same token;
//! 2. both sides send their handshake at once: `transit sender <hex> ready\n\n` or
//!    `transit receiver <hex> ready\n\n`, and each checks the other's byte for byte;
//! 3. the sender picks the first connection to get this far and writes `go\n` on it; the
//!    receiver waits for `go\n` (anything else, `nevermind\n` included, kills the connection).
//!
//! Because every expected message is known in advance, reading is a byte comparison rather
//! than line parsing: we never read more than the bytes still expected (so nothing that
//! belongs to the record stream is consumed), we hang up at the first wrong byte, and a peer
//! cannot make us buffer anything. The caller bounds the time with a timeout.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{TransitError, TransitKey, TransitRole};

/// What the sender writes on the winning connection.
pub const GO: &[u8] = b"go\n";
/// What the sender may write on losing connections before closing them. Receivers must not
/// depend on it (upstream says so too); we just close.
pub const NEVERMIND: &[u8] = b"nevermind\n";
/// The relay's answer once both sides have arrived with the same token.
pub const RELAY_OK: &[u8] = b"ok\n";

/// Length of the hex `side` in the relay line: 8 random bytes, as Python generates and as
/// the relay's `\w{16}` pattern demands.
pub const SIDE_HEX_LEN: usize = 16;

// ---- Message construction ----

/// `transit sender <hex(HKDF(key, "transit_sender"))> ready\n\n`.
pub fn sender_handshake(key: &TransitKey) -> Vec<u8> {
    handshake_line("sender", &key.derive(b"transit_sender"))
}

/// `transit receiver <hex(HKDF(key, "transit_receiver"))> ready\n\n`.
pub fn receiver_handshake(key: &TransitKey) -> Vec<u8> {
    handshake_line("receiver", &key.derive(b"transit_receiver"))
}

fn handshake_line(who: &str, id: &[u8; 32]) -> Vec<u8> {
    format!("transit {who} {} ready\n\n", hex::encode(id)).into_bytes()
}

/// `please relay <hex(HKDF(key, "transit_relay_token"))> for side <side>\n`. `side` is the
/// 16-hex-character random id of this transit instance.
pub fn relay_handshake(key: &TransitKey, side: &str) -> Vec<u8> {
    let token = hex::encode(key.derive(b"transit_relay_token"));
    format!("please relay {token} for side {side}\n").into_bytes()
}

/// The handshake we send for `role`.
pub fn our_handshake(key: &TransitKey, role: TransitRole) -> Vec<u8> {
    match role {
        TransitRole::Sender => sender_handshake(key),
        TransitRole::Receiver => receiver_handshake(key),
    }
}

/// The handshake we expect from the peer when we are `role`.
pub fn their_handshake(key: &TransitKey, role: TransitRole) -> Vec<u8> {
    match role {
        TransitRole::Sender => receiver_handshake(key),
        TransitRole::Receiver => sender_handshake(key),
    }
}

// ---- Exact-match reading ----

/// Incremental matcher for one expected message; the pure core of [`expect_exact`], kept
/// separate so it can be fuzzed without sockets.
#[derive(Debug)]
pub struct ExactMatch<'a> {
    expected: &'a [u8],
    matched: usize,
}

/// Result of feeding bytes to an [`ExactMatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchProgress {
    /// Everything so far matches; this many more bytes are expected.
    NeedMore(usize),
    /// The whole expected message has arrived.
    Done,
    /// Byte `at` (offset into the expected message) was wrong.
    Mismatch { at: usize },
}

impl<'a> ExactMatch<'a> {
    pub fn new(expected: &'a [u8]) -> Self {
        ExactMatch {
            expected,
            matched: 0,
        }
    }

    /// How many more bytes may be read without reading past the message.
    pub fn remaining(&self) -> usize {
        self.expected.len() - self.matched
    }

    /// Consumes `input`, which must be at most [`remaining`](Self::remaining) bytes long
    /// (longer input is a mismatch: it means the caller over-read).
    pub fn feed(&mut self, input: &[u8]) -> MatchProgress {
        if input.len() > self.remaining() {
            return MatchProgress::Mismatch {
                at: self.expected.len(),
            };
        }
        for &byte in input {
            if byte != self.expected[self.matched] {
                return MatchProgress::Mismatch { at: self.matched };
            }
            self.matched += 1;
        }
        match self.remaining() {
            0 => MatchProgress::Done,
            n => MatchProgress::NeedMore(n),
        }
    }
}

/// Reads exactly `expected` from `reader`, failing at the first byte that differs or on EOF.
/// `what` names the message in errors ("relay ok", "receiver handshake", ...).
///
/// No timeout here: the caller wraps the whole negotiation in one, so a silent peer costs at
/// most that long.
pub async fn expect_exact<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected: &[u8],
    what: &str,
) -> Result<(), TransitError> {
    let mut matcher = ExactMatch::new(expected);
    let mut buf = [0u8; 128];
    loop {
        let want = matcher.remaining().min(buf.len());
        if want == 0 {
            return Ok(());
        }
        let n = reader
            .read(&mut buf[..want])
            .await
            .map_err(|source| TransitError::io(format!("reading {what}"), source))?;
        if n == 0 {
            return Err(TransitError::Handshake(format!(
                "connection closed while waiting for {what}"
            )));
        }
        match matcher.feed(&buf[..n]) {
            MatchProgress::Done => return Ok(()),
            MatchProgress::NeedMore(_) => {}
            MatchProgress::Mismatch { at } => {
                return Err(mismatch_error(what, expected, at, &buf[..n]));
            }
        }
    }
}

/// Builds the error for a wrong byte. A divergence after the fixed `transit sender ` /
/// `transit receiver ` prefix means the peer speaks transit but derived a different key (or
/// has the same role as us), which is worth saying plainly.
fn mismatch_error(what: &str, expected: &[u8], at: usize, got: &[u8]) -> TransitError {
    let prefix_len = expected
        .iter()
        .skip(8)
        .position(|&b| b == b' ')
        .map(|p| p + 9)
        .unwrap_or(0);
    if expected.starts_with(b"transit ") && at >= prefix_len && prefix_len > 0 {
        return TransitError::Handshake(format!(
            "{what} did not match: the peer is using a different transit key"
        ));
    }
    let shown = String::from_utf8_lossy(&got[..got.len().min(32)]).into_owned();
    TransitError::Handshake(format!(
        "unexpected bytes instead of {what} (offset {at}): {shown:?}"
    ))
}

// ---- Whole-connection negotiation ----

/// Everything a candidate connection needs to negotiate, precomputed once per transit.
#[derive(Debug, Clone)]
pub struct Handshakes {
    pub role: TransitRole,
    pub ours: Vec<u8>,
    pub theirs: Vec<u8>,
    pub relay: Vec<u8>,
}

impl Handshakes {
    /// Precomputes the messages for `role` with `key`; `side` goes in the relay line.
    pub fn new(key: &TransitKey, role: TransitRole, side: &str) -> Self {
        Handshakes {
            role,
            ours: our_handshake(key, role),
            theirs: their_handshake(key, role),
            relay: relay_handshake(key, side),
        }
    }
}

/// Runs steps 1–2 (and, for the receiver, waits for `go`) on `stream`. On success the
/// stream is positioned exactly at the start of the record stream for the receiver, or
/// awaiting the sender's go/nevermind decision for the sender.
pub async fn negotiate<S>(
    stream: &mut S,
    handshakes: &Handshakes,
    via_relay: bool,
) -> Result<(), TransitError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if via_relay {
        write(stream, &handshakes.relay, "relay request").await?;
        expect_exact(stream, RELAY_OK, "relay ok").await?;
    }
    write(stream, &handshakes.ours, "our handshake").await?;
    let theirs_name = match handshakes.role {
        TransitRole::Sender => "receiver handshake",
        TransitRole::Receiver => "sender handshake",
    };
    expect_exact(stream, &handshakes.theirs, theirs_name).await?;
    if handshakes.role == TransitRole::Receiver {
        expect_exact(stream, GO, "go").await?;
    }
    Ok(())
}

async fn write<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
    what: &str,
) -> Result<(), TransitError> {
    stream
        .write_all(bytes)
        .await
        .map_err(|source| TransitError::io(format!("sending {what}"), source))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/vectors/transit.json"))
            .expect("vector file is valid JSON")
    }

    fn vector_key(v: &Value) -> TransitKey {
        TransitKey::from_slice(&hex::decode(v["transit_key"].as_str().expect("key")).expect("hex"))
            .expect("32 bytes")
    }

    fn vector_bytes(v: &Value, name: &str) -> Vec<u8> {
        hex::decode(v[name].as_str().expect(name)).expect("hex")
    }

    #[test]
    fn handshakes_match_python() {
        let v = vectors();
        let key = vector_key(&v);
        assert_eq!(sender_handshake(&key), vector_bytes(&v, "sender_handshake"));
        assert_eq!(
            receiver_handshake(&key),
            vector_bytes(&v, "receiver_handshake")
        );
        assert_eq!(
            relay_handshake(&key, v["side"].as_str().expect("side")),
            vector_bytes(&v, "relay_handshake")
        );
    }

    #[test]
    fn matcher_accepts_exact_input_in_pieces() {
        let mut m = ExactMatch::new(b"go\n");
        assert_eq!(m.feed(b"g"), MatchProgress::NeedMore(2));
        assert_eq!(m.feed(b"o\n"), MatchProgress::Done);
    }

    #[test]
    fn matcher_rejects_nevermind_at_first_byte() {
        let mut m = ExactMatch::new(GO);
        assert_eq!(m.feed(b"nev"), MatchProgress::Mismatch { at: 0 });
    }

    #[test]
    fn matcher_rejects_over_long_input() {
        let mut m = ExactMatch::new(b"ok\n");
        assert_eq!(m.feed(b"ok\nx"), MatchProgress::Mismatch { at: 3 });
    }

    #[tokio::test]
    async fn expect_exact_does_not_over_read() {
        let mut input: &[u8] = b"ok\nRECORD-BYTES";
        expect_exact(&mut input, RELAY_OK, "relay ok")
            .await
            .expect("ok matches");
        assert_eq!(
            input, b"RECORD-BYTES",
            "bytes after the message must be left for the record layer"
        );
    }

    #[tokio::test]
    async fn expect_exact_fails_on_eof_and_garbage() {
        let mut short: &[u8] = b"o";
        assert!(matches!(
            expect_exact(&mut short, RELAY_OK, "relay ok").await,
            Err(TransitError::Handshake(_))
        ));
        let mut wrong: &[u8] = b"impatient\n";
        let err = expect_exact(&mut wrong, RELAY_OK, "relay ok")
            .await
            .expect_err("garbage");
        assert!(
            err.to_string().contains("\"imp\""),
            "shows the bytes it got: {err}"
        );
    }

    #[tokio::test]
    async fn wrong_key_is_named_as_such() {
        let ours = TransitKey::new([1; 32]);
        let theirs = TransitKey::new([2; 32]);
        let sent = sender_handshake(&theirs);
        let mut input: &[u8] = &sent;
        let err = expect_exact(&mut input, &sender_handshake(&ours), "sender handshake")
            .await
            .expect_err("mismatch");
        assert!(err.to_string().contains("different transit key"), "{err}");
    }

    #[tokio::test]
    async fn negotiate_both_roles_over_a_pipe() {
        let key = TransitKey::new([7; 32]);
        let (mut a, mut b) = tokio::io::duplex(1024);
        let sender = Handshakes::new(&key, TransitRole::Sender, "0000000000000000");
        let receiver = Handshakes::new(&key, TransitRole::Receiver, "1111111111111111");
        let sender_side = async {
            negotiate(&mut a, &sender, false).await?;
            a.write_all(GO).await.map_err(|e| TransitError::io("go", e))
        };
        let (s, r) = tokio::join!(sender_side, negotiate(&mut b, &receiver, false));
        s.expect("sender negotiates");
        r.expect("receiver negotiates and sees go");
    }

    #[tokio::test]
    async fn receiver_refuses_nevermind() {
        let key = TransitKey::new([7; 32]);
        let receiver = Handshakes::new(&key, TransitRole::Receiver, "1111111111111111");
        let mut wire = sender_handshake(&key);
        wire.extend_from_slice(NEVERMIND);
        let (mut ours, mut peer) = tokio::io::duplex(1024);
        peer.write_all(&wire).await.expect("write");
        assert!(negotiate(&mut ours, &receiver, false).await.is_err());
    }

    proptest::proptest! {
        #[test]
        fn matcher_never_panics_and_only_accepts_the_message(input in proptest::collection::vec(proptest::num::u8::ANY, 0..200)) {
            let expected = b"transit receiver 00ff ready\n\n";
            let mut m = ExactMatch::new(expected);
            let mut accepted = false;
            for chunk in input.chunks(7) {
                let take = chunk.len().min(m.remaining());
                match m.feed(&chunk[..take]) {
                    MatchProgress::Done => { accepted = true; break; }
                    MatchProgress::Mismatch { .. } => break,
                    MatchProgress::NeedMore(_) => {}
                }
            }
            if accepted {
                proptest::prop_assert!(input.starts_with(expected));
            }
        }
    }
}
