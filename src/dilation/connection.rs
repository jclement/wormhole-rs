//! One L2 connection: take a fresh TCP stream (dialled or accepted), run Dilation's
//! handshake on it, and hand back an encrypted record channel once it is viable.
//!
//! The steps, from upstream `_dilation/connection.py`:
//!
//! 1. relay connections only: send `please relay <token> for side <side>\n`, expect `ok\n`
//!    (the token is keyed by the dilation key, the side is our dilation side);
//! 2. send our prologue (`... Leader\n\n` / `... Follower\n\n`), expect the other one;
//! 3. Noise `NNpsk0`: the leader writes the first handshake frame, the follower answers and
//!    immediately sends its key-confirmation record (KCM);
//! 4. the leader's connection is *viable* once the follower's KCM decrypts; the follower's
//!    is *selected* once the leader's KCM arrives (the leader sends it only on the one
//!    connection it picks).
//!
//! Step 4's leader half (sending the KCM) is the connector's decision, not ours.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use super::budget::{Budget, Charge};
use super::noise::{
    self, MAX_FRAME_LEN, NOISE_MAX_CIPHERTEXT, Opener, PROLOGUE_FOLLOWER, PROLOGUE_LEADER, Sealer,
};
use super::record::Record;
use super::{DilationError, Role};
use crate::transit::TransitKey;
use crate::transit::handshake::{RELAY_OK, expect_exact, relay_handshake};

/// The reading half of a connection's byte stream.
pub type BoxRead = Box<dyn AsyncRead + Send + Unpin>;
/// The writing half.
pub type BoxWrite = Box<dyn AsyncWrite + Send + Unpin>;

/// Everything one connection attempt needs to know.
#[derive(Clone)]
pub struct Params {
    pub role: Role,
    pub key: [u8; 32],
    /// Our dilation side (16 hex characters), sent to relays.
    pub side: String,
    /// Upper bound for the whole handshake on one connection.
    pub timeout: Duration,
}

/// A connection that finished the handshake: an encrypted record channel.
pub struct L2Connection {
    pub reader: RecordReader,
    pub writer: RecordWriter,
    /// Python's description style: `->tcp:host:port`, `->relay:tcp:host:port`, `<-tcp:ip:port`.
    pub description: String,
}

/// Decrypts and decodes incoming records.
pub struct RecordReader {
    stream: BoxRead,
    opener: Opener,
}

impl RecordReader {
    /// The next record, with the bytes it carries charged against `budget` (finding r2#1).
    /// Waits, without reading further, until the budget has room for the frame, so the
    /// frame in progress is bounded too. EOF, a bad frame and a malformed record are all
    /// errors: each ends the connection.
    pub async fn next_charged(
        &mut self,
        budget: &Budget,
    ) -> Result<(Record, Charge), DilationError> {
        let len = noise::read_frame_len(&mut self.stream, MAX_FRAME_LEN).await?;
        let mut charge = budget.reserve_frame(len).await?;
        let record = self.read_record(len).await?;
        charge.shrink_to(record.payload_len());
        Ok((record, charge))
    }

    /// The next record of at most `max` frame bytes, uncharged: for the handshake's KCM
    /// and for tests.
    pub async fn next_limited(&mut self, max: usize) -> Result<Record, DilationError> {
        let len = noise::read_frame_len(&mut self.stream, max).await?;
        self.read_record(len).await
    }

    /// The next record, uncharged, up to the usual frame limit (tests only).
    #[cfg(test)]
    pub async fn next(&mut self) -> Result<Record, DilationError> {
        self.next_limited(MAX_FRAME_LEN).await
    }

    async fn read_record(&mut self, len: usize) -> Result<Record, DilationError> {
        let frame = noise::read_frame_body(&mut self.stream, len).await?;
        let plaintext = self.opener.open(&frame)?;
        drop(frame);
        Record::parse(&plaintext).map_err(|e| DilationError::Protocol(e.to_string()))
    }
}

/// Encodes and encrypts outgoing records.
pub struct RecordWriter {
    stream: BoxWrite,
    sealer: Sealer,
}

impl RecordWriter {
    /// Sends one record as one frame.
    pub async fn send(&mut self, record: &Record) -> Result<(), DilationError> {
        let body = self.sealer.seal(&record.encode())?;
        noise::write_frame(&mut self.stream, &body)
            .await
            .map_err(|e| DilationError::io("writing a record", e))
    }

    /// The raw byte stream, for tests that send what no honest peer would.
    #[cfg(test)]
    pub fn stream_for_tests(&mut self) -> &mut BoxWrite {
        &mut self.stream
    }

    /// Flushes buffered bytes (a no-op for TCP, but cheap).
    pub async fn flush(&mut self) -> Result<(), DilationError> {
        self.stream
            .flush()
            .await
            .map_err(|e| DilationError::io("flushing", e))
    }
}

/// Runs the handshake on `stream` under `params.timeout`. `relay` is set for connections
/// to a transit relay. Returns once the connection is viable (leader) or selected
/// (follower); see the module docs.
pub async fn establish<S>(
    stream: S,
    params: &Params,
    relay: bool,
    description: String,
) -> Result<L2Connection, DilationError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    establish_with(stream, params, relay, description, None).await
}

/// [`establish`] with an optional pinned Noise ephemeral key, for known-answer tests.
pub async fn establish_with<S>(
    stream: S,
    params: &Params,
    relay: bool,
    description: String,
    fixed_ephemeral: Option<&[u8; 32]>,
) -> Result<L2Connection, DilationError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (read, write) = tokio::io::split(stream);
    let (mut read, mut write): (BoxRead, BoxWrite) = (Box::new(read), Box::new(write));
    let run = async {
        if relay {
            let token_key = TransitKey::new(params.key);
            write_all(&mut write, &relay_handshake(&token_key, &params.side)).await?;
            expect_exact(&mut read, RELAY_OK, "relay ok")
                .await
                .map_err(|e| DilationError::Handshake(e.to_string()))?;
        }
        let (ours, theirs) = match params.role {
            Role::Leader => (PROLOGUE_LEADER, PROLOGUE_FOLLOWER),
            Role::Follower => (PROLOGUE_FOLLOWER, PROLOGUE_LEADER),
        };
        write_all(&mut write, ours).await?;
        expect_exact(&mut read, theirs, "dilation prologue")
            .await
            .map_err(|e| DilationError::Handshake(e.to_string()))?;
        let (sealer, opener) =
            noise_handshake(&mut read, &mut write, params, fixed_ephemeral).await?;
        let mut reader = RecordReader {
            stream: read,
            opener,
        };
        let mut writer = RecordWriter {
            stream: write,
            sealer,
        };
        if params.role == Role::Follower {
            writer.send(&Record::Kcm).await?;
        }
        // A KCM is one byte; nothing larger is read before the connection is selected.
        match reader.next_limited(NOISE_MAX_CIPHERTEXT).await? {
            Record::Kcm => Ok(L2Connection {
                reader,
                writer,
                description,
            }),
            other => Err(DilationError::Protocol(format!(
                "expected a key confirmation, got {other:?}"
            ))),
        }
    };
    tokio::time::timeout(params.timeout, run)
        .await
        .map_err(|_| DilationError::Handshake("timed out".into()))?
}

/// The two Noise handshake messages, in the order the roles require.
async fn noise_handshake(
    read: &mut BoxRead,
    write: &mut BoxWrite,
    params: &Params,
    fixed_ephemeral: Option<&[u8; 32]>,
) -> Result<(Sealer, Opener), DilationError> {
    let mut state = noise::handshake(params.role, &params.key, fixed_ephemeral)?;
    match params.role {
        Role::Leader => {
            write_frame(write, &noise::write_handshake(&mut state)?).await?;
            let reply = noise::read_frame(read, NOISE_MAX_CIPHERTEXT).await?;
            noise::read_handshake(&mut state, &reply)?;
        }
        Role::Follower => {
            let first = noise::read_frame(read, NOISE_MAX_CIPHERTEXT).await?;
            noise::read_handshake(&mut state, &first)?;
            write_frame(write, &noise::write_handshake(&mut state)?).await?;
        }
    }
    noise::split(state)
}

async fn write_all(write: &mut BoxWrite, bytes: &[u8]) -> Result<(), DilationError> {
    write
        .write_all(bytes)
        .await
        .map_err(|e| DilationError::io("writing the handshake", e))
}

async fn write_frame(write: &mut BoxWrite, body: &[u8]) -> Result<(), DilationError> {
    noise::write_frame(write, body)
        .await
        .map_err(|e| DilationError::io("writing the handshake", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, duplex};

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/vectors/dilation.json")).unwrap()
    }

    fn unhex(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap()).unwrap()
    }

    fn params(role: Role, key: [u8; 32]) -> Params {
        Params {
            role,
            key,
            side: "0123456789abcdef".into(),
            timeout: Duration::from_secs(5),
        }
    }

    /// Our leader, fed Python's follower bytes, writes exactly Python's leader bytes.
    #[tokio::test]
    async fn leader_handshake_bytes_match_python() {
        let v = vectors();
        let key: [u8; 32] = unhex(&v["dilation_key"]).try_into().unwrap();
        let eph: [u8; 32] = unhex(&v["leader_ephemeral"]).try_into().unwrap();
        let steps = v["connection"].as_array().unwrap();
        let (ours, mut python) = duplex(1 << 20);
        let p = params(Role::Leader, key);
        let leader = tokio::spawn(async move {
            establish_with(ours, &p, false, "test".into(), Some(&eph)).await
        });
        python.write_all(&unhex(&steps[1]["bytes"])).await.unwrap();
        python.write_all(&unhex(&steps[3]["bytes"])).await.unwrap();
        let mut conn = leader.await.unwrap().unwrap();
        conn.writer.send(&Record::Kcm).await.unwrap();
        let expected: Vec<u8> = [0, 2, 4]
            .iter()
            .flat_map(|&i| unhex(&steps[i]["bytes"]))
            .collect();
        let mut got = vec![0u8; expected.len()];
        python.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected);
        // And it decodes Python's later follower records.
        python.write_all(&unhex(&steps[10]["bytes"])).await.unwrap();
        assert_eq!(
            conn.reader.next().await.unwrap(),
            Record::Pong([1, 2, 3, 4])
        );
    }

    /// Our follower, fed Python's leader bytes, writes exactly Python's follower bytes.
    #[tokio::test]
    async fn follower_handshake_bytes_match_python() {
        let v = vectors();
        let key: [u8; 32] = unhex(&v["dilation_key"]).try_into().unwrap();
        let eph: [u8; 32] = unhex(&v["follower_ephemeral"]).try_into().unwrap();
        let steps = v["connection"].as_array().unwrap();
        let (ours, mut python) = duplex(1 << 20);
        let p = params(Role::Follower, key);
        let follower = tokio::spawn(async move {
            establish_with(ours, &p, false, "test".into(), Some(&eph)).await
        });
        for i in [0, 2, 4] {
            python.write_all(&unhex(&steps[i]["bytes"])).await.unwrap();
        }
        let mut conn = follower.await.unwrap().unwrap();
        let expected: Vec<u8> = [1, 3]
            .iter()
            .flat_map(|&i| unhex(&steps[i]["bytes"]))
            .collect();
        let mut got = vec![0u8; expected.len()];
        python.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected);
        python.write_all(&unhex(&steps[5]["bytes"])).await.unwrap();
        assert_eq!(
            conn.reader.next().await.unwrap(),
            Record::Ping([1, 2, 3, 4])
        );
    }

    #[tokio::test]
    async fn relay_line_precedes_the_prologue() {
        let v = vectors();
        let key: [u8; 32] = unhex(&v["dilation_key"]).try_into().unwrap();
        let (ours, mut relay) = duplex(1 << 16);
        let p = params(Role::Leader, key);
        let task = tokio::spawn(async move { establish(ours, &p, true, "r".into()).await });
        let expected = unhex(&v["relay_handshake"]);
        let mut got = vec![0u8; expected.len()];
        relay.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected);
        relay.write_all(b"bad handshake\n").await.unwrap();
        assert!(matches!(
            task.await.unwrap(),
            Err(DilationError::Handshake(_))
        ));
    }

    #[tokio::test]
    async fn two_peers_connect_and_wrong_prologue_or_key_fails() {
        let key = [9u8; 32];
        let (a, b) = duplex(1 << 16);
        let (pl, mut pf) = (params(Role::Leader, key), params(Role::Follower, key));
        pf.timeout = Duration::from_millis(300);
        let (l, f) = tokio::join!(establish(a, &pl, false, "a".into()), async {
            // The follower is "selected" only once the leader sends its KCM.
            establish(b, &pf, false, "b".into()).await
        });
        // Without the leader's KCM the follower times out; the leader is viable.
        assert!(l.is_ok());
        assert!(f.is_err());

        let (a, b) = duplex(1 << 16);
        let (pl, pf) = (params(Role::Leader, key), params(Role::Follower, [8u8; 32]));
        let (l, f) = tokio::join!(
            establish(a, &pl, false, "a".into()),
            establish(b, &pf, false, "b".into())
        );
        assert!(l.is_err() && f.is_err());

        let (a, mut b) = duplex(1 << 16);
        let pl = params(Role::Leader, key);
        let task = tokio::spawn(async move { establish(a, &pl, false, "a".into()).await });
        b.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        assert!(matches!(
            task.await.unwrap(),
            Err(DilationError::Handshake(_))
        ));
    }
}
