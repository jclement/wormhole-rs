//! Encrypted records: what flows over a transit connection once the handshake is done.
//!
//! Each record on the wire is
//!
//! ```text
//! u32 big-endian length || nonce (24 bytes) || Poly1305 tag (16) || XSalsa20 ciphertext
//! ```
//!
//! where `length` covers everything after itself, the nonce is a big-endian counter starting
//! at 0 for each direction, and nonce‖tag‖ciphertext is exactly PyNaCl's `SecretBox.encrypt`
//! output. The sender→receiver direction uses `HKDF(transit_key, "transit_record_sender_key")`,
//! the other direction `"transit_record_receiver_key"`.
//!
//! Safety properties, all checked before any allocation sized by the peer: the length must
//! hold at least a nonce and a tag and at most [`MAX_FRAME_LEN`]; the nonce must be exactly
//! the next one expected (a replayed, dropped or reordered record is fatal, as in Python).
//!
//! Performance: a record is written with one `write_all` of a buffer that is reused between
//! records and encrypted in place; a record is read into a buffer of exactly the plaintext
//! size and decrypted in place, so the plaintext is never copied.

use std::fmt;

use crypto_secretbox::aead::AeadInPlace;
use crypto_secretbox::aead::generic_array::GenericArray;
use crypto_secretbox::{KeyInit, Tag, XSalsa20Poly1305};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use super::{ConnectionPath, TransitError, TransitKey, TransitRole};

/// Size of the big-endian length prefix.
const LENGTH_PREFIX_LEN: usize = 4;
/// XSalsa20 nonce size.
const NONCE_LEN: usize = 24;
/// Poly1305 tag size.
const TAG_LEN: usize = 16;
/// Bytes of framing around each plaintext: nonce and tag (the length prefix is not counted
/// by the length field).
pub const RECORD_OVERHEAD: usize = NONCE_LEN + TAG_LEN;

/// The largest frame (nonce + tag + ciphertext) we accept from a peer. Python sends 16 KiB
/// file chunks and never sends more than 4 GiB, but has no limit of its own; 16 MiB is far
/// above any real sender and small enough that a hostile length cannot exhaust memory.
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// The largest plaintext [`RecordWriter::send_record`] will send: a frame we would accept.
pub const MAX_RECORD_LEN: usize = MAX_FRAME_LEN - RECORD_OVERHEAD;

/// Read buffer for the record stream. Large enough that a 16–256 KiB record arrives in a few
/// reads, so the 4-byte length prefix does not cost its own syscall.
const READ_BUFFER_LEN: usize = 256 * 1024;

/// A boxed reader or writer half: lets a pipe sit on a TCP stream in production and on an
/// in-memory duplex in tests, at the cost of one dynamic call per read or write.
type BoxedRead = Box<dyn AsyncRead + Send + Unpin>;
type BoxedWrite = Box<dyn AsyncWrite + Send + Unpin>;

/// Encodes record number `counter` as Python does: a 24-byte big-endian integer.
fn nonce_bytes(counter: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[NONCE_LEN - 8..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

/// The record keys for `role`: (key we encrypt with, key we decrypt with).
fn record_ciphers(key: &TransitKey, role: TransitRole) -> (XSalsa20Poly1305, XSalsa20Poly1305) {
    let sender = XSalsa20Poly1305::new(&key.derive(b"transit_record_sender_key").into());
    let receiver = XSalsa20Poly1305::new(&key.derive(b"transit_record_receiver_key").into());
    match role {
        TransitRole::Sender => (sender, receiver),
        TransitRole::Receiver => (receiver, sender),
    }
}

// ---- Writing ----

/// The sending half of a [`RecordPipe`].
pub struct RecordWriter {
    inner: BoxedWrite,
    cipher: XSalsa20Poly1305,
    next_nonce: u64,
    /// Reused frame buffer, so steady-state sending allocates nothing.
    frame: Vec<u8>,
}

impl RecordWriter {
    /// Encrypts `plaintext` as the next record and writes it. Fails if it is larger than
    /// [`MAX_RECORD_LEN`] (the peer would refuse it) or the connection fails.
    pub async fn send_record(&mut self, plaintext: &[u8]) -> Result<(), TransitError> {
        self.seal_frame(plaintext)?;
        self.inner
            .write_all(&self.frame)
            .await
            .map_err(|source| TransitError::io("sending a record", source))
    }

    /// Builds the wire frame for `plaintext` in `self.frame` and advances the nonce.
    fn seal_frame(&mut self, plaintext: &[u8]) -> Result<(), TransitError> {
        if plaintext.len() > MAX_RECORD_LEN {
            return Err(TransitError::RecordTooLarge {
                len: plaintext.len(),
                max: MAX_RECORD_LEN,
            });
        }
        let nonce = nonce_bytes(self.next_nonce);
        // u64 nonces cannot realistically run out (2^64 records), but never wrap silently.
        self.next_nonce = self
            .next_nonce
            .checked_add(1)
            .ok_or(TransitError::NonceExhausted)?;
        let frame_len = (RECORD_OVERHEAD + plaintext.len()) as u32; // < MAX_FRAME_LEN, fits
        let body_start = LENGTH_PREFIX_LEN + RECORD_OVERHEAD;
        self.frame.clear();
        self.frame.reserve(body_start + plaintext.len());
        self.frame.extend_from_slice(&frame_len.to_be_bytes());
        self.frame.extend_from_slice(&nonce);
        self.frame.extend_from_slice(&[0u8; TAG_LEN]); // tag placeholder, filled below
        self.frame.extend_from_slice(plaintext);
        let tag = self
            .cipher
            .encrypt_in_place_detached(
                GenericArray::from_slice(&nonce),
                b"",
                &mut self.frame[body_start..],
            )
            .map_err(|_| TransitError::Encrypt)?;
        self.frame[body_start - TAG_LEN..body_start].copy_from_slice(&tag);
        Ok(())
    }

    /// Flushes and shuts down the sending direction. The peer sees EOF after our last record.
    pub async fn close(&mut self) -> Result<(), TransitError> {
        self.inner
            .flush()
            .await
            .map_err(|source| TransitError::io("flushing records", source))?;
        self.inner
            .shutdown()
            .await
            .map_err(|source| TransitError::io("closing the connection", source))
    }
}

// ---- Reading ----

/// The receiving half of a [`RecordPipe`].
pub struct RecordReader {
    inner: BufReader<BoxedRead>,
    cipher: XSalsa20Poly1305,
    next_nonce: u64,
}

impl RecordReader {
    /// Reads, authenticates and decrypts the next record.
    ///
    /// Returns [`TransitError::Closed`] if the peer closed the connection cleanly between
    /// records; EOF inside a record is an I/O error (the stream was truncated).
    pub async fn receive_record(&mut self) -> Result<Vec<u8>, TransitError> {
        let frame_len = match self.read_length().await? {
            Some(len) => len,
            None => return Err(TransitError::Closed),
        };
        if frame_len < RECORD_OVERHEAD {
            return Err(TransitError::RecordTooSmall { len: frame_len });
        }
        if frame_len > MAX_FRAME_LEN {
            return Err(TransitError::RecordTooLarge {
                len: frame_len,
                max: MAX_FRAME_LEN,
            });
        }
        let mut nonce = [0u8; NONCE_LEN];
        self.read_exact(&mut nonce).await?;
        self.check_nonce(&nonce)?;
        let mut tag = Tag::default();
        self.read_exact(&mut tag).await?;
        let mut plaintext = vec![0u8; frame_len - RECORD_OVERHEAD];
        self.read_exact(&mut plaintext).await?;
        self.cipher
            .decrypt_in_place_detached(GenericArray::from_slice(&nonce), b"", &mut plaintext, &tag)
            .map_err(|_| TransitError::Decrypt)?;
        Ok(plaintext)
    }

    /// Reads the 4-byte length prefix, or `None` on a clean EOF before its first byte.
    async fn read_length(&mut self) -> Result<Option<usize>, TransitError> {
        let mut prefix = [0u8; LENGTH_PREFIX_LEN];
        let mut filled = 0;
        while filled < prefix.len() {
            let n = self
                .inner
                .read(&mut prefix[filled..])
                .await
                .map_err(|source| TransitError::io("reading a record length", source))?;
            if n == 0 && filled == 0 {
                return Ok(None);
            }
            if n == 0 {
                return Err(TransitError::Truncated);
            }
            filled += n;
        }
        Ok(Some(u32::from_be_bytes(prefix) as usize))
    }

    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), TransitError> {
        match self.inner.read_exact(buf).await {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(TransitError::Truncated),
            Err(source) => Err(TransitError::io("reading a record", source)),
        }
    }

    /// Accepts `nonce` only if it is exactly the next expected counter value.
    fn check_nonce(&mut self, nonce: &[u8; NONCE_LEN]) -> Result<(), TransitError> {
        if *nonce != nonce_bytes(self.next_nonce) {
            return Err(TransitError::BadNonce {
                expected: self.next_nonce,
                got: hex::encode(nonce),
            });
        }
        self.next_nonce = self
            .next_nonce
            .checked_add(1)
            .ok_or(TransitError::NonceExhausted)?;
        Ok(())
    }
}

// ---- The pipe ----

/// An established, authenticated, encrypted, ordered record stream to the peer.
///
/// Use [`send_record`](Self::send_record) / [`receive_record`](Self::receive_record)
/// directly, or [`into_split`](Self::into_split) to stream in both directions from separate
/// tasks (e.g. send file data while waiting for the receiver's ack).
pub struct RecordPipe {
    reader: RecordReader,
    writer: RecordWriter,
    path: ConnectionPath,
}

impl RecordPipe {
    /// Wraps an already-negotiated connection. `reader` must be positioned exactly at the
    /// first record (nothing of the record stream consumed by the handshake). `path` is only
    /// reported back via [`path`](Self::path).
    pub fn new<R, W>(
        reader: R,
        writer: W,
        role: TransitRole,
        key: &TransitKey,
        path: ConnectionPath,
    ) -> Self
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let (seal, open) = record_ciphers(key, role);
        let reader = RecordReader {
            inner: BufReader::with_capacity(READ_BUFFER_LEN, Box::new(reader) as BoxedRead),
            cipher: open,
            next_nonce: 0,
        };
        let writer = RecordWriter {
            inner: Box::new(writer),
            cipher: seal,
            next_nonce: 0,
            frame: Vec::new(),
        };
        RecordPipe {
            reader,
            writer,
            path,
        }
    }

    /// Encrypts and sends one record. See [`RecordWriter::send_record`].
    pub async fn send_record(&mut self, plaintext: &[u8]) -> Result<(), TransitError> {
        self.writer.send_record(plaintext).await
    }

    /// Receives and decrypts the next record. See [`RecordReader::receive_record`].
    pub async fn receive_record(&mut self) -> Result<Vec<u8>, TransitError> {
        self.reader.receive_record().await
    }

    /// How this pipe reached the peer (direct or relay, and the address), for the UI.
    pub fn path(&self) -> &ConnectionPath {
        &self.path
    }

    /// Splits into independently usable halves.
    pub fn into_split(self) -> (RecordReader, RecordWriter, ConnectionPath) {
        (self.reader, self.writer, self.path)
    }

    /// Flushes our side and closes the connection.
    pub async fn close(mut self) -> Result<(), TransitError> {
        self.writer.close().await
    }
}

impl fmt::Debug for RecordPipe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordPipe")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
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

    /// Feeds `wire` to a pipe for `role` and returns it (its writer goes nowhere useful).
    fn pipe_reading(wire: Vec<u8>, role: TransitRole, key: &TransitKey) -> RecordPipe {
        RecordPipe::new(
            std::io::Cursor::new(wire),
            tokio::io::sink(),
            role,
            key,
            ConnectionPath::for_tests(),
        )
    }

    fn frames(v: &Value, name: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
        v[name]
            .as_array()
            .expect("records")
            .iter()
            .map(|r| {
                let pt = hex::decode(r["plaintext"].as_str().expect("pt")).expect("hex");
                let frame = hex::decode(r["frame"].as_str().expect("frame")).expect("hex");
                (pt, frame)
            })
            .collect()
    }

    #[test]
    fn sealed_frames_match_python_byte_for_byte() {
        let v = vectors();
        let key = vector_key(&v);
        for (role, name) in [
            (TransitRole::Sender, "sender_records"),
            (TransitRole::Receiver, "receiver_records"),
        ] {
            let (seal, _) = record_ciphers(&key, role);
            let mut writer = RecordWriter {
                inner: Box::new(tokio::io::sink()),
                cipher: seal,
                next_nonce: 0,
                frame: Vec::new(),
            };
            for (pt, frame) in frames(&v, name) {
                writer.seal_frame(&pt).expect("seal");
                assert_eq!(writer.frame, frame, "{name}");
            }
        }
    }

    #[tokio::test]
    async fn opens_python_frames() {
        let v = vectors();
        let key = vector_key(&v);
        // The receiver reads what the sender sealed (sender_records), and vice versa.
        for (role, name) in [
            (TransitRole::Receiver, "sender_records"),
            (TransitRole::Sender, "receiver_records"),
        ] {
            let all = frames(&v, name);
            let wire: Vec<u8> = all.iter().flat_map(|(_, f)| f.clone()).collect();
            let mut pipe = pipe_reading(wire, role, &key);
            for (pt, _) in &all {
                assert_eq!(&pipe.receive_record().await.expect("record"), pt);
            }
            assert!(matches!(
                pipe.receive_record().await,
                Err(TransitError::Closed)
            ));
        }
    }

    #[tokio::test]
    async fn rejects_skipped_and_replayed_nonces() {
        let v = vectors();
        let key = vector_key(&v);
        let all = frames(&v, "sender_records");
        let skipped: Vec<u8> = [&all[0].1, &all[2].1]
            .into_iter()
            .flatten()
            .copied()
            .collect();
        let mut pipe = pipe_reading(skipped, TransitRole::Receiver, &key);
        pipe.receive_record().await.expect("record 0");
        assert!(matches!(
            pipe.receive_record().await,
            Err(TransitError::BadNonce { expected: 1, .. })
        ));

        let replayed: Vec<u8> = [&all[0].1, &all[0].1]
            .into_iter()
            .flatten()
            .copied()
            .collect();
        let mut pipe = pipe_reading(replayed, TransitRole::Receiver, &key);
        pipe.receive_record().await.expect("record 0");
        assert!(matches!(
            pipe.receive_record().await,
            Err(TransitError::BadNonce { .. })
        ));
    }

    #[tokio::test]
    async fn rejects_wrong_direction_key() {
        let v = vectors();
        let key = vector_key(&v);
        let wire = frames(&v, "sender_records")[0].1.clone();
        // A sender reading the sender's own records uses the receiver key: must not decrypt.
        let mut pipe = pipe_reading(wire, TransitRole::Sender, &key);
        assert!(matches!(
            pipe.receive_record().await,
            Err(TransitError::Decrypt)
        ));
    }

    #[tokio::test]
    async fn rejects_bad_lengths_before_allocating() {
        let key = TransitKey::new([0; 32]);
        let mut huge = pipe_reading(vec![0xff, 0xff, 0xff, 0xff], TransitRole::Receiver, &key);
        assert!(matches!(
            huge.receive_record().await,
            Err(TransitError::RecordTooLarge { .. })
        ));
        let mut tiny = pipe_reading(vec![0, 0, 0, 39], TransitRole::Receiver, &key);
        assert!(matches!(
            tiny.receive_record().await,
            Err(TransitError::RecordTooSmall { len: 39 })
        ));
        let mut truncated = pipe_reading(vec![0, 0], TransitRole::Receiver, &key);
        assert!(matches!(
            truncated.receive_record().await,
            Err(TransitError::Truncated)
        ));
        let mut cut_body = pipe_reading(vec![0, 0, 0, 100, 0, 0], TransitRole::Receiver, &key);
        assert!(matches!(
            cut_body.receive_record().await,
            Err(TransitError::Truncated)
        ));
    }

    #[tokio::test]
    async fn refuses_to_send_oversized_records() {
        let key = TransitKey::new([0; 32]);
        let mut pipe = pipe_reading(Vec::new(), TransitRole::Sender, &key);
        let big = vec![0u8; MAX_RECORD_LEN + 1];
        assert!(matches!(
            pipe.send_record(&big).await,
            Err(TransitError::RecordTooLarge { .. })
        ));
    }

    /// A connected sender/receiver pair over an in-memory pipe.
    fn pair(key: &TransitKey) -> (RecordPipe, RecordPipe) {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        (
            RecordPipe::new(
                ar,
                aw,
                TransitRole::Sender,
                key,
                ConnectionPath::for_tests(),
            ),
            RecordPipe::new(
                br,
                bw,
                TransitRole::Receiver,
                key,
                ConnectionPath::for_tests(),
            ),
        )
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

        #[test]
        fn records_round_trip(records in proptest::collection::vec(proptest::collection::vec(proptest::num::u8::ANY, 0..3000), 0..12)) {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
            rt.block_on(async {
                let key = TransitKey::new([9; 32]);
                let (mut sender, mut receiver) = pair(&key);
                let send = async {
                    for r in &records { sender.send_record(r).await.expect("send"); }
                    sender.close().await.expect("close");
                };
                let receive = async {
                    let mut got = Vec::new();
                    loop {
                        match receiver.receive_record().await {
                            Ok(r) => got.push(r),
                            Err(TransitError::Closed) => break,
                            Err(e) => panic!("unexpected error {e}"),
                        }
                    }
                    got
                };
                let ((), got) = tokio::join!(send, receive);
                assert_eq!(got, records);
            });
        }

        #[test]
        fn garbage_never_panics_or_decrypts(wire in proptest::collection::vec(proptest::num::u8::ANY, 0..600)) {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
            rt.block_on(async {
                let key = TransitKey::new([3; 32]);
                let mut pipe = pipe_reading(wire, TransitRole::Receiver, &key);
                // Random bytes cannot forge a Poly1305 tag; whatever happens, it is an error.
                assert!(pipe.receive_record().await.is_err());
            });
        }
    }
}
