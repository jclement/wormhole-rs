//! The cryptographic framing of a dilated connection: the dilation key, the
//! `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s` handshake, and length-prefixed frames that each
//! hold one or more Noise messages.
//!
//! Upstream: `_dilation/connection.py` (`_Framer`, `_Record`) and `connector.py`
//! (`build_noise`, prologues). A frame is a 4-byte big-endian length followed by that many
//! bytes; after the handshake each frame is one record, encrypted as consecutive Noise
//! messages of at most 65535 bytes (65519 of plaintext), with no inner length fields. Noise
//! itself is `snow` (DESIGN.md §dilation, decision 9); the leader is the initiator, and no
//! Noise prologue is set (Python sets none).

use snow::{HandshakeState, StatelessTransportState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::DilationError;
use super::Role;
use crate::core::Wormhole;

/// The exact Noise protocol name Python uses.
pub const NOISE_PROTOCOL: &str = "Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s";
/// The largest Noise message (ciphertext), fixed by the Noise spec.
pub const NOISE_MAX_CIPHERTEXT: usize = 65535;
/// The largest plaintext one Noise message carries (the rest is the 16-byte tag).
pub const NOISE_MAX_PAYLOAD: usize = NOISE_MAX_CIPHERTEXT - 16;
/// What the leader sends first on every connection, after any relay handshake.
pub const PROLOGUE_LEADER: &[u8] = b"Magic-Wormhole Dilation Handshake v1 Leader\n\n";
/// What the follower sends first.
pub const PROLOGUE_FOLLOWER: &[u8] = b"Magic-Wormhole Dilation Handshake v1 Follower\n\n";
/// The largest frame we accept. The protocol allows 4 GiB; a peer could make us allocate
/// that much, so we refuse anything larger than this before reading it. Python never
/// chunks a subchannel write, so a Python application writing a huge buffer in one call
/// exceeds it; that ends dilation with [`DilationError::RecordTooLarge`] (finding r2#5)
/// rather than reconnecting, since the peer would replay the record forever. Real
/// applications (fowl, file transfer) write socket-sized chunks.
pub const MAX_FRAME_LEN: usize = 32 * 1024 * 1024;

/// The dilation key: `HKDF-SHA256(PAKE key, info = "dilation-v1")`, 32 bytes, as
/// upstream's `Dilator.got_verified_key`. Every connection of every generation uses it as
/// the Noise pre-shared key, and it also keys the relay token.
pub fn dilation_key(wormhole: &Wormhole) -> [u8; 32] {
    let key = wormhole.derive_key("dilation-v1", 32);
    key.try_into()
        .expect("derive_key returns the requested length")
}

/// A fresh Noise handshake for `role`. `fixed_ephemeral` pins the ephemeral private key
/// for known-answer tests; production passes `None`.
pub fn handshake(
    role: Role,
    key: &[u8; 32],
    fixed_ephemeral: Option<&[u8; 32]>,
) -> Result<HandshakeState, DilationError> {
    let params = NOISE_PROTOCOL.parse().map_err(noise_error)?;
    let mut builder = snow::Builder::new(params)
        .psk(0, key)
        .map_err(noise_error)?;
    if let Some(ephemeral) = fixed_ephemeral {
        builder = builder.fixed_ephemeral_key_for_testing_only(ephemeral);
    }
    match role {
        Role::Leader => builder.build_initiator(),
        Role::Follower => builder.build_responder(),
    }
    .map_err(noise_error)
}

/// Writes the next handshake message (no payload) and returns it.
pub fn write_handshake(state: &mut HandshakeState) -> Result<Vec<u8>, DilationError> {
    let mut out = vec![0u8; NOISE_MAX_CIPHERTEXT];
    let len = state.write_message(&[], &mut out).map_err(noise_error)?;
    out.truncate(len);
    Ok(out)
}

/// Reads the peer's handshake message. Any payload is ignored, as Python ignores it.
pub fn read_handshake(state: &mut HandshakeState, message: &[u8]) -> Result<(), DilationError> {
    let mut payload = vec![0u8; NOISE_MAX_CIPHERTEXT];
    state
        .read_message(message, &mut payload)
        .map(drop)
        .map_err(|_| DilationError::Handshake("bad Noise handshake (wrong key?)".into()))
}

/// The two directions of an established Noise session, each with its own nonce counter, so
/// the reading and writing halves of a connection can live in different tasks.
pub fn split(state: HandshakeState) -> Result<(Sealer, Opener), DilationError> {
    let transport =
        std::sync::Arc::new(state.into_stateless_transport_mode().map_err(noise_error)?);
    Ok((
        Sealer {
            transport: transport.clone(),
            nonce: 0,
        },
        Opener {
            transport,
            nonce: 0,
        },
    ))
}

/// Encrypts outgoing records.
pub struct Sealer {
    transport: std::sync::Arc<StatelessTransportState>,
    nonce: u64,
}

impl Sealer {
    /// Encrypts `plaintext` as one frame body: consecutive Noise messages of at most
    /// [`NOISE_MAX_PAYLOAD`] plaintext bytes each (one empty message for an empty input).
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, DilationError> {
        let pieces = plaintext.len().div_ceil(NOISE_MAX_PAYLOAD).max(1);
        let mut out = vec![0u8; plaintext.len() + 16 * pieces];
        let mut written = 0;
        let mut chunks: Vec<&[u8]> = plaintext.chunks(NOISE_MAX_PAYLOAD).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        for chunk in chunks {
            written += self
                .transport
                .write_message(self.nonce, chunk, &mut out[written..])
                .map_err(noise_error)?;
            self.nonce += 1;
        }
        out.truncate(written);
        Ok(out)
    }
}

/// Decrypts incoming frames.
pub struct Opener {
    transport: std::sync::Arc<StatelessTransportState>,
    nonce: u64,
}

impl Opener {
    /// Decrypts one frame body: splits it into Noise messages of [`NOISE_MAX_CIPHERTEXT`]
    /// bytes (the last may be shorter) and joins their plaintexts. Fails on any bad tag.
    pub fn open(&mut self, frame: &[u8]) -> Result<Vec<u8>, DilationError> {
        let mut out = vec![0u8; frame.len()];
        let mut written = 0;
        for chunk in frame.chunks(NOISE_MAX_CIPHERTEXT) {
            written += self
                .transport
                .read_message(self.nonce, chunk, &mut out[written..])
                .map_err(|_| DilationError::Protocol("frame failed to decrypt".into()))?;
            self.nonce += 1;
        }
        if frame.is_empty() {
            return Err(DilationError::Protocol("empty frame".into()));
        }
        out.truncate(written);
        Ok(out)
    }
}

/// Writes one frame: 4-byte big-endian length, then `body`.
pub async fn write_frame<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    body: &[u8],
) -> std::io::Result<()> {
    let len = u32::try_from(body.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame too large"))?;
    let mut framed = Vec::with_capacity(4 + body.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(body);
    writer.write_all(&framed).await
}

/// Reads one frame body of at most `max` bytes. The length is checked before anything is
/// allocated, and the body is read in pieces so memory grows only with bytes that arrive.
pub async fn read_frame<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    max: usize,
) -> Result<Vec<u8>, DilationError> {
    let len = read_frame_len(reader, max).await?;
    read_frame_body(reader, len).await
}

/// Reads a frame's 4-byte length and checks it against `max` before anything is read.
pub async fn read_frame_len<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    max: usize,
) -> Result<usize, DilationError> {
    let mut len = [0u8; 4];
    reader
        .read_exact(&mut len)
        .await
        .map_err(|e| DilationError::io("reading a frame length", e))?;
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        return Err(DilationError::RecordTooLarge { len, limit: max });
    }
    Ok(len)
}

/// Reads a frame body whose (already checked) length is `len`, in pieces, so memory grows
/// only with bytes that arrive.
pub async fn read_frame_body<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    len: usize,
) -> Result<Vec<u8>, DilationError> {
    let mut body = Vec::with_capacity(len.min(NOISE_MAX_CIPHERTEXT));
    let mut limited = reader.take(len as u64);
    limited
        .read_to_end(&mut body)
        .await
        .map_err(|e| DilationError::io("reading a frame", e))?;
    if body.len() != len {
        return Err(DilationError::io(
            "reading a frame",
            std::io::ErrorKind::UnexpectedEof.into(),
        ));
    }
    Ok(body)
}

fn noise_error(err: snow::Error) -> DilationError {
    DilationError::Handshake(format!("noise: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/vectors/dilation.json")).unwrap()
    }

    fn unhex(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap()).unwrap()
    }

    fn key32(v: &Value) -> [u8; 32] {
        unhex(v).try_into().unwrap()
    }

    #[test]
    fn constants_match_python() {
        let v = vectors();
        assert_eq!(v["noise_protocol"], NOISE_PROTOCOL);
        assert_eq!(unhex(&v["prologue_leader"]), PROLOGUE_LEADER);
        assert_eq!(unhex(&v["prologue_follower"]), PROLOGUE_FOLLOWER);
        let derived = crate::core::crypto::derive_key(&unhex(&v["pake_key"]), b"dilation-v1", 32);
        assert_eq!(derived, unhex(&v["dilation_key"]));
    }

    /// Splits concatenated frames (length-prefixed) into their bodies.
    fn frames(mut bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while !bytes.is_empty() {
            let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
            out.push(bytes[4..4 + len].to_vec());
            bytes = &bytes[4 + len..];
        }
        out
    }

    /// Replays Python's whole L2 conversation (pinned ephemerals) and checks every byte both
    /// ways: what we would send equals what Python sent, and what Python sent decrypts.
    #[test]
    fn noise_conversation_matches_python() {
        let v = vectors();
        let key = key32(&v["dilation_key"]);
        let steps = v["connection"].as_array().unwrap();
        let bytes = |i: usize| unhex(&steps[i]["bytes"]);
        let mut leader =
            handshake(Role::Leader, &key, Some(&key32(&v["leader_ephemeral"]))).unwrap();
        let mut follower =
            handshake(Role::Follower, &key, Some(&key32(&v["follower_ephemeral"]))).unwrap();
        assert_eq!(bytes(0), PROLOGUE_LEADER);
        assert_eq!(bytes(1), PROLOGUE_FOLLOWER);

        let msg1 = write_handshake(&mut leader).unwrap();
        assert_eq!(frames(&bytes(2)), vec![msg1.clone()]);
        read_handshake(&mut follower, &msg1).unwrap();
        let msg2 = write_handshake(&mut follower).unwrap();
        let (mut f_seal, mut f_open) = split(follower).unwrap();
        let kcm = f_seal
            .seal(&crate::dilation::record::Record::Kcm.encode())
            .unwrap();
        assert_eq!(frames(&bytes(3)), vec![msg2.clone(), kcm.clone()]);
        read_handshake(&mut leader, &msg2).unwrap();
        let (mut l_seal, mut l_open) = split(leader).unwrap();
        assert_eq!(l_open.open(&kcm).unwrap(), vec![0]);

        // Every later step: our encryption of the decrypted plaintext reproduces Python's.
        for (i, step) in steps.iter().enumerate().skip(4) {
            let body = frames(&bytes(i)).pop().unwrap();
            let (seal, open) = match step["from"].as_str().unwrap() {
                "leader" => (&mut l_seal, &mut f_open),
                _ => (&mut f_seal, &mut l_open),
            };
            let plaintext = open.open(&body).unwrap();
            assert_eq!(
                seal.seal(&plaintext).unwrap(),
                body,
                "step {}",
                step["what"]
            );
            if let Some(len) = step["payload_len"].as_u64() {
                assert_eq!(plaintext.len(), len as usize + 9);
                assert!(
                    body.len() > NOISE_MAX_CIPHERTEXT,
                    "big record spans Noise messages"
                );
            }
        }
    }

    #[test]
    fn wrong_psk_fails_the_handshake() {
        let mut leader = handshake(Role::Leader, &[1; 32], None).unwrap();
        let mut follower = handshake(Role::Follower, &[2; 32], None).unwrap();
        let msg1 = write_handshake(&mut leader).unwrap();
        assert!(read_handshake(&mut follower, &msg1).is_err());
    }

    #[test]
    fn tampered_frames_fail_and_sizes_are_exact() {
        let key = [7; 32];
        let mut leader = handshake(Role::Leader, &key, None).unwrap();
        let mut follower = handshake(Role::Follower, &key, None).unwrap();
        read_handshake(&mut follower, &write_handshake(&mut leader).unwrap()).unwrap();
        read_handshake(&mut leader, &write_handshake(&mut follower).unwrap()).unwrap();
        let (mut seal, _) = split(leader).unwrap();
        let (_, mut open) = split(follower).unwrap();
        for len in [
            0,
            1,
            NOISE_MAX_PAYLOAD,
            NOISE_MAX_PAYLOAD + 1,
            3 * NOISE_MAX_PAYLOAD,
        ] {
            let plaintext = vec![0xab; len];
            let frame = seal.seal(&plaintext).unwrap();
            let pieces = len.div_ceil(NOISE_MAX_PAYLOAD).max(1);
            assert_eq!(frame.len(), len + 16 * pieces);
            assert_eq!(open.open(&frame).unwrap(), plaintext);
        }
        let mut frame = seal.seal(b"x").unwrap();
        frame[0] ^= 1;
        assert!(open.open(&frame).is_err());
        assert!(open.open(&[]).is_err());
    }

    #[tokio::test]
    async fn frames_are_length_checked_before_reading() {
        let mut ok = &b"\x00\x00\x00\x03abc"[..];
        assert_eq!(read_frame(&mut ok, 10).await.unwrap(), b"abc");
        let mut big = &b"\xff\xff\xff\xffabc"[..];
        assert!(matches!(
            read_frame(&mut big, 10).await,
            Err(DilationError::RecordTooLarge { limit: 10, .. })
        ));
        let mut short = &b"\x00\x00\x00\x05abc"[..];
        assert!(read_frame(&mut short, 10).await.is_err());
        let mut out = Vec::new();
        write_frame(&mut out, b"hi").await.unwrap();
        assert_eq!(out, b"\x00\x00\x00\x02hi");
    }
}
