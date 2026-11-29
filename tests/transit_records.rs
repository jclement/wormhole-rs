//! Tampering with the record stream between two `RecordPipe`s, through the public API only:
//! capture what an honest sender puts on the wire, alter it as an attacker on the path
//! could, and check the receiver refuses it rather than delivering altered or reordered data.

use std::io::Cursor;

use wormhole::transit::{
    ConnectionPath, PathKind, RecordPipe, TransitError, TransitKey, TransitRole,
};

const KEY: [u8; 32] = [42; 32];
/// Bytes before a record's payload: length (4) + nonce (24) + tag (16).
const HEADER: usize = 4 + 24 + 16;

fn path() -> ConnectionPath {
    ConnectionPath {
        kind: PathKind::Direct,
        remote: None,
        via_tor: false,
        inbound: false,
        description: "test".into(),
    }
}

/// What an honest sender writes for `records`, split into one frame per record.
async fn honest_frames(records: &[&[u8]]) -> Vec<Vec<u8>> {
    let (writer, mut wire) = tokio::io::duplex(1 << 20);
    let mut sender = RecordPipe::new(
        tokio::io::empty(),
        writer,
        TransitRole::Sender,
        &TransitKey::new(KEY),
        path(),
    );
    for record in records {
        sender.send_record(record).await.expect("send");
    }
    sender.close().await.expect("close");
    let mut bytes = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut wire, &mut bytes)
        .await
        .expect("read wire");
    records
        .iter()
        .map(|r| {
            let frame: Vec<u8> = bytes.drain(..HEADER + r.len()).collect();
            frame
        })
        .collect()
}

/// Feeds `wire` to a receiver and collects records until the first error.
async fn receive_all(wire: Vec<u8>) -> (Vec<Vec<u8>>, TransitError) {
    let mut receiver = RecordPipe::new(
        Cursor::new(wire),
        tokio::io::sink(),
        TransitRole::Receiver,
        &TransitKey::new(KEY),
        path(),
    );
    let mut got = Vec::new();
    loop {
        match receiver.receive_record().await {
            Ok(record) => got.push(record),
            Err(e) => return (got, e),
        }
    }
}

#[tokio::test]
async fn untouched_stream_is_delivered() {
    let frames = honest_frames(&[b"a", b"bb", b"ccc"]).await;
    let (got, end) = receive_all(frames.concat()).await;
    assert_eq!(got, vec![b"a".to_vec(), b"bb".to_vec(), b"ccc".to_vec()]);
    assert!(matches!(end, TransitError::Closed));
}

#[tokio::test]
async fn tampered_nonce_is_rejected() {
    let mut frames = honest_frames(&[b"first", b"second"]).await;
    frames[1][4 + 23] ^= 0x01; // last nonce byte of record 1: claims to be record 0
    let (got, end) = receive_all(frames.concat()).await;
    assert_eq!(got, vec![b"first".to_vec()]);
    assert!(
        matches!(end, TransitError::BadNonce { expected: 1, .. }),
        "{end}"
    );
}

#[tokio::test]
async fn reordered_records_are_rejected() {
    let mut frames = honest_frames(&[b"first", b"second"]).await;
    frames.swap(0, 1);
    let (got, end) = receive_all(frames.concat()).await;
    assert!(got.is_empty());
    assert!(
        matches!(end, TransitError::BadNonce { expected: 0, .. }),
        "{end}"
    );
}

#[tokio::test]
async fn dropped_record_is_rejected() {
    let frames = honest_frames(&[b"first", b"second", b"third"]).await;
    let (got, end) = receive_all([frames[0].clone(), frames[2].clone()].concat()).await;
    assert_eq!(got, vec![b"first".to_vec()]);
    assert!(
        matches!(end, TransitError::BadNonce { expected: 1, .. }),
        "{end}"
    );
}

#[tokio::test]
async fn flipped_ciphertext_bit_is_rejected() {
    let mut frames = honest_frames(&[b"payload"]).await;
    frames[0][HEADER] ^= 0x80;
    let (got, end) = receive_all(frames.concat()).await;
    assert!(got.is_empty());
    assert!(matches!(end, TransitError::Decrypt), "{end}");
}

#[tokio::test]
async fn truncated_stream_is_not_a_clean_close() {
    let frames = honest_frames(&[b"whole", b"cut short"]).await;
    let mut wire = frames.concat();
    wire.truncate(wire.len() - 3);
    let (got, end) = receive_all(wire).await;
    assert_eq!(got, vec![b"whole".to_vec()]);
    assert!(matches!(end, TransitError::Truncated), "{end}");
}
