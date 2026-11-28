//! The plaintext records carried inside each Noise-encrypted frame of a dilated connection:
//! KCM, PING, PONG, OPEN, DATA, CLOSE and ACK, each a one-byte tag plus big-endian fields.
//!
//! The byte layout is upstream's `_dilation/connection.py` (`encode_record`/`parse_record`),
//! which is what Python actually sends. It differs from `docs/dilation-protocol.rst` in two
//! places, and the code wins: the tags start at KCM = 0 (the doc's "L3 protocol" table is
//! off by one), and OPEN carries the subprotocol name as UTF-8 after its sequence number.
//! Known answers come from Python (`tests/vectors/dilation.json`).

use std::fmt;

const T_KCM: u8 = 0x00;
const T_PING: u8 = 0x01;
const T_PONG: u8 = 0x02;
const T_OPEN: u8 = 0x03;
const T_DATA: u8 = 0x04;
const T_CLOSE: u8 = 0x05;
const T_ACK: u8 = 0x06;

/// Bytes before a DATA payload: tag, subchannel id, sequence number.
pub const DATA_HEADER_LEN: usize = 9;

/// One decoded record. Sequence numbers (`seqnum`) belong to the reliable OPEN/DATA/CLOSE
/// stream of one direction; `scid` names a subchannel.
#[derive(Clone, PartialEq, Eq)]
pub enum Record {
    /// Key confirmation: the follower's first record, and the leader's "you are selected".
    Kcm,
    /// Liveness probe; answered by a PONG with the same id.
    Ping([u8; 4]),
    /// Answer to a PING.
    Pong([u8; 4]),
    /// Opens subchannel `scid` speaking `subprotocol`.
    Open {
        seqnum: u32,
        scid: u32,
        subprotocol: String,
    },
    /// Bytes for subchannel `scid`.
    Data {
        seqnum: u32,
        scid: u32,
        data: Vec<u8>,
    },
    /// The sender will write no more on subchannel `scid`.
    Close { seqnum: u32, scid: u32 },
    /// Retires every queued OPEN/DATA/CLOSE with a sequence number up to `seqnum`.
    Ack { seqnum: u32 },
}

/// A record the peer sent that we cannot decode. Always fatal for the connection: a
/// correctly encrypted frame with a bad record is a broken or hostile peer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("malformed dilation record: {0}")]
pub struct RecordError(pub &'static str);

impl Record {
    /// The sequence number of an OPEN/DATA/CLOSE, `None` for the unsequenced records.
    pub fn seqnum(&self) -> Option<u32> {
        match self {
            Record::Open { seqnum, .. }
            | Record::Data { seqnum, .. }
            | Record::Close { seqnum, .. } => Some(*seqnum),
            _ => None,
        }
    }

    /// The peer-chosen bytes this record carries and the manager may keep: a DATA payload
    /// (for the subchannel buffer) or an OPEN's subprotocol name (while it waits for a
    /// listener). What stays charged against the receive budget after parsing.
    pub fn payload_len(&self) -> usize {
        match self {
            Record::Data { data, .. } => data.len(),
            Record::Open { subprotocol, .. } => subprotocol.len(),
            _ => 0,
        }
    }

    /// The wire encoding: tag byte, then the fields.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        match self {
            Record::Kcm => out.push(T_KCM),
            Record::Ping(id) => {
                out.push(T_PING);
                out.extend_from_slice(id);
            }
            Record::Pong(id) => {
                out.push(T_PONG);
                out.extend_from_slice(id);
            }
            Record::Open {
                seqnum,
                scid,
                subprotocol,
            } => {
                push_header(&mut out, T_OPEN, *scid, *seqnum);
                out.extend_from_slice(subprotocol.as_bytes());
            }
            Record::Data { seqnum, scid, data } => {
                push_header(&mut out, T_DATA, *scid, *seqnum);
                out.extend_from_slice(data);
            }
            Record::Close { seqnum, scid } => push_header(&mut out, T_CLOSE, *scid, *seqnum),
            Record::Ack { seqnum } => {
                out.push(T_ACK);
                out.extend_from_slice(&seqnum.to_be_bytes());
            }
        }
        out
    }

    /// Decodes one record. Short records, unknown tags and non-UTF-8 subprotocol names are
    /// errors (Python raises on all three); bytes after a fixed-size record are ignored, as
    /// Python's slicing ignores them.
    pub fn parse(bytes: &[u8]) -> Result<Record, RecordError> {
        let (&tag, body) = bytes.split_first().ok_or(RecordError("empty record"))?;
        match tag {
            T_KCM => Ok(Record::Kcm),
            T_PING => Ok(Record::Ping(be4_bytes(body, 0)?)),
            T_PONG => Ok(Record::Pong(be4_bytes(body, 0)?)),
            T_OPEN => {
                let (scid, seqnum) = header(body)?;
                let subprotocol = std::str::from_utf8(&body[8..])
                    .map_err(|_| RecordError("subprotocol name is not UTF-8"))?
                    .to_owned();
                Ok(Record::Open {
                    seqnum,
                    scid,
                    subprotocol,
                })
            }
            T_DATA => {
                let (scid, seqnum) = header(body)?;
                Ok(Record::Data {
                    seqnum,
                    scid,
                    data: body[8..].to_vec(),
                })
            }
            T_CLOSE => {
                let (scid, seqnum) = header(body)?;
                Ok(Record::Close { seqnum, scid })
            }
            T_ACK => Ok(Record::Ack {
                seqnum: u32::from_be_bytes(be4_bytes(body, 0)?),
            }),
            _ => Err(RecordError("unknown record type")),
        }
    }

    /// The length of [`Record::encode`]'s output.
    pub fn encoded_len(&self) -> usize {
        match self {
            Record::Kcm => 1,
            Record::Ping(_) | Record::Pong(_) | Record::Ack { .. } => 5,
            Record::Open { subprotocol, .. } => DATA_HEADER_LEN + subprotocol.len(),
            Record::Data { data, .. } => DATA_HEADER_LEN + data.len(),
            Record::Close { .. } => DATA_HEADER_LEN,
        }
    }
}

/// Debug without dumping DATA payloads, which can be megabytes.
impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Record::Data { seqnum, scid, data } => f
                .debug_struct("Data")
                .field("seqnum", seqnum)
                .field("scid", scid)
                .field("len", &data.len())
                .finish(),
            Record::Kcm => f.write_str("Kcm"),
            Record::Ping(id) => write!(f, "Ping({})", hex::encode(id)),
            Record::Pong(id) => write!(f, "Pong({})", hex::encode(id)),
            Record::Open {
                seqnum,
                scid,
                subprotocol,
            } => write!(
                f,
                "Open {{ seqnum: {seqnum}, scid: {scid}, {subprotocol:?} }}"
            ),
            Record::Close { seqnum, scid } => {
                write!(f, "Close {{ seqnum: {seqnum}, scid: {scid} }}")
            }
            Record::Ack { seqnum } => write!(f, "Ack({seqnum})"),
        }
    }
}

fn push_header(out: &mut Vec<u8>, tag: u8, scid: u32, seqnum: u32) {
    out.push(tag);
    out.extend_from_slice(&scid.to_be_bytes());
    out.extend_from_slice(&seqnum.to_be_bytes());
}

/// `(scid, seqnum)` from the 8 bytes after the tag.
fn header(body: &[u8]) -> Result<(u32, u32), RecordError> {
    Ok((
        u32::from_be_bytes(be4_bytes(body, 0)?),
        u32::from_be_bytes(be4_bytes(body, 4)?),
    ))
}

fn be4_bytes(body: &[u8], at: usize) -> Result<[u8; 4], RecordError> {
    body.get(at..at + 4)
        .and_then(|b| b.try_into().ok())
        .ok_or(RecordError("record too short"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/vectors/dilation.json")).unwrap()
    }

    fn from_vector(case: &Value) -> Record {
        let f = &case["fields"];
        let num = |k: &str| f[k].as_u64().unwrap() as u32;
        let id = |k: &str| -> [u8; 4] {
            hex::decode(f[k].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        match case["type"].as_str().unwrap() {
            "KCM" => Record::Kcm,
            "Ping" => Record::Ping(id("ping_id")),
            "Pong" => Record::Pong(id("ping_id")),
            "Open" => Record::Open {
                seqnum: num("seqnum"),
                scid: num("scid"),
                subprotocol: f["subprotocol"].as_str().unwrap().into(),
            },
            "Data" => Record::Data {
                seqnum: num("seqnum"),
                scid: num("scid"),
                data: hex::decode(f["data"].as_str().unwrap()).unwrap(),
            },
            "Close" => Record::Close {
                seqnum: num("seqnum"),
                scid: num("scid"),
            },
            "Ack" => Record::Ack {
                seqnum: num("resp_seqnum"),
            },
            other => panic!("unknown vector type {other}"),
        }
    }

    #[test]
    fn records_match_python_encoding() {
        for case in vectors()["records"].as_array().unwrap() {
            let record = from_vector(case);
            let encoded = hex::decode(case["encoded"].as_str().unwrap()).unwrap();
            assert_eq!(record.encode(), encoded, "{record:?}");
            assert_eq!(Record::parse(&encoded).unwrap(), record);
        }
    }

    #[test]
    fn malformed_records_are_rejected() {
        for bad in [
            &b""[..],
            b"\x07",
            b"\xff",
            b"\x01\x00\x00",
            b"\x03\x00\x00\x00\x01\x00\x00\x00",
            b"\x03\x00\x00\x00\x01\x00\x00\x00\x00\xff",
            b"\x04\x00\x00\x00\x01",
            b"\x06\x00",
        ] {
            assert!(Record::parse(bad).is_err(), "{bad:?}");
        }
        // Trailing bytes on fixed-size records are ignored, as Python's slicing does.
        assert_eq!(
            Record::parse(b"\x06\x00\x00\x00\x05junk").unwrap(),
            Record::Ack { seqnum: 5 }
        );
    }

    fn any_record() -> impl Strategy<Value = Record> {
        prop_oneof![
            Just(Record::Kcm),
            any::<[u8; 4]>().prop_map(Record::Ping),
            any::<[u8; 4]>().prop_map(Record::Pong),
            (any::<u32>(), any::<u32>(), ".{0,20}").prop_map(|(seqnum, scid, subprotocol)| {
                Record::Open {
                    seqnum,
                    scid,
                    subprotocol,
                }
            }),
            (
                any::<u32>(),
                any::<u32>(),
                proptest::collection::vec(any::<u8>(), 0..300)
            )
                .prop_map(|(seqnum, scid, data)| Record::Data { seqnum, scid, data }),
            (any::<u32>(), any::<u32>()).prop_map(|(seqnum, scid)| Record::Close { seqnum, scid }),
            any::<u32>().prop_map(|seqnum| Record::Ack { seqnum }),
        ]
    }

    proptest! {
        #[test]
        fn encode_parse_round_trip(record in any_record()) {
            let encoded = record.encode();
            prop_assert_eq!(encoded.len(), record.encoded_len());
            prop_assert_eq!(Record::parse(&encoded).unwrap(), record);
        }

        #[test]
        fn parse_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let _ = Record::parse(&bytes);
        }
    }
}
