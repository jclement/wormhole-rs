//! The file-transfer application messages exchanged over the wormhole, and the final ack
//! record sent over transit. Shapes follow upstream `cli/cmd_send.py` / `cmd_receive.py` and
//! `docs/file-transfer-protocol.md` exactly: encoding produces the same JSON keys Python
//! does, and decoding ignores unknown keys so newer peers keep working.
//!
//! One wormhole message may carry several top-level keys (Python checks `"error"`, then
//! `"transit"`, then `"offer"`/`"answer"` in the same dict), so a peer message decodes into
//! [`PeerMessage`], a struct of optional parts, rather than an enum.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::transit::TransitMessage;

/// The only directory mode any implementation sends or understands.
pub const DIRECTORY_MODE: &str = "zipfile/deflated";

/// What the sender offers: exactly one of a text message, a file or a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Offer {
    /// `{"message": "..."}`: the whole text travels in the offer; no transit.
    Message(String),
    /// `{"file": {"filename", "filesize"}}`.
    File { filename: String, filesize: u64 },
    /// `{"directory": {"mode", "dirname", "zipsize", "numbytes", "numfiles"}}`.
    Directory {
        mode: String,
        dirname: String,
        zipsize: u64,
        numbytes: u64,
        numfiles: u64,
    },
    /// Something we do not understand (an unknown key, or a known one with bad fields).
    /// The receiver answers it with an error, as Python does with "unknown offer type".
    Unknown(Value),
}

impl Offer {
    /// The JSON body to put under `"offer"`.
    pub fn to_json(&self) -> Value {
        match self {
            Offer::Message(text) => json!({ "message": text }),
            Offer::File { filename, filesize } => {
                json!({ "file": { "filename": filename, "filesize": filesize } })
            }
            Offer::Directory {
                mode,
                dirname,
                zipsize,
                numbytes,
                numfiles,
            } => json!({ "directory": {
                "mode": mode, "dirname": dirname, "zipsize": zipsize,
                "numbytes": numbytes, "numfiles": numfiles,
            }}),
            Offer::Unknown(value) => value.clone(),
        }
    }

    /// Decodes the value under `"offer"`. Never fails: anything unrecognised becomes
    /// [`Offer::Unknown`]. Sizes must be non-negative integers that fit in a `u64`; a
    /// negative, fractional or string size is not something we can safely act on.
    pub fn from_json(value: &Value) -> Offer {
        let parsed = if let Some(text) = value.get("message") {
            text.as_str().map(|text| Offer::Message(text.to_owned()))
        } else if let Some(file) = value.get("file") {
            serde_json::from_value::<FileFields>(file.clone())
                .ok()
                .map(|f| Offer::File {
                    filename: f.filename,
                    filesize: f.filesize,
                })
        } else if let Some(dir) = value.get("directory") {
            serde_json::from_value::<DirectoryFields>(dir.clone())
                .ok()
                .map(|d| Offer::Directory {
                    mode: d.mode,
                    dirname: d.dirname,
                    zipsize: d.zipsize,
                    numbytes: d.numbytes,
                    numfiles: d.numfiles,
                })
        } else {
            None
        };
        parsed.unwrap_or_else(|| Offer::Unknown(value.clone()))
    }
}

#[derive(Deserialize)]
struct FileFields {
    filename: String,
    filesize: u64,
}

#[derive(Deserialize)]
struct DirectoryFields {
    mode: String,
    dirname: String,
    zipsize: u64,
    numbytes: u64,
    numfiles: u64,
}

/// The receiver's acceptance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// `{"message_ack": "ok"}` for a text offer.
    MessageAck(String),
    /// `{"file_ack": "ok"}` for a file or directory offer.
    FileAck(String),
    /// Anything else; the sender treats it as a failed transfer, as Python does.
    Unknown(Value),
}

impl Answer {
    /// The JSON body to put under `"answer"`.
    pub fn to_json(&self) -> Value {
        match self {
            Answer::MessageAck(ack) => json!({ "message_ack": ack }),
            Answer::FileAck(ack) => json!({ "file_ack": ack }),
            Answer::Unknown(value) => value.clone(),
        }
    }

    /// Decodes the value under `"answer"`; never fails.
    pub fn from_json(value: &Value) -> Answer {
        if let Some(ack) = value.get("message_ack").and_then(Value::as_str) {
            Answer::MessageAck(ack.to_owned())
        } else if let Some(ack) = value.get("file_ack").and_then(Value::as_str) {
            Answer::FileAck(ack.to_owned())
        } else {
            Answer::Unknown(value.clone())
        }
    }

    /// True for the only acceptance value upstream recognises, `"ok"`.
    pub fn is_ok(&self) -> bool {
        matches!(self, Answer::MessageAck(ack) | Answer::FileAck(ack) if ack == "ok")
    }
}

/// One decoded wormhole message from the peer. Every part is optional; unknown keys are
/// ignored (Python logs and skips an "unrecognized message").
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PeerMessage {
    /// `{"error": "..."}`: the peer abandoned the transfer. Python stringifies whatever is
    /// there, so a non-string error is kept as its JSON text.
    pub error: Option<String>,
    /// `{"transit": {...}}`: the peer's connection hints. `Some(Err)` when present but
    /// malformed, so the caller can fail with a clear message rather than ignore it.
    pub transit: Option<Result<TransitMessage, String>>,
    pub offer: Option<Offer>,
    pub answer: Option<Answer>,
}

impl PeerMessage {
    /// Splits a decrypted wormhole message into its parts. A non-object message has no
    /// recognised parts.
    pub fn parse(value: &Value) -> PeerMessage {
        let error = value.get("error").map(|err| match err {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        });
        let transit = value.get("transit").map(|t| {
            serde_json::from_value::<TransitMessage>(t.clone()).map_err(|err| err.to_string())
        });
        PeerMessage {
            error,
            transit,
            offer: value.get("offer").map(Offer::from_json),
            answer: value.get("answer").map(Answer::from_json),
        }
    }
}

/// `{"offer": ...}`, ready for `Wormhole::send_json`.
pub fn offer_message(offer: &Offer) -> Value {
    json!({ "offer": offer.to_json() })
}

/// `{"answer": ...}`.
pub fn answer_message(answer: &Answer) -> Value {
    json!({ "answer": answer.to_json() })
}

/// `{"error": "..."}`; the receiver's rejection is `error_message("transfer rejected")`.
pub fn error_message(text: &str) -> Value {
    json!({ "error": text })
}

/// `{"transit": ...}` carrying our hints.
pub fn transit_message(ours: &TransitMessage) -> Result<Value, serde_json::Error> {
    Ok(json!({ "transit": serde_json::to_value(ours)? }))
}

/// The receiver's final transit record: `{"ack": "ok", "sha256": "<hex>"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitAck {
    /// `"ok"` on success; anything else is a failure report.
    #[serde(default)]
    pub ack: String,
    /// Lowercase hex SHA-256 of every byte received. Optional upstream: very old receivers
    /// omit it, and Python's sender then skips the check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl TransitAck {
    /// A successful ack for data hashing to `sha256_hex`.
    pub fn ok(sha256_hex: String) -> Self {
        TransitAck {
            ack: "ok".into(),
            sha256: Some(sha256_hex),
        }
    }

    /// The record bytes. Key order is `ack` then `sha256`, as Python's `json.dumps` of its
    /// dict literal produces.
    pub fn to_bytes(&self) -> Vec<u8> {
        // Serialising a struct of two strings cannot fail.
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Parses the ack record, tolerating unknown keys.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offers_encode_exactly_like_python() {
        // Python: json.dumps({"offer": {"file": {"filename": ..., "filesize": ...}}})
        assert_eq!(
            offer_message(&Offer::File {
                filename: "a.txt".into(),
                filesize: 5
            })
            .to_string(),
            r#"{"offer":{"file":{"filename":"a.txt","filesize":5}}}"#
        );
        assert_eq!(
            offer_message(&Offer::Message("hi".into())).to_string(),
            r#"{"offer":{"message":"hi"}}"#
        );
        let dir = Offer::Directory {
            mode: DIRECTORY_MODE.into(),
            dirname: "tree".into(),
            zipsize: 10,
            numbytes: 20,
            numfiles: 3,
        };
        let value = offer_message(&dir);
        assert_eq!(value["offer"]["directory"]["mode"], "zipfile/deflated");
        assert_eq!(value["offer"]["directory"]["numfiles"], 3);
        assert_eq!(Offer::from_json(&value["offer"]), dir);
    }

    #[test]
    fn answers_and_errors() {
        assert_eq!(
            answer_message(&Answer::FileAck("ok".into())).to_string(),
            r#"{"answer":{"file_ack":"ok"}}"#
        );
        assert_eq!(
            answer_message(&Answer::MessageAck("ok".into())).to_string(),
            r#"{"answer":{"message_ack":"ok"}}"#
        );
        assert_eq!(
            error_message("transfer rejected").to_string(),
            r#"{"error":"transfer rejected"}"#
        );
        assert!(Answer::from_json(&json!({"file_ack": "ok", "extra": 1})).is_ok());
        assert!(!Answer::from_json(&json!({"file_ack": "nope"})).is_ok());
        assert!(!Answer::from_json(&json!({"weird": true})).is_ok());
    }

    #[test]
    fn ack_record_matches_python_bytes() {
        // Python sends json.dumps({"ack": "ok", "sha256": h}) with ", " separators; Go sends
        // compact JSON. Peers parse rather than compare bytes, so we pin our compact output
        // and check that Python's spaced form (plus unknown keys) parses.
        let ack = TransitAck::ok("ab".repeat(32));
        assert_eq!(
            String::from_utf8(ack.to_bytes()).unwrap(),
            format!(r#"{{"ack":"ok","sha256":"{}"}}"#, "ab".repeat(32))
        );
        let spaced = format!(
            r#"{{"ack": "ok", "sha256": "{}", "x": 1}}"#,
            "cd".repeat(32)
        );
        let parsed = TransitAck::from_bytes(spaced.as_bytes()).unwrap();
        assert_eq!(parsed.ack, "ok");
        assert_eq!(parsed.sha256.as_deref(), Some("cd".repeat(32).as_str()));
        assert!(TransitAck::from_bytes(b"not json").is_err());
        let no_hash = TransitAck::from_bytes(br#"{"ack":"ok"}"#).unwrap();
        assert_eq!(no_hash.sha256, None);
    }

    #[test]
    fn hostile_offers_become_unknown() {
        for bad in [
            json!({"file": {"filename": "x", "filesize": -1}}),
            json!({"file": {"filename": "x", "filesize": 1.5}}),
            json!({"file": {"filename": "x", "filesize": "12"}}),
            json!({"file": {"filename": 7, "filesize": 1}}),
            json!({"file": {"filename": "x", "filesize": 18446744073709551616u128.to_string()}}),
            json!({"directory": {"mode": "zipfile/deflated", "dirname": "d"}}),
            json!({"message": 12}),
            json!({"teleport": {}}),
            json!("just a string"),
        ] {
            assert!(
                matches!(Offer::from_json(&bad), Offer::Unknown(_)),
                "{bad} should be Unknown"
            );
        }
    }

    #[test]
    fn huge_sizes_do_not_overflow() {
        let offer = Offer::from_json(&json!({"file": {"filename": "x", "filesize": u64::MAX}}));
        assert_eq!(
            offer,
            Offer::File {
                filename: "x".into(),
                filesize: u64::MAX
            }
        );
        let five_gib = 5u64 << 30;
        let offer = Offer::from_json(&json!({"file": {"filename": "x", "filesize": five_gib}}));
        assert!(matches!(offer, Offer::File { filesize, .. } if filesize == five_gib));
    }

    #[test]
    fn peer_message_parts_and_unknown_keys() {
        let message = PeerMessage::parse(&json!({
            "transit": {"abilities-v1": [{"type": "direct-tcp-v1"}], "hints-v1": []},
            "offer": {"message": "hello"},
            "future-key": {"anything": true},
        }));
        assert!(matches!(message.transit, Some(Ok(_))));
        assert_eq!(message.offer, Some(Offer::Message("hello".into())));
        assert_eq!(message.error, None);
        assert_eq!(message.answer, None);

        let error = PeerMessage::parse(&json!({"error": {"code": 3}}));
        assert_eq!(error.error.as_deref(), Some(r#"{"code":3}"#));

        let nothing = PeerMessage::parse(&json!([1, 2, 3]));
        assert_eq!(nothing, PeerMessage::default());
    }
}
