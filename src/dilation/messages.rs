//! Version negotiation and the `dilate-N` mailbox messages (upstream calls this L1):
//! `please`, `connection-hints`, `reconnect` and `reconnecting`.
//!
//! Upstream: `wormhole.py` (the version keys), `_dilation/manager.py`
//! (`_find_shared_versions`, `send_please`, `received_dilation_message`). The docs describe a
//! `please` with `accepted-versions`; the code sends `{"type": "please", "side": S,
//! "use-version": V}` and both sides pick the version themselves, so that is what we send.

use serde_json::{Map, Value, json};

use super::DilationError;
use crate::core::WormholeConfig;
use crate::transit::hints::{DirectHint, Hint, RelayHint, extend_bounded};

/// The dilation versions we speak, most preferred first. Python names them after Earthsea
/// wizards; `ged` is the only one so far.
pub const DILATION_VERSIONS: &[&str] = &["ged"];

/// The longest `side` we accept in a peer's `please` (Python sends 16 hex characters).
const MAX_SIDE_LEN: usize = 64;
/// At most this many routes (direct hints plus nested relay routes) are taken from one
/// `connection-hints` message; the connector dials at most 32 direct and 8 relay routes per
/// generation, and hints are not accumulated across messages (finding r2#6).
const MAX_ROUTES_PER_MESSAGE: usize = 64;

/// Advertises dilation in `config`'s version message, exactly as Python's
/// `wormhole.create(..., dilation=True)` does: `can-dilate` and `dilation-abilities` at the
/// top level, beside `app_versions`. Both peers must do this before [`super::dilate`] can
/// work.
pub fn enable(config: &mut WormholeConfig) {
    config
        .wormhole_versions
        .insert("can-dilate".into(), json!(DILATION_VERSIONS));
    config.wormhole_versions.insert(
        "dilation-abilities".into(),
        json!([{"type": "direct-tcp-v1"}, {"type": "relay-v1"}]),
    );
}

/// The best version both sides speak, preferring our order (upstream
/// `_find_shared_versions`), or `None` if the peer cannot dilate with us. A missing or
/// malformed `can-dilate` means an old peer.
pub fn shared_version(ours: &[&str], peer_versions: &Value) -> Option<String> {
    let theirs: Vec<&str> = peer_versions
        .get("can-dilate")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    ours.iter()
        .find(|version| theirs.contains(version))
        .map(|version| (*version).to_owned())
}

/// One `dilate-N` message.
#[derive(Debug, Clone, PartialEq)]
pub enum L1Message {
    /// "Please dilate": our dilation side (the higher side leads) and chosen version.
    Please {
        side: String,
        use_version: Option<String>,
    },
    /// Places the peer may reach us for the current generation.
    Hints(Vec<Hint>),
    /// Leader → follower: drop every connection and start a new generation.
    Reconnect,
    /// Follower → leader: done dropping; the new generation may begin.
    Reconnecting,
    /// A type we do not know; ignored (Python logs and ignores it).
    Unknown(String),
}

impl L1Message {
    /// The JSON bytes we send.
    pub fn encode(&self) -> Vec<u8> {
        let value = match self {
            L1Message::Please { side, use_version } => {
                let mut message = Map::new();
                message.insert("type".into(), json!("please"));
                message.insert("side".into(), json!(side));
                if let Some(version) = use_version {
                    message.insert("use-version".into(), json!(version));
                }
                Value::Object(message)
            }
            L1Message::Hints(hints) => json!({
                "type": "connection-hints",
                "hints": hints.iter().map(Hint::to_json).collect::<Vec<_>>(),
            }),
            L1Message::Reconnect => json!({"type": "reconnect"}),
            L1Message::Reconnecting => json!({"type": "reconnecting"}),
            L1Message::Unknown(kind) => json!({"type": kind}),
        };
        value.to_string().into_bytes()
    }

    /// Decodes a peer's message. Malformed JSON or a missing `type` is a protocol error;
    /// unknown and malformed individual hints are skipped, as Python's `parse_hint` skips
    /// unrecognised ones.
    pub fn parse(bytes: &[u8]) -> Result<L1Message, DilationError> {
        let value: Value = serde_json::from_slice(bytes)
            .map_err(|e| DilationError::Protocol(format!("dilate message is not JSON: {e}")))?;
        let kind = value
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| DilationError::Protocol("dilate message has no type".into()))?;
        Ok(match kind {
            "please" => {
                let side = value
                    .get("side")
                    .and_then(Value::as_str)
                    .filter(|side| !side.is_empty() && side.len() <= MAX_SIDE_LEN)
                    .ok_or_else(|| DilationError::Protocol("please has no valid side".into()))?;
                L1Message::Please {
                    side: side.to_owned(),
                    use_version: value
                        .get("use-version")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                }
            }
            "connection-hints" => L1Message::Hints(parse_hints(&value)),
            "reconnect" => L1Message::Reconnect,
            "reconnecting" => L1Message::Reconnecting,
            other => L1Message::Unknown(other.to_owned()),
        })
    }
}

/// The usable hints of a `connection-hints` message: direct and relay hints holding at most
/// [`MAX_ROUTES_PER_MESSAGE`] distinct routes, Tor hints and relay entries without any
/// usable route dropped.
fn parse_hints(value: &Value) -> Vec<Hint> {
    let Some(list) = value.get("hints").and_then(Value::as_array) else {
        return Vec::new();
    };
    let usable = list
        .iter()
        .filter_map(Hint::from_json)
        .filter(|hint| match hint {
            Hint::Relay(RelayHint { hints }) => !hints.is_empty(),
            Hint::Tor(_) => false,
            Hint::Direct(_) => true,
        });
    let mut hints = Vec::new();
    extend_bounded(&mut hints, usable, MAX_ROUTES_PER_MESSAGE);
    hints
}

/// Splits hints into direct targets and relay routes.
pub fn partition_hints(hints: &[Hint]) -> (Vec<DirectHint>, Vec<DirectHint>) {
    let mut direct = Vec::new();
    let mut relay = Vec::new();
    for hint in hints {
        match hint {
            Hint::Direct(hint) => direct.push(hint.clone()),
            Hint::Relay(hints) => relay.extend(hints.hints.iter().cloned()),
            _ => {}
        }
    }
    (direct, relay)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/vectors/dilation.json")).unwrap()
    }

    #[test]
    fn enable_produces_pythons_version_body() {
        let v = vectors();
        let mut config = WormholeConfig::new("ws://example/v1");
        enable(&mut config);
        let mut body = config.wormhole_versions.clone();
        body.insert("app_versions".into(), json!({}));
        let python: Value = serde_json::from_str(v["version_body"].as_str().unwrap()).unwrap();
        assert_eq!(Value::Object(body), python);
        assert_eq!(json!(DILATION_VERSIONS), v["dilation_versions"]);
    }

    #[test]
    fn shared_version_matches_python() {
        for case in vectors()["shared_versions"].as_array().unwrap() {
            let ours: Vec<&str> = case["ours"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            let peer = json!({"can-dilate": case["theirs"]});
            assert_eq!(
                shared_version(&ours, &peer),
                case["best"].as_str().map(str::to_owned),
                "{case}"
            );
        }
        assert_eq!(shared_version(&["ged"], &json!({})), None);
        assert_eq!(
            shared_version(&["ged"], &json!({"can-dilate": "ged"})),
            None
        );
    }

    #[test]
    fn messages_round_trip_and_match_python_shapes() {
        let please = L1Message::Please {
            side: "0123456789abcdef".into(),
            use_version: Some("ged".into()),
        };
        let value: Value = serde_json::from_slice(&please.encode()).unwrap();
        assert_eq!(
            value,
            json!({"type": "please", "side": "0123456789abcdef", "use-version": "ged"})
        );
        let hints = L1Message::Hints(vec![
            Hint::Direct(DirectHint::new("10.0.0.1", 1234)),
            Hint::Relay(RelayHint {
                hints: vec![DirectHint::new("relay.example", 4001)],
            }),
        ]);
        for message in [please, hints, L1Message::Reconnect, L1Message::Reconnecting] {
            assert_eq!(L1Message::parse(&message.encode()).unwrap(), message);
        }
        assert_eq!(
            L1Message::parse(br#"{"type": "frobnicate"}"#).unwrap(),
            L1Message::Unknown("frobnicate".into())
        );
    }

    #[test]
    fn malformed_messages_and_hints() {
        for bad in [
            &b"nope"[..],
            b"{}",
            br#"{"type": 3}"#,
            br#"{"type": "please"}"#,
        ] {
            assert!(L1Message::parse(bad).is_err(), "{bad:?}");
        }
        let message = br#"{"type": "connection-hints", "hints": [
            {"type": "direct-tcp-v1", "hostname": "a", "port": 1, "priority": 0.0},
            {"type": "direct-tcp-v1", "hostname": "b"},
            {"type": "relay-v1"},
            {"type": "relay-v1", "hints": []},
            {"type": "tor-tcp-v1", "hostname": "x.onion", "port": 80, "priority": 0.0},
            {"type": "carrier-pigeon"}, 7]}"#;
        let L1Message::Hints(hints) = L1Message::parse(message).unwrap() else {
            panic!("not hints");
        };
        let (direct, relay) = partition_hints(&hints);
        assert_eq!(direct, vec![DirectHint::new("a", 1)]);
        assert!(relay.is_empty());
    }

    /// Finding r2#6: the per-message bound counts nested relay routes, not just outer hints.
    #[test]
    fn nested_relay_routes_are_bounded_per_message() {
        /// Total routes held: one per direct/Tor hint, one per nested relay route.
        fn route_total(hints: &[Hint]) -> usize {
            hints
                .iter()
                .map(|hint| match hint {
                    Hint::Relay(relay) => relay.hints.len(),
                    _ => 1,
                })
                .sum()
        }
        let routes: Vec<Value> = (1..=5000)
            .map(|port| json!({"type": "direct-tcp-v1", "hostname": "relay.example", "port": port}))
            .collect();
        let message = json!({"type": "connection-hints", "hints": [
            {"type": "relay-v1", "hints": routes},
        ]});
        let hints = parse_hints(&message);
        assert!(
            route_total(&hints) <= MAX_ROUTES_PER_MESSAGE,
            "{} routes kept",
            route_total(&hints)
        );
    }
}
