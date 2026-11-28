//! The `"transit"` message both sides exchange over the wormhole, and where our own hints come
//! from.
//!
//! On the wire (upstream `_hints.py` and `transit.py`):
//!
//! ```json
//! {"abilities-v1": [{"type": "direct-tcp-v1"}, {"type": "relay-v1"}],
//!  "hints-v1": [{"type": "direct-tcp-v1", "priority": 0.0, "hostname": "192.168.1.5", "port": 40000},
//!               {"type": "relay-v1", "hints": [{"type": "direct-tcp-v1", "priority": 0.0,
//!                                               "hostname": "transit.magic-wormhole.io", "port": 4001}]}]}
//! ```
//!
//! Parsing is deliberately forgiving in the same places Python is: unknown hint types and
//! malformed hints are dropped one by one rather than failing the whole message, because a
//! newer peer may advertise hint types we have never heard of. It is stricter than Python
//! where Python would only fail later (a port that is not a u16, an empty hostname).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::de::Deserializer;
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Hint type for a plain TCP connection to `hostname:port`.
pub const DIRECT_TCP_V1: &str = "direct-tcp-v1";
/// Hint type for a transit relay, reachable via its nested direct hints.
pub const RELAY_V1: &str = "relay-v1";
/// Hint type for a TCP connection made through Tor. Parsed, never used: we have no Tor support.
pub const TOR_TCP_V1: &str = "tor-tcp-v1";

/// DNS names are at most 253 characters; anything longer in a peer hint is garbage.
const MAX_HOSTNAME_LEN: usize = 253;

/// Most routes kept for one relay hint. A relay is one server; Python advertises one or two
/// routes to it (an IPv4 and maybe an IPv6 name). The rest of a longer list is dropped while
/// parsing, before it is retained anywhere (finding r2#6).
pub const MAX_RELAY_ROUTES: usize = 16;

/// Most routes (direct hints plus nested relay routes) kept from one `transit` message.
/// Python sends a handful; the connect race dials at most 32 direct and 8 relay routes.
pub const MAX_MESSAGE_ROUTES: usize = 256;

// ---- Hint types ----

/// One way to open a TCP connection: a `direct-tcp-v1` (or `tor-tcp-v1`) hint.
#[derive(Debug, Clone, PartialEq)]
pub struct DirectHint {
    /// An IPv4 or IPv6 literal (no brackets) or a DNS name.
    pub hostname: String,
    pub port: u16,
    /// Higher is preferred. Upstream only uses it to order relays; direct hints are all
    /// tried at once regardless.
    pub priority: f64,
}

impl DirectHint {
    /// A hint with the default priority (0.0, what Python always sends).
    pub fn new(hostname: impl Into<String>, port: u16) -> Self {
        DirectHint {
            hostname: hostname.into(),
            port,
            priority: 0.0,
        }
    }

    /// Encodes this hint as a JSON object of the given `type`, in Python's field set.
    fn to_json(&self, hint_type: &str) -> Value {
        json!({"type": hint_type, "priority": self.priority, "hostname": self.hostname, "port": self.port})
    }
}

impl fmt::Display for DirectHint {
    /// Formats as `tcp:host:port` (IPv6 in brackets), Python's `describe_hint_obj` style.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.hostname.contains(':') {
            write!(f, "tcp:[{}]:{}", self.hostname, self.port)
        } else {
            write!(f, "tcp:{}:{}", self.hostname, self.port)
        }
    }
}

/// A transit relay: several equivalent ways to reach the same relay server.
#[derive(Debug, Clone, PartialEq)]
pub struct RelayHint {
    pub hints: Vec<DirectHint>,
}

/// One entry of `hints-v1`.
#[derive(Debug, Clone, PartialEq)]
pub enum Hint {
    Direct(DirectHint),
    /// Kept so a message round-trips, but never connected to (no Tor support yet).
    Tor(DirectHint),
    Relay(RelayHint),
}

impl Hint {
    /// Encodes the hint exactly as Python's `encode_hint` does.
    pub fn to_json(&self) -> Value {
        match self {
            Hint::Direct(hint) => hint.to_json(DIRECT_TCP_V1),
            Hint::Tor(hint) => hint.to_json(TOR_TCP_V1),
            Hint::Relay(relay) => {
                let nested: Vec<Value> = relay
                    .hints
                    .iter()
                    .map(|h| h.to_json(DIRECT_TCP_V1))
                    .collect();
                json!({"type": RELAY_V1, "hints": nested})
            }
        }
    }

    /// Parses one hint object, or returns `None` for anything Python would also skip
    /// (unknown type, missing or ill-typed hostname/port) or that we cannot use (a port
    /// outside 1..=65535, a hostname that cannot be a host, a relay with no usable route).
    pub fn from_json(value: &Value) -> Option<Hint> {
        let object = value.as_object()?;
        match object.get("type")?.as_str()? {
            DIRECT_TCP_V1 => parse_tcp_hint(object).map(Hint::Direct),
            TOR_TCP_V1 => parse_tcp_hint(object).map(Hint::Tor),
            RELAY_V1 => parse_relay_hint(object).map(Hint::Relay),
            _ => None,
        }
    }
}

/// Parses the fields shared by `direct-tcp-v1` and `tor-tcp-v1` (Python's `parse_tcp_v1_hint`).
fn parse_tcp_hint(object: &Map<String, Value>) -> Option<DirectHint> {
    let hostname = object.get("hostname")?.as_str()?;
    if !plausible_hostname(hostname) {
        return None;
    }
    let port = object.get("port")?.as_u64()?;
    let port = u16::try_from(port).ok().filter(|p| *p != 0)?;
    // Python keeps whatever "priority" holds and would crash sorting a string later; a
    // missing or non-numeric priority is simply the default here.
    let priority = object
        .get("priority")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    Some(DirectHint {
        hostname: hostname.to_owned(),
        port,
        priority,
    })
}

/// Parses a `relay-v1` hint. Only nested `direct-tcp-v1` routes are kept: a Tor route to a
/// relay is as unusable to us as any other Tor hint. A relay with no usable route is dropped,
/// as Python's `add_connection_hints` does.
/// At most [`MAX_RELAY_ROUTES`] distinct routes are kept.
fn parse_relay_hint(object: &Map<String, Value>) -> Option<RelayHint> {
    let nested = object.get("hints").and_then(Value::as_array)?;
    let mut hints: Vec<DirectHint> = Vec::new();
    let routes = nested
        .iter()
        .filter_map(|value| match Hint::from_json(value)? {
            Hint::Direct(hint) => Some(hint),
            _ => None,
        });
    for route in routes {
        if hints.len() == MAX_RELAY_ROUTES {
            break;
        }
        if !hints.contains(&route) {
            hints.push(route);
        }
    }
    (!hints.is_empty()).then_some(RelayHint { hints })
}

impl Hint {
    /// How many connection routes this hint holds: one for a direct or Tor hint, one per
    /// nested route for a relay. Bounds count routes, since a single relay hint can carry
    /// many (finding r2#6).
    pub fn route_count(&self) -> usize {
        match self {
            Hint::Relay(relay) => relay.hints.len(),
            Hint::Direct(_) | Hint::Tor(_) => 1,
        }
    }
}

/// Appends `more` to `held` without exceeding `max_routes` routes in total (see
/// [`Hint::route_count`]) and without storing a route twice: a direct or Tor hint already
/// held is skipped, and a relay keeps only routes no held relay has. A relay that does not
/// fit is cut to the room left. Stops consuming `more` once full, so a lazily parsed list is
/// never walked further than useful. With hostnames ≤ 253 bytes this bounds bytes too.
pub fn extend_bounded(
    held: &mut Vec<Hint>,
    more: impl IntoIterator<Item = Hint>,
    max_routes: usize,
) {
    let mut total: usize = held.iter().map(Hint::route_count).sum();
    for hint in more {
        let room = max_routes.saturating_sub(total);
        if room == 0 {
            break;
        }
        let hint = match hint {
            Hint::Relay(relay) => {
                let fresh: Vec<DirectHint> = relay
                    .hints
                    .into_iter()
                    .filter(|route| !held_relay_route(held, route))
                    .take(room)
                    .collect();
                if fresh.is_empty() {
                    continue;
                }
                Hint::Relay(RelayHint { hints: fresh })
            }
            other if held.contains(&other) => continue,
            other => other,
        };
        total += hint.route_count();
        held.push(hint);
    }
}

/// Whether any relay hint in `held` already has `route`.
fn held_relay_route(held: &[Hint], route: &DirectHint) -> bool {
    held.iter().any(|hint| match hint {
        Hint::Relay(relay) => relay.hints.contains(route),
        _ => false,
    })
}

/// A hostname we are willing to hand to the resolver: non-empty, DNS-sized, printable ASCII
/// with no spaces. IPv6 literals pass (hex digits, colons, dots).
fn plausible_hostname(hostname: &str) -> bool {
    !hostname.is_empty()
        && hostname.len() <= MAX_HOSTNAME_LEN
        && hostname.bytes().all(|b| b.is_ascii_graphic())
}

// ---- The transit message ----

/// The `"transit"` application message both sides exchange over the wormhole.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TransitMessage {
    /// Connection types the sender of this message understands, e.g. `direct-tcp-v1`.
    /// Unknown abilities are kept (they cost nothing and round-trip faithfully).
    pub abilities: Vec<String>,
    /// Usable hints, in the order they were sent. Unknown and malformed hints are dropped.
    pub hints: Vec<Hint>,
}

impl TransitMessage {
    /// The abilities wormhole-rs advertises: exactly what Python advertises.
    pub fn our_abilities() -> Vec<String> {
        vec![DIRECT_TCP_V1.to_owned(), RELAY_V1.to_owned()]
    }

    /// The peer's direct hints (excluding Tor and relay hints).
    pub fn direct_hints(&self) -> impl Iterator<Item = &DirectHint> {
        self.hints.iter().filter_map(|hint| match hint {
            Hint::Direct(direct) => Some(direct),
            _ => None,
        })
    }

    /// The peer's relay hints.
    pub fn relay_hints(&self) -> impl Iterator<Item = &RelayHint> {
        self.hints.iter().filter_map(|hint| match hint {
            Hint::Relay(relay) => Some(relay),
            _ => None,
        })
    }
}

/// The literal JSON shape, used only as a serde intermediate so that a single bad hint does
/// not fail the whole message. Both keys default to empty, as Python reads them with `.get`.
#[derive(Serialize, Deserialize)]
struct RawTransitMessage {
    #[serde(rename = "abilities-v1", default)]
    abilities: Vec<Value>,
    #[serde(rename = "hints-v1", default)]
    hints: Vec<Value>,
}

impl Serialize for TransitMessage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        RawTransitMessage {
            abilities: self.abilities.iter().map(|a| json!({"type": a})).collect(),
            hints: self.hints.iter().map(Hint::to_json).collect(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TransitMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawTransitMessage::deserialize(deserializer)?;
        let abilities = raw
            .abilities
            .iter()
            .filter_map(|a| a.get("type")?.as_str().map(str::to_owned))
            .collect();
        let mut hints = Vec::new();
        let parsed = raw.hints.iter().filter_map(Hint::from_json);
        extend_bounded(&mut hints, parsed, MAX_MESSAGE_ROUTES);
        Ok(TransitMessage { abilities, hints })
    }
}

// ---- The `tcp:host:port` relay syntax ----

/// Why a `tcp:host:port` string was refused. The message is shown to the user as-is.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid transit relay {input:?}: {reason} (expected tcp:HOST:PORT)")]
pub struct HintParseError {
    pub input: String,
    pub reason: &'static str,
}

/// Parses the command-line relay syntax `tcp:HOST:PORT[:priority=FLOAT]`, with IPv6 hosts in
/// brackets (`tcp:[2001:db8::1]:4001`). A port of 0 or above 65535, and an empty host, are
/// refused here although Python lets them through to fail at connect time.
pub fn parse_tcp_hint_string(input: &str) -> Result<DirectHint, HintParseError> {
    let fail = |reason| HintParseError {
        input: input.to_owned(),
        reason,
    };
    let (scheme, rest) = input.split_once(':').ok_or_else(|| fail("no hint type"))?;
    if scheme.is_empty() || !scheme.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(fail("unparseable hint type"));
    }
    if scheme != "tcp" {
        return Err(fail("unknown hint type"));
    }
    let (hostname, pieces) = split_host(rest).ok_or_else(|| fail("bad host"))?;
    let port_text = pieces.first().ok_or_else(|| fail("missing port"))?;
    if port_text.is_empty() || !port_text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(fail("non-numeric port"));
    }
    let port = port_text
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| fail("port out of range"))?;
    let mut priority = 0.0;
    for extra in &pieces[1..] {
        if let Some(value) = extra.strip_prefix("priority=") {
            priority = value
                .parse::<f64>()
                .map_err(|_| fail("non-float priority"))?;
        }
    }
    Ok(DirectHint {
        hostname,
        port,
        priority,
    })
}

/// Splits `host:port[:...]` or `[v6]:port[:...]` into the host and the remaining pieces.
fn split_host(rest: &str) -> Option<(String, Vec<&str>)> {
    if let Some(bracketed) = rest.strip_prefix('[') {
        let (host, after) = bracketed.split_once("]:")?;
        host.parse::<Ipv6Addr>().ok()?;
        return Some((host.to_owned(), after.split(':').collect()));
    }
    let mut pieces = rest.split(':');
    let host = pieces.next().filter(|h| plausible_hostname(h))?;
    Some((host.to_owned(), pieces.collect()))
}

// ---- Local address discovery ----

/// The addresses we advertise as direct hints.
///
/// Upstream (`ipaddrs.py`) scrapes `ifconfig`/`ip addr` for IPv4 `inet` lines, drops
/// 127.0.0.1, and falls back to 127.0.0.1 alone if nothing else is left; it never advertises
/// IPv6 because its listener is IPv4-only. We do the same for IPv4 and, when `include_v6` is
/// set (our listener accepted IPv6), also advertise IPv6 addresses that a peer could route
/// to: not loopback, not link-local (a link-local hint is useless without a scope id, which
/// the hint format cannot carry), not multicast.
pub fn local_addresses(include_v6: bool) -> Vec<IpAddr> {
    let interfaces = if_addrs::get_if_addrs().unwrap_or_default();
    select_advertised(interfaces.iter().map(if_addrs::Interface::ip), include_v6)
}

/// The policy half of [`local_addresses`], separated so it can be tested without real
/// interfaces.
fn select_advertised(candidates: impl Iterator<Item = IpAddr>, include_v6: bool) -> Vec<IpAddr> {
    let mut chosen: Vec<IpAddr> = Vec::new();
    for ip in candidates {
        let usable = match ip {
            IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified() && !v4.is_multicast(),
            IpAddr::V6(v6) => include_v6 && routable_v6(&v6),
        };
        if usable && !chosen.contains(&ip) {
            chosen.push(ip);
        }
    }
    if chosen.is_empty() {
        // Upstream's fallback: some hosts (CI containers) have only loopback, and a hint list
        // with nothing in it would make same-host transfers relay-only.
        chosen.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    chosen
}

/// Whether an IPv6 address is worth advertising to a peer.
fn routable_v6(v6: &Ipv6Addr) -> bool {
    let is_link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
    !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast() && !is_link_local
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/vectors/transit.json"))
            .expect("vector file is valid JSON")
    }

    #[test]
    fn relay_strings_parse_like_python() {
        for case in vectors()["hint_argv"].as_array().expect("hint_argv array") {
            let input = case["input"].as_str().expect("input");
            let got = parse_tcp_hint_string(input).ok();
            let want = case["parsed"].as_object().map(|p| DirectHint {
                hostname: p["hostname"].as_str().expect("hostname").to_owned(),
                port: p["port"].as_u64().expect("port") as u16,
                priority: p["priority"].as_f64().expect("priority"),
            });
            assert_eq!(got, want, "parsing {input:?}");
        }
    }

    #[test]
    fn relay_strings_we_reject_beyond_python() {
        for input in [
            "tcp::4001",
            "tcp:host:0",
            "tcp:host:65536",
            "tcp:host:99999",
            "tcp:[::1]4001",
        ] {
            assert!(
                parse_tcp_hint_string(input).is_err(),
                "{input:?} should be refused"
            );
        }
    }

    #[test]
    fn encodes_exactly_what_python_sends() {
        let v = vectors();
        let message = TransitMessage {
            abilities: TransitMessage::our_abilities(),
            hints: vec![
                Hint::Direct(DirectHint::new("192.168.1.5", 40000)),
                Hint::Relay(RelayHint {
                    hints: vec![DirectHint::new("transit.magic-wormhole.io", 4001)],
                }),
            ],
        };
        let encoded = serde_json::to_value(&message).expect("serialize");
        assert_eq!(encoded["abilities-v1"], v["abilities"]);
        assert_eq!(encoded["hints-v1"], v["encoded_hints"]);
        // And it decodes back to the same thing.
        let decoded: TransitMessage = serde_json::from_value(encoded).expect("deserialize");
        assert_eq!(decoded, message);
    }

    #[test]
    fn decoding_skips_what_python_skips() {
        let raw = json!({
            "abilities-v1": [{"type": "direct-tcp-v1"}, {"type": "future-v9"}, "junk", {}],
            "hints-v1": [
                {"type": "direct-tcp-v1", "hostname": "10.0.0.2", "port": 1234},
                {"type": "direct-tcp-v1", "hostname": "10.0.0.3", "port": "1234"},
                {"type": "direct-tcp-v1", "hostname": 7, "port": 1234},
                {"type": "direct-tcp-v1", "hostname": "10.0.0.4", "port": 70000},
                {"type": "direct-tcp-v1", "hostname": "has space", "port": 1},
                {"type": "direct-tcp-v1", "hostname": "", "port": 1},
                {"type": "direct-tcp-v1", "hostname": "h", "port": 1, "priority": "high"},
                {"type": "tor-tcp-v1", "hostname": "abc.onion", "port": 80, "priority": 0.0},
                {"type": "relay-v1", "hints": [{"type": "tor-tcp-v1", "hostname": "x.onion", "port": 1}]},
                {"type": "relay-v1"},
                {"type": "relay-v1", "hints": [{"type": "direct-tcp-v1", "hostname": "r", "port": 4001, "priority": 2.0}, {"type": "x"}]},
                {"type": "quantum-v1", "hostname": "x", "port": 1},
                "not an object",
                {"no": "type"}
            ]
        });
        let message: TransitMessage = serde_json::from_value(raw).expect("lenient decode");
        assert_eq!(message.abilities, vec!["direct-tcp-v1", "future-v9"]);
        assert_eq!(
            message.hints,
            vec![
                Hint::Direct(DirectHint::new("10.0.0.2", 1234)),
                Hint::Direct(DirectHint::new("h", 1)),
                Hint::Tor(DirectHint::new("abc.onion", 80)),
                Hint::Relay(RelayHint {
                    hints: vec![DirectHint {
                        hostname: "r".into(),
                        port: 4001,
                        priority: 2.0
                    }]
                }),
            ]
        );
        assert_eq!(message.direct_hints().count(), 2);
        assert_eq!(message.relay_hints().count(), 1);
    }

    #[test]
    fn missing_keys_are_empty() {
        let message: TransitMessage = serde_json::from_str("{}").expect("empty object decodes");
        assert!(message.abilities.is_empty() && message.hints.is_empty());
    }

    #[test]
    fn advertised_addresses_follow_upstream_policy() {
        let ips: Vec<IpAddr> = [
            "127.0.0.1",
            "192.168.1.5",
            "192.168.1.5",
            "169.254.3.4",
            "::1",
            "fe80::1",
            "2001:db8::5",
            "fd00::7",
            "ff02::1",
        ]
        .iter()
        .map(|s| s.parse().expect("ip literal"))
        .collect();
        let v4_only = select_advertised(ips.iter().copied(), false);
        assert_eq!(
            v4_only,
            vec![
                "192.168.1.5".parse::<IpAddr>().unwrap(),
                "169.254.3.4".parse().unwrap()
            ]
        );
        let both = select_advertised(ips.iter().copied(), true);
        assert_eq!(both.len(), 4, "{both:?}");
        assert!(
            both.contains(&"2001:db8::5".parse().unwrap())
                && both.contains(&"fd00::7".parse().unwrap())
        );
    }

    #[test]
    fn loopback_only_hosts_fall_back_to_localhost() {
        let only_loopback = ["127.0.0.1", "::1"].iter().map(|s| s.parse().expect("ip"));
        assert_eq!(
            select_advertised(only_loopback, true),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
        );
    }

    /// The interop harness found Python offering only 127.0.0.1 in slim containers because it
    /// shells out to `ip`/`ifconfig`. We read the OS interface list directly: whenever this
    /// host has a non-loopback IPv4 interface, at least one non-loopback hint must be offered.
    #[test]
    fn real_host_offers_a_non_loopback_hint_when_it_has_one() {
        let interfaces = if_addrs::get_if_addrs().expect("the OS interface list is readable");
        let has_external_v4 = interfaces
            .iter()
            .any(|i| matches!(i.ip(), IpAddr::V4(v4) if !v4.is_loopback()));
        let offered = local_addresses(true);
        if has_external_v4 {
            assert!(
                offered.iter().any(|ip| !ip.is_loopback()),
                "interfaces {interfaces:?} but offered only {offered:?}"
            );
        } else {
            assert_eq!(offered, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        }
    }

    #[test]
    fn display_brackets_ipv6() {
        assert_eq!(DirectHint::new("::1", 5).to_string(), "tcp:[::1]:5");
        assert_eq!(DirectHint::new("a.b", 5).to_string(), "tcp:a.b:5");
    }

    proptest::proptest! {
        #[test]
        fn hint_string_parser_never_panics(input in "\\PC{0,64}") {
            let _ = parse_tcp_hint_string(&input);
        }

        #[test]
        fn message_decoder_never_panics(json in "\\PC{0,256}") {
            let _ = serde_json::from_str::<TransitMessage>(&json);
        }
    }

    /// Finding r2#6: one relay hint's nested routes are bounded while parsing, and repeated
    /// routes are kept once.
    #[test]
    fn nested_relay_routes_are_bounded_while_parsing() {
        let mut routes: Vec<Value> = (1..=5000)
            .map(|port| json!({"type": "direct-tcp-v1", "hostname": "relay.example", "port": port}))
            .collect();
        let Some(Hint::Relay(relay)) =
            Hint::from_json(&json!({"type": "relay-v1", "hints": routes.clone()}))
        else {
            panic!("relay hint dropped");
        };
        assert!(
            relay.hints.len() <= MAX_RELAY_ROUTES,
            "{} routes kept",
            relay.hints.len()
        );
        routes.truncate(1);
        routes.push(routes[0].clone());
        let Some(Hint::Relay(relay)) =
            Hint::from_json(&json!({"type": "relay-v1", "hints": routes}))
        else {
            panic!("relay hint dropped");
        };
        assert_eq!(relay.hints.len(), 1, "a repeated route is kept once");
    }
}
