//! Which peer-offered addresses may be handed to Tor.
//!
//! A peer's hints normally include its LAN addresses. Asking Tor for those is useless, and
//! naming a private address or host to an exit relay tells it something about the peer's
//! network. Upstream (txtorcon's `_is_non_public_numeric_address`) refuses non-public numeric
//! addresses only. This is stricter: an allow-list for IPv6, plus names that mean "here" or
//! "this network", and the old numeric spellings of IPv4 that a resolver may still accept.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Whether `host` (a literal or a DNS name) is something on the public internet, or an onion
/// service, that a peer may make us ask Tor for. Anything unusual is refused.
pub fn is_public_target(host: &str) -> bool {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => is_public_v4(ip),
        Ok(IpAddr::V6(ip)) => is_public_v6(ip),
        Err(_) => is_public_name(host),
    }
}

/// Everything outside the IANA special-purpose IPv4 registry, multicast and class E.
fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let special = match (a, b, c) {
        (0 | 10 | 127, ..) => true,             // this network, private, loopback
        (100, 64..=127, _) => true,             // carrier-grade NAT
        (169, 254, _) => true,                  // link-local
        (172, 16..=31, _) => true,              // private
        (192, 168, _) => true,                  // private
        (192, 0, 0 | 2) => true,                // protocol assignments, documentation
        (192, 88, 99) => true,                  // retired 6to4 relays
        (198, 18 | 19, _) => true,              // benchmarking
        (198, 51, 100) | (203, 0, 113) => true, // documentation
        (224.., ..) => true,                    // multicast, reserved, broadcast
        _ => false,
    };
    !special
}

/// Global unicast (2000::/3) without its special blocks. Everything else is refused: loopback,
/// link-local, unique-local, multicast, NAT64 and IPv4-mapped addresses. 6to4 and Teredo are
/// refused too, since they embed an IPv4 address that could be private.
fn is_public_v6(ip: Ipv6Addr) -> bool {
    let [first, second, ..] = ip.segments();
    let global_unicast = first & 0xe000 == 0x2000;
    let special = (first == 0x2001 && second < 0x0200) // protocol assignments, Teredo
        || (first == 0x2001 && second == 0x0db8) // documentation
        || (first == 0x3fff && second < 0x1000) // documentation
        || first == 0x2002; // 6to4
    global_unicast && !special
}

/// Name endings that never mean a public host. `.exit` is Tor's notation for choosing the exit
/// relay, which is not the peer's choice to make.
const LOCAL_SUFFIXES: [&str; 6] = [
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
    ".exit",
];

/// A plain, fully qualified DNS name that is not a local one.
fn is_public_name(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let Some((_, last_label)) = name.rsplit_once('.') else {
        return false; // "localhost", "nas", "2130706433": no public name is a single label
    };
    let plain = name
        .split('.')
        .all(|label| !label.is_empty() && label.bytes().all(is_name_byte));
    // "127.1", "0177.0.0.1" and "0x7f.1" are IPv4 addresses to some resolvers. No top-level
    // domain starts with a digit.
    let numeric = last_label.starts_with(|c: char| c.is_ascii_digit());
    plain && !numeric && !LOCAL_SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
}

/// Letters, digits, `-` and `_` (seen in real host names). This excludes `%`, `:` and
/// brackets, so an odd spelling of an address literal cannot pass as a name.
fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_targets_are_allowed() {
        for host in [
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "transit.magic-wormhole.io",
            "Transit.Example.COM.",
            "expyuzz4wqqyqhjn.onion",
        ] {
            assert!(is_public_target(host), "{host} should be allowed");
        }
    }

    #[test]
    fn non_public_literals_are_refused() {
        for host in [
            "0.0.0.0",
            "0.1.2.3",
            "10.1.2.3",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.5",
            "198.18.0.1",
            "198.19.0.1",
            "198.51.100.1",
            "203.0.113.9",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.5",
            "::ffff:8.8.8.8",
            "64:ff9b::7f00:1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "2002:7f00:1::",
            "3fff:0fff::1",
        ] {
            assert!(!is_public_target(host), "{host} should be refused");
        }
    }

    #[test]
    fn local_names_and_disguised_literals_are_refused() {
        for host in [
            "",
            ".",
            "localhost",
            "LOCALHOST.",
            "a.localhost",
            "printer.local",
            "Printer.LOCAL.",
            "db.internal",
            "nas.lan",
            "x.home.arpa",
            "nas",
            "www.example.com.somerelay.exit",
            "2130706433",
            "0x7f000001",
            "127.1",
            "0177.0.0.1",
            "0x7f.0.0.0x1",
            "127.0.0.1.",
            "[::1]",
            "fe80::1%en0",
            "a..example.com",
            "a b.example.com",
            "user@example.com",
        ] {
            assert!(!is_public_target(host), "{host:?} should be refused");
        }
    }
}
