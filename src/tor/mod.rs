//! Finding or starting a Tor to connect through (upstream `tor_manager.py`).
//!
//! [`start`] turns the user's choice ([`TorMode`]) into a [`Dialer`] that only uses Tor, or an
//! error. There is no "no Tor after all" result. As upstream:
//!
//! - by default, the usual control ports are asked for Tor's SOCKS port, and if none of them
//!   helps, the usual SOCKS ports are tried;
//! - `--tor-control-port` asks only that control port, and any failure is final;
//! - `--launch-tor` runs a private Tor for this one transfer ([`launch`]).
//!
//! Unlike upstream, the SOCKS port is probed before anything else happens, so a Tor that is
//! not running is reported at once and by name.

pub mod control;
#[cfg(unix)]
pub mod launch;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::net::socks::SocksProxy;
use crate::net::{Dialer, Endpoint};
use control::{ControlConnection, CookiePolicy};

/// Longest piece of text from Tor that we repeat to the user.
const MAX_SHOWN_CHARS: usize = 200;

/// Where to find Tor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorMode {
    /// `--tor`: a running Tor at the usual places.
    Find,
    /// `--tor-control-port`: the running Tor behind this control port.
    ControlPort(Endpoint),
    /// `--launch-tor`: a new Tor, stopped when the returned process is dropped.
    Launch,
}

/// Everything that can go wrong getting Tor ready. All of them end the run.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TorError {
    #[error(
        "invalid Tor control port {input:?}: {reason} \
         (expected tcp:ADDRESS:PORT or unix:/PATH)"
    )]
    BadEndpoint { input: String, reason: &'static str },
    #[error("Tor control port at {endpoint}: {reason}")]
    Control { endpoint: String, reason: String },
    #[error(
        "cannot find Tor: no SOCKS proxy works ({tried}). Start Tor or Tor Browser, or use \
         --launch-tor"
    )]
    NotFound { tried: String },
    #[error("cannot launch Tor: {0}")]
    Launch(String),
}

/// A Tor that is ready to use.
#[derive(Debug)]
pub struct Tor {
    /// Connects only through this Tor.
    pub dialer: Dialer,
    /// The Tor we started, if we did. Keep it for as long as the dialer is in use.
    pub process: Option<TorProcess>,
}

/// A Tor started by us; dropping it stops Tor and deletes its files.
#[cfg(unix)]
pub type TorProcess = launch::LaunchedTor;
/// Never exists here: `--launch-tor` is refused on this platform.
#[cfg(not(unix))]
pub type TorProcess = std::convert::Infallible;

/// The places [`TorMode::Find`] looks. [`Default`] gives upstream's; tests give their own.
#[derive(Debug, Clone)]
pub struct Places {
    pub control: Vec<Endpoint>,
    pub socks: Vec<Endpoint>,
}

impl Default for Places {
    fn default() -> Self {
        let local = |port| Endpoint::Tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        Places {
            control: vec![
                #[cfg(unix)]
                Endpoint::Unix("/var/run/tor/control".into()),
                local(9051), // the tor daemon
                local(9151), // Tor Browser
            ],
            socks: vec![local(9050), local(9150)],
        }
    }
}

/// Gets Tor ready as `mode` says. `status` receives progress lines, in upstream's wording
/// where it has one, safe to print. Dropping the future stops a Tor that is being launched.
pub async fn start(mode: &TorMode, status: &(dyn Fn(&str) + Sync)) -> Result<Tor, TorError> {
    match mode {
        TorMode::Find => find(&Places::default(), status).await,
        TorMode::ControlPort(endpoint) => {
            let dialer = via_control_port(endpoint).await?;
            status(&format!(" using Tor via control port at {endpoint}"));
            Ok(Tor {
                dialer,
                process: None,
            })
        }
        TorMode::Launch => launch_tor(status).await,
    }
}

#[cfg(unix)]
async fn launch_tor(status: &(dyn Fn(&str) + Sync)) -> Result<Tor, TorError> {
    let (dialer, process) = launch::launch(&launch::LaunchOptions::default(), status).await?;
    Ok(Tor {
        dialer,
        process: Some(process),
    })
}

/// Refused on Windows: Tor's control cookie would be in a temporary directory whose
/// permissions we can neither set nor check without `unsafe` Windows API calls.
#[cfg(not(unix))]
async fn launch_tor(_status: &(dyn Fn(&str) + Sync)) -> Result<Tor, TorError> {
    Err(TorError::Launch(
        "--launch-tor is not supported on this platform. Start Tor or Tor Browser, then use --tor"
            .into(),
    ))
}

/// [`TorMode::Find`] over explicit `places`.
pub async fn find(places: &Places, status: &(dyn Fn(&str) + Sync)) -> Result<Tor, TorError> {
    let found = |dialer| Tor {
        dialer,
        process: None,
    };
    for endpoint in &places.control {
        if let Ok(dialer) = via_control_port(endpoint).await {
            status(" using Tor via default control port");
            return Ok(found(dialer));
        }
    }
    status(" unable to find default Tor control port, using SOCKS");
    let dialer = first_working(&places.socks)
        .await
        .map_err(|tried| TorError::NotFound { tried })?;
    Ok(found(dialer))
}

/// Asks the Tor behind a control port for its SOCKS ports and takes the first that works.
async fn via_control_port(endpoint: &Endpoint) -> Result<Dialer, TorError> {
    let fail = |reason| TorError::Control {
        endpoint: endpoint.to_string(),
        reason,
    };
    let mut control = ControlConnection::open(endpoint).await.map_err(fail)?;
    control
        .authenticate(&CookiePolicy::WellKnownName)
        .await
        .map_err(fail)?;
    let listeners = control.socks_listeners().await.map_err(fail)?;
    let usable = usable_listeners(&listeners, endpoint);
    if usable.is_empty() {
        return Err(fail(
            "this Tor has no local SOCKS port (is SocksPort 0 in its torrc?)".into(),
        ));
    }
    first_working(&usable).await.map_err(fail)
}

/// A dialer for the first endpoint where a SOCKS5 proxy answers, or why none did.
async fn first_working(endpoints: &[Endpoint]) -> Result<Dialer, String> {
    let mut failures = Vec::new();
    for endpoint in endpoints {
        let proxy = SocksProxy::new(endpoint.clone());
        match proxy.probe().await {
            Ok(()) => return Ok(Dialer::tor(proxy)),
            Err(err) => failures.push(err.to_string()),
        }
    }
    Err(failures.join("; "))
}

/// Turns Tor's listener list into endpoints, Unix sockets first, as upstream prefers.
///
/// Whatever answers on a control port must not be able to send our traffic to a proxy across
/// the network: a TCP listener counts only on loopback or on the control port's own address
/// (a Tor on another machine that the user named). Tor bound to every address is reached
/// there too.
pub(crate) fn usable_listeners(listeners: &[String], control: &Endpoint) -> Vec<Endpoint> {
    let control_ip = match control {
        Endpoint::Tcp(address) => address.ip(),
        #[cfg(unix)]
        Endpoint::Unix(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    #[cfg(unix)]
    let unix = listeners
        .iter()
        .filter_map(|text| text.strip_prefix("unix:"))
        .map(|path| path.trim_matches('"'))
        .filter(|path| path.starts_with('/'))
        .map(|path| Endpoint::Unix(path.into()));
    #[cfg(not(unix))]
    let unix = std::iter::empty();
    let tcp = listeners
        .iter()
        .filter_map(|text| text.parse::<SocketAddr>().ok())
        .map(|mut address| {
            if address.ip().is_unspecified() {
                address.set_ip(control_ip);
            }
            address
        })
        .filter(|address| address.ip().is_loopback() || address.ip() == control_ip)
        .map(Endpoint::Tcp);
    unix.chain(tcp).collect()
}

/// Parses `--tor-control-port`, the part of Twisted's client endpoint syntax that makes sense
/// here: `tcp:ADDRESS:PORT`, `tcp:host=ADDRESS:port=PORT`, `unix:/PATH`, `unix:path=/PATH`.
/// The address must be an IP literal or `localhost`, because looking up any other name would
/// be a DNS query outside Tor. IPv6 is written in brackets.
pub fn parse_control_endpoint(input: &str) -> Result<Endpoint, TorError> {
    let fail = |reason| TorError::BadEndpoint {
        input: input.to_owned(),
        reason,
    };
    match input.split_once(':') {
        Some(("tcp", rest)) => parse_tcp(rest).map(Endpoint::Tcp).map_err(fail),
        #[cfg(unix)]
        Some(("unix", rest)) => {
            let path = rest.strip_prefix("path=").unwrap_or(rest);
            if !path.starts_with('/') {
                return Err(fail("the path must be absolute"));
            }
            Ok(Endpoint::Unix(path.into()))
        }
        #[cfg(not(unix))]
        Some(("unix", _)) => Err(fail("Unix sockets are not available on this platform")),
        _ => Err(fail("unknown endpoint type")),
    }
}

fn parse_tcp(rest: &str) -> Result<SocketAddr, &'static str> {
    let (host, port) = rest.rsplit_once(':').ok_or("missing port")?;
    let host = host.strip_prefix("host=").unwrap_or(host);
    let port = port.strip_prefix("port=").unwrap_or(port);
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or("bad port")?;
    if host == "localhost" {
        return Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let ip: IpAddr = bare
        .parse()
        .map_err(|_| "the address must be an IP address or localhost")?;
    Ok(SocketAddr::new(ip, port))
}

/// Text from Tor (or whatever is on its port) made safe to print: control and other invisible
/// characters escaped, and cut to a sensible length.
pub(crate) fn printable(text: &str) -> String {
    text.chars()
        .take(MAX_SHOWN_CHARS)
        .flat_map(char::escape_debug)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::tor::{FakeControl, FakeSocks, Script, closed_endpoint};
    use std::sync::Mutex;

    fn tcp(text: &str) -> Endpoint {
        Endpoint::Tcp(text.parse().unwrap())
    }

    async fn find_in(places: Places) -> (Result<Tor, TorError>, Vec<String>) {
        let lines = Mutex::new(Vec::new());
        let result = find(&places, &|line| lines.lock().unwrap().push(line.to_owned())).await;
        (result, lines.into_inner().unwrap())
    }

    #[test]
    fn control_endpoints_parse_like_twisted_but_never_need_dns() {
        let cases = [
            ("tcp:127.0.0.1:9251", "127.0.0.1:9251"),
            ("tcp:localhost:9051", "127.0.0.1:9051"),
            ("tcp:host=10.0.0.1:port=9051", "10.0.0.1:9051"),
            ("tcp:[::1]:9051", "[::1]:9051"),
        ];
        for (input, expected) in cases {
            assert_eq!(parse_control_endpoint(input).unwrap(), tcp(expected));
        }
        for input in [
            "",
            "9051",
            "127.0.0.1:9051",
            "tcp:9051",
            "tcp:tor.example:9051",
            "tcp:127.0.0.1:0",
            "tcp:127.0.0.1:99999",
            "tcp:127.0.0.1:9051:timeout=5",
            "ssl:127.0.0.1:9051",
            "unix:relative/path",
        ] {
            assert!(parse_control_endpoint(input).is_err(), "{input:?}");
        }
        #[cfg(unix)]
        for input in ["unix:/run/tor/control", "unix:path=/run/tor/control"] {
            assert_eq!(
                parse_control_endpoint(input).unwrap(),
                Endpoint::Unix("/run/tor/control".into())
            );
        }
    }

    #[test]
    fn a_control_port_cannot_send_us_to_a_proxy_elsewhere() {
        let listeners: Vec<String> = [
            "203.0.113.5:9050",
            "evil.example:9050",
            "10.0.0.1:9050",
            "127.0.0.1:9050",
            "0.0.0.0:9052",
            "unix:relative",
        ]
        .map(str::to_owned)
        .to_vec();
        assert_eq!(
            usable_listeners(&listeners, &tcp("127.0.0.1:9051")),
            [tcp("127.0.0.1:9050"), tcp("127.0.0.1:9052")]
        );
        // A Tor on another machine, which the user named, may offer its own address.
        assert_eq!(
            usable_listeners(&listeners, &tcp("10.0.0.1:9051")),
            [
                tcp("10.0.0.1:9050"),
                tcp("127.0.0.1:9050"),
                tcp("10.0.0.1:9052")
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_listeners_come_first_quoted_or_not() {
        let listeners: Vec<String> = ["127.0.0.1:9050", "unix:/run/a", "unix:\"/run/b c\""]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(
            usable_listeners(&listeners, &tcp("127.0.0.1:9051")),
            [
                Endpoint::Unix("/run/a".into()),
                Endpoint::Unix("/run/b c".into()),
                tcp("127.0.0.1:9050")
            ]
        );
    }

    #[test]
    fn printable_escapes_and_truncates() {
        assert_eq!(printable("a\x1b[2J\r\n"), "a\\u{1b}[2J\\r\\n");
        assert_eq!(printable(&"x".repeat(5000)).len(), MAX_SHOWN_CHARS);
    }

    #[tokio::test]
    async fn the_default_control_port_names_the_socks_port() {
        let socks = FakeSocks::start(Script::Password).await;
        let control = FakeControl::null_auth(&socks.endpoint()).await;
        let (tor, lines) = find_in(Places {
            control: vec![closed_endpoint().await, control.endpoint()],
            socks: vec![],
        })
        .await;
        assert!(tor.unwrap().dialer.is_tor());
        assert_eq!(lines, [" using Tor via default control port"]);
        assert_eq!(socks.connections(), 1, "the probe");
        assert!(socks.requests().is_empty(), "the probe asks for nothing");
    }

    #[tokio::test]
    async fn without_a_control_port_the_second_socks_port_is_used() {
        let socks = FakeSocks::start(Script::Password).await;
        let (tor, lines) = find_in(Places {
            control: vec![closed_endpoint().await],
            socks: vec![closed_endpoint().await, socks.endpoint()],
        })
        .await;
        assert!(tor.unwrap().dialer.is_tor());
        assert_eq!(
            lines,
            [" unable to find default Tor control port, using SOCKS"]
        );
    }

    #[tokio::test]
    async fn no_tor_at_all_is_an_error() {
        let (tor, _) = find_in(Places {
            control: vec![closed_endpoint().await],
            socks: vec![closed_endpoint().await],
        })
        .await;
        let err = tor.unwrap_err();
        assert!(matches!(err, TorError::NotFound { .. }), "{err}");
    }

    #[tokio::test]
    async fn an_explicit_control_port_that_fails_is_final() {
        let mode = TorMode::ControlPort(closed_endpoint().await);
        let err = start(&mode, &|_| {}).await.unwrap_err();
        assert!(matches!(err, TorError::Control { .. }), "{err}");
    }
}
