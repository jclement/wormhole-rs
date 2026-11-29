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
use std::path::PathBuf;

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
    pub paths: KnownPaths,
}

/// The only paths a control port we found by ourselves can make us use. Any local program
/// could be listening there, and merely looking up a path of its choice could contact another
/// machine outside Tor (see [`control`]). Tor Browser has no entry: its folder depends on
/// where it is installed, and by default it uses a random password, not a cookie.
#[derive(Debug, Clone)]
pub struct KnownPaths {
    /// Cookie files.
    pub cookies: Vec<PathBuf>,
    /// Unix sockets that may be a SOCKS port.
    pub sockets: Vec<PathBuf>,
}

impl Default for KnownPaths {
    /// Debian's paths, and Tor's own default, which Homebrew's service uses as well.
    #[cfg(unix)]
    fn default() -> Self {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        // Tor does not use ~/.tor either if the home folder is `/`.
        let home = home.filter(|home| home.is_absolute() && home.parent().is_some());
        let mut cookies = vec![PathBuf::from("/run/tor/control.authcookie")];
        cookies.extend(home.map(|home| home.join(".tor/control_auth_cookie")));
        KnownPaths {
            cookies,
            sockets: vec!["/run/tor/socks".into()],
        }
    }

    /// None: no cookie is ever read for a port we found, which leaves Tor's SOCKS ports.
    #[cfg(not(unix))]
    fn default() -> Self {
        KnownPaths {
            cookies: Vec::new(),
            sockets: Vec::new(),
        }
    }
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
            paths: KnownPaths::default(),
        }
    }
}

/// Gets Tor ready as `mode` says. `status` receives progress lines, in upstream's wording
/// where it has one, safe to print. Dropping the future stops a Tor that is being launched.
pub async fn start(mode: &TorMode, status: &(dyn Fn(&str) + Sync)) -> Result<Tor, TorError> {
    match mode {
        TorMode::Find => find(&Places::default(), status).await,
        TorMode::ControlPort(endpoint) => {
            let dialer = via_control_port(endpoint, None).await?;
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
        if let Ok(dialer) = via_control_port(endpoint, Some(&places.paths)).await {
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
/// `paths` limits the paths the port may name. It is `None` only for a port the user named.
async fn via_control_port(
    endpoint: &Endpoint,
    paths: Option<&KnownPaths>,
) -> Result<Dialer, TorError> {
    let fail = |reason| TorError::Control {
        endpoint: endpoint.to_string(),
        reason,
    };
    let cookies = paths.map_or(CookiePolicy::WellKnownName, |paths| {
        CookiePolicy::Listed(paths.cookies.clone())
    });
    let mut control = ControlConnection::open(endpoint).await.map_err(fail)?;
    control.authenticate(&cookies).await.map_err(fail)?;
    let listeners = control.socks_listeners().await.map_err(fail)?;
    let usable = usable_listeners(&listeners, endpoint, paths);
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
/// there too. Unix sockets are limited by `paths`, because connecting to one looks its path
/// up; `None` is for a port the user named and for a Tor we launched.
pub(crate) fn usable_listeners(
    listeners: &[String],
    control: &Endpoint,
    paths: Option<&KnownPaths>,
) -> Vec<Endpoint> {
    #[cfg(not(unix))]
    let _ = paths; // no Unix sockets to limit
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
        // `OsStr`, because `Path` ignores repeated slashes and `.` when it compares.
        .filter(|path| {
            paths.is_none_or(|known| known.sockets.iter().any(|s| s.as_os_str() == *path))
        })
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

    fn no_paths() -> KnownPaths {
        KnownPaths {
            cookies: vec![],
            sockets: vec![],
        }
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
            usable_listeners(&listeners, &tcp("127.0.0.1:9051"), None),
            [tcp("127.0.0.1:9050"), tcp("127.0.0.1:9052")]
        );
        // A Tor on another machine, which the user named, may offer its own address.
        assert_eq!(
            usable_listeners(&listeners, &tcp("10.0.0.1:9051"), None),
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
            usable_listeners(&listeners, &tcp("127.0.0.1:9051"), None),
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
            paths: no_paths(),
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
            paths: no_paths(),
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
            paths: no_paths(),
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

    const COOKIE: [u8; 32] = [0x42; 32];

    /// A cookie file that authentication would succeed with, in a folder of its own.
    fn cookie_file() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control_auth_cookie");
        std::fs::write(&path, COOKIE).unwrap();
        (dir, path)
    }

    /// Each refused path is never read, and the search goes on to SOCKS, where the connection
    /// works by name. Where the file exists it is a valid cookie, so only the path check can
    /// be what refuses it.
    #[tokio::test]
    async fn a_found_port_cannot_choose_the_cookie_path() {
        let (_dir, real) = cookie_file();
        let (_listed_dir, listed) = cookie_file();
        let folder = listed.parent().unwrap().display().to_string();
        let folder_name = listed.parent().unwrap().file_name().unwrap();
        let folder_name = folder_name.to_string_lossy();
        let named = [
            PathBuf::from("/net/attacker.invalid/control_auth_cookie"),
            real,
            format!("{folder}/../{folder_name}/control_auth_cookie").into(),
            format!("{folder}-lookalike/control_auth_cookie").into(),
        ];
        for path in named {
            let echo = crate::testing::tor::echo_server().await;
            let socks = FakeSocks::start(Script::Password).await;
            socks.route("target.invalid", echo);
            let control_socks = FakeSocks::start(Script::Password).await;
            let control = FakeControl::safe_cookie(&control_socks.endpoint(), &path, COOKIE).await;
            let (tor, lines) = find_in(Places {
                control: vec![control.endpoint()],
                socks: vec![socks.endpoint()],
                paths: KnownPaths {
                    cookies: vec![listed.clone()],
                    sockets: vec![],
                },
            })
            .await;
            assert_eq!(control::tests::reads(), Vec::<PathBuf>::new(), "{path:?}");
            assert_eq!(control.commands(), ["PROTOCOLINFO 1"], "{path:?}");
            assert_eq!(control_socks.connections(), 0);
            assert_eq!(
                lines,
                [" unable to find default Tor control port, using SOCKS"]
            );
            let dialer = tor.unwrap().dialer;
            let trust = crate::net::Trust::Configured;
            dialer.connect("target.invalid", 7, trust).await.unwrap();
            assert_eq!(socks.requests().len(), 1, "only through the proxy");
        }
    }

    #[tokio::test]
    async fn a_listed_cookie_works_for_a_found_port() {
        let (_dir, path) = cookie_file();
        let socks = FakeSocks::start(Script::Password).await;
        let control = FakeControl::safe_cookie(&socks.endpoint(), &path, COOKIE).await;
        let (tor, lines) = find_in(Places {
            control: vec![control.endpoint()],
            socks: vec![],
            paths: KnownPaths {
                cookies: vec![path.clone()],
                sockets: vec![],
            },
        })
        .await;
        assert!(tor.unwrap().dialer.is_tor());
        assert_eq!(lines, [" using Tor via default control port"]);
        assert_eq!(control::tests::reads(), [path]);
    }

    #[tokio::test]
    async fn a_named_port_may_use_a_cookie_in_any_folder() {
        let (_dir, path) = cookie_file();
        let socks = FakeSocks::start(Script::Password).await;
        let control = FakeControl::safe_cookie(&socks.endpoint(), &path, COOKIE).await;
        let mode = TorMode::ControlPort(control.endpoint());
        assert!(start(&mode, &|_| {}).await.unwrap().dialer.is_tor());
        assert_eq!(control::tests::reads(), [path]);
    }

    #[cfg(unix)]
    #[test]
    fn a_found_port_cannot_choose_the_socks_socket_path() {
        let control = tcp("127.0.0.1:9051");
        let known = KnownPaths {
            cookies: vec![],
            sockets: vec!["/run/tor/socks".into()],
        };
        let refused: Vec<String> = [
            "unix:/net/attacker.invalid/socks",
            "unix:/run/tor/../tor/socks",
            "unix:/run//tor/socks",
            "unix:/run/tor/socks2",
        ]
        .map(str::to_owned)
        .to_vec();
        assert!(usable_listeners(&refused, &control, Some(&known)).is_empty());
        let allowed = ["unix:/run/tor/socks".to_owned()];
        assert_eq!(
            usable_listeners(&allowed, &control, Some(&known)),
            [Endpoint::Unix("/run/tor/socks".into())]
        );
        assert_eq!(usable_listeners(&refused[..1], &control, None).len(), 1);
    }

    #[test]
    fn the_default_paths_are_fixed_and_empty_off_unix() {
        let paths = KnownPaths::default();
        let network = |path: &PathBuf| path.starts_with("/net");
        assert!(!paths.sockets.iter().any(network));
        if cfg!(unix) {
            assert_eq!(
                paths.cookies[0].to_str(),
                Some("/run/tor/control.authcookie")
            );
            assert!(paths.cookies.len() <= 2, "{paths:?}");
        } else {
            assert!(paths.cookies.is_empty() && paths.sockets.is_empty());
        }
    }
}
