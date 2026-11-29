//! A small SOCKS5 client (RFC 1928 CONNECT, RFC 1929 username/password), enough to reach
//! hosts through Tor.
//!
//! - A host name is sent as a name (`ATYP` 3) and never resolved here; only an IP literal is
//!   sent as an address.
//! - Each [`SocksProxy`] carries a random username and password. Tor's default
//!   `IsolateSOCKSAuth` puts streams with different credentials on different circuits, so one
//!   run never shares a circuit with the user's other applications. A proxy that chooses "no
//!   authentication" works too, without that isolation.
//! - The proxy is not trusted: every reply has a fixed or one-byte-length size, nothing past
//!   a reply is read, each wait has a limit, and errors are our own text.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::{Endpoint, Stream};

const VERSION: u8 = 5;
const AUTH_VERSION: u8 = 1;
const NO_AUTH: u8 = 0;
const USERNAME_PASSWORD: u8 = 2;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;
const CONNECT: u8 = 1;
const ATYP_IPV4: u8 = 1;
const ATYP_NAME: u8 = 3;
const ATYP_IPV6: u8 = 4;

/// How long the local steps (connecting to the proxy, greeting, authentication) may take. Tor
/// answers these itself at once, so a slower proxy is stuck or is not a SOCKS proxy.
const LOCAL_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the proxy may take to reach the target. Just over Tor's own two-minute limit
/// (`SocksTimeout`), so that Tor's answer normally arrives first; callers usually stop sooner.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(125);

/// A SOCKS5 proxy and the credentials that keep this run's circuits to itself.
#[derive(Clone)]
pub struct SocksProxy {
    endpoint: Endpoint,
    /// Both the username and the password: random hex.
    isolation: String,
}

impl std::fmt::Debug for SocksProxy {
    /// Leaves out the credentials.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SocksProxy({})", self.endpoint)
    }
}

impl SocksProxy {
    /// A proxy at `endpoint`, with fresh random isolation credentials.
    pub fn new(endpoint: Endpoint) -> Self {
        let mut token = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut token);
        SocksProxy {
            endpoint,
            isolation: hex::encode(token),
        }
    }

    /// Where the proxy listens.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Checks that a SOCKS5 proxy answers at the endpoint, without asking it for anything.
    pub async fn probe(&self) -> io::Result<()> {
        self.greeted().await.map(drop)
    }

    /// Asks the proxy to connect to `host:port`; the returned stream is that connection.
    pub async fn connect(&self, host: &str, port: u16) -> io::Result<Stream> {
        let request = connect_request(host, port)?;
        let mut stream = self.greeted().await?;
        let exchange = async {
            stream.write_all(&request).await?;
            read_connect_reply(&mut stream).await
        };
        timeout(CONNECT_TIMEOUT, exchange)
            .await
            .map_err(|_| self.timed_out("did not finish connecting"))?
            .map_err(|err| self.explain(err))?;
        Ok(stream)
    }

    /// Connects to the proxy and authenticates.
    async fn greeted(&self) -> io::Result<Stream> {
        let exchange = async {
            let mut stream = self.endpoint.connect().await.map_err(|err| {
                io::Error::new(
                    err.kind(),
                    format!("cannot connect ({err}); is Tor running?"),
                )
            })?;
            stream.set_nodelay();
            self.authenticate(&mut stream).await?;
            Ok(stream)
        };
        timeout(LOCAL_TIMEOUT, exchange)
            .await
            .map_err(|_| self.timed_out("did not answer"))?
            .map_err(|err| self.explain(err))
    }

    /// Method negotiation. Both methods are offered: Tor picks username/password (unless its
    /// port says `PreferSOCKSNoAuth`).
    async fn authenticate(&self, stream: &mut Stream) -> io::Result<()> {
        stream
            .write_all(&[VERSION, 2, NO_AUTH, USERNAME_PASSWORD])
            .await?;
        let [version, method] = read_array(stream).await?;
        if version != VERSION {
            return Err(invalid("it is not a SOCKS5 proxy"));
        }
        match method {
            NO_AUTH => Ok(()),
            USERNAME_PASSWORD => self.send_credentials(stream).await,
            NO_ACCEPTABLE_METHOD => Err(invalid("it accepts none of our authentication methods")),
            _ => Err(invalid(
                "it chose an authentication method we did not offer",
            )),
        }
    }

    async fn send_credentials(&self, stream: &mut Stream) -> io::Result<()> {
        let secret = self.isolation.as_bytes();
        // 32 hex characters, so the length always fits its byte.
        let length = secret.len() as u8;
        let mut request = vec![AUTH_VERSION, length];
        request.extend_from_slice(secret);
        request.push(length);
        request.extend_from_slice(secret);
        stream.write_all(&request).await?;
        match read_array(stream).await? {
            [AUTH_VERSION, 0] => Ok(()),
            [AUTH_VERSION, _] => Err(invalid("it refused our credentials")),
            _ => Err(invalid("it sent a malformed authentication reply")),
        }
    }

    /// Says which proxy an error came from.
    fn explain(&self, err: io::Error) -> io::Error {
        let reason = match err.kind() {
            io::ErrorKind::UnexpectedEof => "it closed the connection early".to_owned(),
            _ => err.to_string(),
        };
        io::Error::new(
            err.kind(),
            format!("Tor SOCKS proxy at {}: {reason}", self.endpoint),
        )
    }

    fn timed_out(&self, what: &str) -> io::Error {
        self.explain(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("it {what} in time"),
        ))
    }
}

/// The CONNECT request for `host:port`, or an error for a host SOCKS5 cannot carry.
fn connect_request(host: &str, port: u16) -> io::Result<Vec<u8>> {
    let mut request = vec![VERSION, CONNECT, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(ATYP_IPV4);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(ATYP_IPV6);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let length = u8::try_from(host.len())
                .ok()
                .filter(|length| *length > 0 && host.bytes().all(|b| b.is_ascii_graphic()))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "the host name cannot be sent to a SOCKS proxy",
                    )
                })?;
            request.push(ATYP_NAME);
            request.push(length);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    Ok(request)
}

/// Reads exactly one CONNECT reply; the next byte belongs to the target. The bound address in
/// it means nothing for Tor and is discarded.
async fn read_connect_reply(stream: &mut Stream) -> io::Result<()> {
    let [version, reply] = read_array(stream).await?;
    if version != VERSION {
        return Err(invalid("it sent a malformed reply"));
    }
    if reply != 0 {
        return Err(io::Error::other(reply_text(reply)));
    }
    let [_reserved, kind] = read_array(stream).await?;
    let address_len = match kind {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_NAME => {
            let [length] = read_array(stream).await?;
            usize::from(length)
        }
        _ => return Err(invalid("it sent a malformed reply")),
    };
    // At most 255 address bytes and the port.
    let mut rest = [0u8; 255 + 2];
    stream.read_exact(&mut rest[..address_len + 2]).await?;
    Ok(())
}

/// What a failure code means: RFC 1928's, then Tor's `ExtendedErrors` for onion services.
fn reply_text(code: u8) -> String {
    let text = match code {
        1 => "general failure (Tor may still be connecting to its network)",
        2 => "the connection is not allowed (Tor refuses private addresses)",
        3 => "network unreachable",
        4 => "host unreachable (or its name was not found)",
        5 => "connection refused by the host",
        6 => "the connection timed out",
        7 => "command not supported",
        8 => "address type not supported",
        0xf0 => "onion service not found",
        0xf1 => "onion service descriptor is invalid",
        0xf2 => "onion service introduction failed",
        0xf3 => "onion service rendezvous failed",
        0xf4 => "onion service needs client authorization",
        0xf5 => "onion service client authorization is wrong",
        0xf6 => "onion address is invalid",
        0xf7 => "onion service introduction timed out",
        _ => return format!("it failed with unknown code {code}"),
    };
    text.to_owned()
}

async fn read_array<const N: usize>(stream: &mut Stream) -> io::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{Dialer, Trust};
    use crate::testing::tor::{FakeSocks, Script, Target};

    async fn connect_to(script: Script) -> io::Error {
        let socks = FakeSocks::start(script).await;
        SocksProxy::new(socks.endpoint())
            .connect("host.example", 80)
            .await
            .expect_err("the proxy misbehaves")
    }

    #[test]
    fn requests_carry_names_as_names_and_literals_as_addresses() {
        assert_eq!(
            connect_request("a.io", 4000).unwrap(),
            [5, 1, 0, 3, 4, b'a', b'.', b'i', b'o', 0x0f, 0xa0]
        );
        assert_eq!(
            connect_request("1.2.3.4", 80).unwrap(),
            [5, 1, 0, 1, 1, 2, 3, 4, 0, 80]
        );
        assert_eq!(
            connect_request("2606::1", 80).unwrap()[..6],
            [5, 1, 0, 4, 0x26, 6]
        );
        assert!(connect_request("", 80).is_err());
        assert!(connect_request("a\nb", 80).is_err());
        assert!(connect_request(&"a".repeat(255), 80).is_ok());
        assert!(connect_request(&"a".repeat(256), 80).is_err());
    }

    #[tokio::test]
    async fn credentials_are_stable_within_a_run_and_differ_between_runs() {
        let echo = crate::testing::tor::echo_server().await;
        let socks = FakeSocks::start(Script::Password).await;
        socks.route("echo.example", echo);
        let (first, second) = (
            SocksProxy::new(socks.endpoint()),
            SocksProxy::new(socks.endpoint()),
        );
        for proxy in [&first, &first, &second] {
            let mut stream = proxy.connect("echo.example", 7).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            assert_eq!(&read_array::<4>(&mut stream).await.unwrap(), b"ping");
        }
        let seen = socks.requests();
        assert!(
            seen.iter()
                .all(|r| r.target == Target::Name("echo.example".into()) && r.port == 7)
        );
        let users: Vec<_> = seen.iter().map(|r| r.username.clone().unwrap()).collect();
        assert_eq!(users[0], users[1]);
        assert_ne!(users[0], users[2]);
        assert!(!format!("{first:?}").contains(&users[0]));
    }

    #[tokio::test]
    async fn a_proxy_without_authentication_works() {
        let echo = crate::testing::tor::echo_server().await;
        let socks = FakeSocks::start(Script::NoAuth).await;
        socks.route("echo.example", echo);
        let proxy = SocksProxy::new(socks.endpoint());
        proxy.connect("echo.example", 7).await.unwrap();
        assert_eq!(socks.requests()[0].username, None);
    }

    #[tokio::test]
    async fn every_error_code_is_an_error_with_its_meaning() {
        for code in 1..=255u8 {
            let err = connect_to(Script::Refuse(code)).await.to_string();
            assert!(
                err.starts_with("Tor SOCKS proxy at tcp:127.0.0.1:"),
                "{err}"
            );
            assert!(err.ends_with(&reply_text(code)), "{err}");
        }
    }

    #[tokio::test]
    async fn malformed_and_truncated_replies_are_errors() {
        let cases: [(&[u8], &str); 9] = [
            (b"", "closed the connection early"),
            (b"\x05", "closed the connection early"),
            (b"HTTP/1.0 400 Bad Request\r\n", "not a SOCKS5 proxy"),
            (b"\x05\xff", "none of our authentication methods"),
            (b"\x05\x01", "did not offer"),
            (b"\x05\x02\x01\x01", "refused our credentials"),
            (b"\x05\x02\x09\x00", "malformed authentication reply"),
            (b"\x05\x00\x04\x00\x00\x01", "malformed reply"),
            (b"\x05\x00\x05\x00\x00\x09", "malformed reply"),
        ];
        for (bytes, expected) in cases {
            let err = connect_to(Script::Raw(bytes.to_vec())).await.to_string();
            assert!(err.contains(expected), "{bytes:?}: {err}");
        }
        // A reply cut off inside its address.
        let err = connect_to(Script::Raw(b"\x05\x00\x05\x00\x00\x03\xffabc".to_vec())).await;
        assert!(err.to_string().contains("closed the connection early"));
    }

    #[tokio::test]
    async fn the_longest_reply_is_consumed_exactly() {
        let mut bytes = b"\x05\x00\x05\x00\x00\x03\xff".to_vec();
        bytes.extend_from_slice(&[b'x'; 255 + 2]);
        bytes.extend_from_slice(b"data");
        let socks = FakeSocks::start(Script::Raw(bytes)).await;
        let mut stream = SocksProxy::new(socks.endpoint())
            .connect("host.example", 80)
            .await
            .unwrap();
        assert_eq!(&read_array::<4>(&mut stream).await.unwrap(), b"data");
    }

    /// A plain listener rather than `FakeSocks`, with the clock paused only once the proxy
    /// has accepted: a paused clock jumps ahead whenever the runtime is idle.
    #[tokio::test]
    async fn a_silent_proxy_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint::Tcp(listener.local_addr().unwrap());
        let probe = tokio::spawn(async move { SocksProxy::new(endpoint).probe().await });
        let (_held_open, _) = listener.accept().await.unwrap();
        tokio::time::pause();
        let err = probe.await.unwrap().expect_err("silent proxy");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("did not answer"), "{err}");
    }

    #[tokio::test]
    async fn a_tor_dialer_never_shows_the_proxy_a_private_peer_address() {
        let socks = FakeSocks::start(Script::Refuse(5)).await;
        let dialer = Dialer::tor(SocksProxy::new(socks.endpoint()));
        for host in ["127.0.0.1", "192.168.1.5", "::ffff:10.0.0.1", "localhost"] {
            let err = dialer.connect(host, 80, Trust::Peer).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{host}");
        }
        assert_eq!(socks.connections(), 0);
        // The user's own choice does go to Tor (and only there).
        assert!(
            dialer
                .connect("127.0.0.1", 80, Trust::Configured)
                .await
                .is_err()
        );
        assert_eq!(socks.requests().len(), 1);
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn a_dead_proxy_is_an_error_even_if_the_target_is_reachable() {
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint::Tcp(closed.local_addr().unwrap());
        drop(closed);
        let port = target.local_addr().unwrap().port();
        let err = Dialer::tor(SocksProxy::new(endpoint))
            .connect("127.0.0.1", port, Trust::Configured)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("is Tor running?"), "{err}");
        let accepted = timeout(Duration::from_millis(200), target.accept()).await;
        assert!(accepted.is_err(), "nothing may reach the target directly");
    }
}
