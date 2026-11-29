//! Every outbound connection a wormhole makes goes through a [`Dialer`].
//!
//! This covers the sockets we open. The OS opens files, and if one is on a network mount, it
//! connects to that server by itself (README, "Tor").
//!
//! A dialer is either direct (ordinary TCP, the OS resolver) or Tor (a SOCKS5 proxy, names
//! resolved at the far end). It is a value passed through the configs, never global state:
//! `TransitConfig::dialer` supplies a transfer's mailbox connection too, and a dilated wormhole
//! reuses the dialer of its mailbox connection, so no layer can end up on a different network
//! from the others. The Tor arm has no code path to a direct connection or to the resolver:
//! if the proxy fails, the dial fails.
//!
//! `clippy.toml` forbids the functions that open sockets or resolve names everywhere else, so
//! a new direct dial fails `mise run lint` unless someone writes down why it is allowed.

pub mod address;
pub mod socks;

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;

use socks::SocksProxy;

/// How much longer than usual a connection plus its first exchange may take over Tor, which
/// may have to build a circuit first. Tor itself gives up on a stream after two minutes.
const TOR_PATIENCE: Duration = Duration::from_secs(120);

/// Who chose the address being dialled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// Our own user (`--relay-url`, `--transit-helper`). Passed to Tor as given, private
    /// addresses included: the user may run their own Tor network or address mapping, and
    /// Tor refuses internal addresses by default. It is never dialled around Tor.
    Configured,
    /// The peer, in a hint. Over Tor only public targets are allowed
    /// ([`address::is_public_target`]).
    Peer,
}

/// Opens outbound connections, either directly or only through Tor. Cheap to clone.
#[derive(Debug, Clone, Default)]
pub struct Dialer {
    /// `None` is direct.
    tor: Option<SocksProxy>,
}

impl Dialer {
    /// Ordinary TCP connections.
    pub fn direct() -> Self {
        Dialer { tor: None }
    }

    /// Connections only through this Tor SOCKS proxy.
    pub fn tor(proxy: SocksProxy) -> Self {
        Dialer { tor: Some(proxy) }
    }

    /// Whether connections go through Tor. Callers must then not listen, look at network
    /// interfaces, or advertise any address of ours.
    pub fn is_tor(&self) -> bool {
        self.tor.is_some()
    }

    /// Whether [`Dialer::connect`] would try this target at all. Always true when direct.
    pub fn permits(&self, host: &str, trust: Trust) -> bool {
        !self.is_tor() || trust == Trust::Configured || address::is_public_target(host)
    }

    /// `usual`, raised when connections go through Tor.
    pub fn patience(&self, usual: Duration) -> Duration {
        if self.is_tor() {
            usual.max(TOR_PATIENCE)
        } else {
            usual
        }
    }

    /// Connects to `host:port`. Over Tor, `host` goes to the proxy unresolved. Callers bound
    /// the total time; the proxy's own replies are bounded in [`socks`].
    pub async fn connect(&self, host: &str, port: u16, trust: Trust) -> io::Result<Stream> {
        let Some(proxy) = &self.tor else {
            return connect_direct(host, port).await;
        };
        if !self.permits(host, trust) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "not a public address, so not dialled over Tor",
            ));
        }
        proxy.connect(host, port).await
    }
}

/// The one direct dial behind a [`Dialer`]; only reached when no Tor proxy is set.
#[allow(clippy::disallowed_methods)]
async fn connect_direct(host: &str, port: u16) -> io::Result<Stream> {
    TcpStream::connect((host, port)).await.map(Stream::Tcp)
}

// ---- Local endpoints ----

/// Where a local service (Tor's SOCKS or control port) listens. Always an address or a path,
/// never a name, so connecting to it cannot involve the resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(std::path::PathBuf),
}

impl Endpoint {
    /// Connects to the service itself. This is the way *to* Tor, not around it.
    #[allow(clippy::disallowed_methods)]
    pub(crate) async fn connect(&self) -> io::Result<Stream> {
        match self {
            Endpoint::Tcp(address) => TcpStream::connect(address).await.map(Stream::Tcp),
            #[cfg(unix)]
            Endpoint::Unix(path) => UnixStream::connect(path).await.map(Stream::Unix),
        }
    }
}

impl std::fmt::Display for Endpoint {
    /// Python's endpoint syntax. A path can come from a control port, so it is escaped.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Endpoint::Tcp(address) => write!(f, "tcp:{address}"),
            #[cfg(unix)]
            Endpoint::Unix(path) => {
                write!(f, "unix:{}", path.to_string_lossy().escape_debug())
            }
        }
    }
}

// ---- Streams ----

/// An open connection: TCP, or a Unix socket to a local Tor (which carries the bytes on).
#[derive(Debug)]
pub enum Stream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

/// The reading half of a split [`Stream`].
pub type BoxRead = Box<dyn AsyncRead + Send + Unpin>;
/// The writing half of a split [`Stream`].
pub type BoxWrite = Box<dyn AsyncWrite + Send + Unpin>;

impl Stream {
    /// Turns Nagle's algorithm off, best effort; Unix sockets have none.
    pub fn set_nodelay(&self) {
        match self {
            Stream::Tcp(stream) => drop(stream.set_nodelay(true)),
            #[cfg(unix)]
            Stream::Unix(_) => {}
        }
    }

    /// The TCP peer. Over Tor this is the proxy, not the other end of the connection.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        match self {
            Stream::Tcp(stream) => stream.peer_addr().ok(),
            #[cfg(unix)]
            Stream::Unix(_) => None,
        }
    }

    /// Splits into independent halves without a lock between them.
    pub fn into_split(self) -> (BoxRead, BoxWrite) {
        match self {
            Stream::Tcp(stream) => {
                let (read, write) = stream.into_split();
                (Box::new(read), Box::new(write))
            }
            #[cfg(unix)]
            Stream::Unix(stream) => {
                let (read, write) = stream.into_split();
                (Box::new(read), Box::new(write))
            }
        }
    }
}

/// Runs one poll method on whichever socket this is.
macro_rules! delegate {
    ($self:ident, $stream:ident => $call:expr) => {
        match $self.get_mut() {
            Stream::Tcp($stream) => $call,
            #[cfg(unix)]
            Stream::Unix($stream) => $call,
        }
    };
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        delegate!(self, stream => Pin::new(stream).poll_read(cx, buf))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        delegate!(self, stream => Pin::new(stream).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        delegate!(self, stream => Pin::new(stream).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        delegate!(self, stream => Pin::new(stream).poll_shutdown(cx))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        delegate!(self, stream => Pin::new(stream).poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Stream::Tcp(stream) => stream.is_write_vectored(),
            #[cfg(unix)]
            Stream::Unix(stream) => stream.is_write_vectored(),
        }
    }
}
