//! A fake Tor for tests: a SOCKS5 proxy that reaches only the names a test routes, and a
//! control port. Both record what they were asked, so tests can check what would have left
//! the machine, and in what form.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

use crate::net::Endpoint;
use crate::tor::control::cookie_mac;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Serves each connection to a new loopback port with `serve`. Aborting the returned task
/// stops everything.
async fn listen<F>(serve: impl Fn(TcpStream) -> F + Send + 'static) -> (SocketAddr, JoinHandle<()>)
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind a fake Tor port");
    let address = listener.local_addr().expect("fake Tor address");
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            connections.spawn(serve(stream));
            while connections.try_join_next().is_some() {}
        }
    });
    (address, task)
}

/// A loopback endpoint that nothing listens on.
pub async fn closed_endpoint() -> Endpoint {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    Endpoint::Tcp(listener.local_addr().expect("address"))
}

/// A server that sends back what it receives. It stops with the test's runtime.
pub async fn echo_server() -> SocketAddr {
    let (address, _task) = listen(|stream| async move {
        let (mut read, mut write) = stream.into_split();
        let _ = tokio::io::copy(&mut read, &mut write).await;
    })
    .await;
    address
}

// ---- SOCKS ----

/// How a [`FakeSocks`] behaves.
#[derive(Debug, Clone)]
pub enum Script {
    /// Like Tor: username/password, then connects to routed names.
    Password,
    /// The same, choosing "no authentication".
    NoAuth,
    /// Authenticates, then refuses each CONNECT with this code.
    Refuse(u8),
    /// Sends these bytes at once, whatever it is sent, then closes its side.
    Raw(Vec<u8>),
}

/// The target of a CONNECT, in the form it was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Name(String),
    /// The raw address bytes (4 or 16).
    Address(Vec<u8>),
}

/// One CONNECT request.
#[derive(Debug, Clone)]
pub struct Request {
    pub target: Target,
    pub port: u16,
    pub username: Option<String>,
}

#[derive(Default)]
struct SocksState {
    routes: HashMap<String, SocketAddr>,
    requests: Vec<Request>,
    connections: usize,
}

/// A SOCKS5 proxy. Dropping it stops it and every connection through it.
pub struct FakeSocks {
    address: SocketAddr,
    state: Arc<Mutex<SocksState>>,
    task: JoinHandle<()>,
}

impl Drop for FakeSocks {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeSocks {
    pub async fn start(script: Script) -> FakeSocks {
        let state = Arc::new(Mutex::new(SocksState::default()));
        let shared = Arc::clone(&state);
        let (address, task) = listen(move |stream| {
            let (script, state) = (script.clone(), Arc::clone(&shared));
            async move {
                lock(&state).connections += 1;
                let _ = serve_socks(stream, script, &state).await;
            }
        })
        .await;
        FakeSocks {
            address,
            state,
            task,
        }
    }

    pub fn endpoint(&self) -> Endpoint {
        Endpoint::Tcp(self.address)
    }

    /// Makes `name` (on any port) reachable, at `address`. Nothing else is.
    pub fn route(&self, name: &str, address: SocketAddr) {
        lock(&self.state).routes.insert(name.to_owned(), address);
    }

    /// Every CONNECT so far.
    pub fn requests(&self) -> Vec<Request> {
        lock(&self.state).requests.clone()
    }

    /// Connections accepted so far, probes included.
    pub fn connections(&self) -> usize {
        lock(&self.state).connections
    }
}

#[allow(clippy::disallowed_methods)] // the proxy's own side: it is what reaches the targets
async fn serve_socks(
    mut stream: TcpStream,
    script: Script,
    state: &Mutex<SocksState>,
) -> std::io::Result<()> {
    if let Script::Raw(bytes) = &script {
        stream.write_all(bytes).await?;
        stream.shutdown().await?;
        // Keep reading, so that closing does not reset the connection under the client.
        tokio::io::copy(&mut stream, &mut tokio::io::sink()).await?;
        return Ok(());
    }
    let _version = stream.read_u8().await?;
    let methods = read_counted(&mut stream).await?;
    let username = if matches!(script, Script::NoAuth) {
        assert!(methods.contains(&0), "client must offer no-auth");
        stream.write_all(&[5, 0]).await?;
        None
    } else {
        assert!(methods.contains(&2), "client must offer a password");
        stream.write_all(&[5, 2]).await?;
        let _version = stream.read_u8().await?;
        let username = read_counted(&mut stream).await?;
        let _password = read_counted(&mut stream).await?;
        stream.write_all(&[1, 0]).await?;
        Some(String::from_utf8_lossy(&username).into_owned())
    };
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    let target = if head[3] == 3 {
        let name = read_counted(&mut stream).await?;
        Target::Name(String::from_utf8_lossy(&name).into_owned())
    } else {
        let mut bytes = vec![0u8; if head[3] == 1 { 4 } else { 16 }];
        stream.read_exact(&mut bytes).await?;
        Target::Address(bytes)
    };
    let port = stream.read_u16().await?;
    let route = {
        let mut state = lock(state);
        state.requests.push(Request {
            target: target.clone(),
            port,
            username,
        });
        match &target {
            Target::Name(name) => state.routes.get(name).copied(),
            Target::Address(_) => None,
        }
    };
    let code = match (&script, route) {
        (Script::Refuse(code), _) => *code,
        (_, None) => 4,
        (_, Some(address)) => {
            let mut upstream = TcpStream::connect(address).await?;
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            copy_bidirectional(&mut stream, &mut upstream).await?;
            return Ok(());
        }
    };
    stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

/// Reads a length byte and that many bytes.
async fn read_counted(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut bytes = vec![0u8; usize::from(stream.read_u8().await?)];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

// ---- Control port ----

/// Produces the whole reply to one command; an empty one closes the connection.
type Responder = Box<dyn FnMut(&str) -> String + Send>;

/// A control port. Dropping it stops it.
pub struct FakeControl {
    address: SocketAddr,
    commands: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl Drop for FakeControl {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeControl {
    /// Needs no authentication and reports `socks` as its SOCKS port.
    pub async fn null_auth(socks: &Endpoint) -> FakeControl {
        let info = info_replies(socks);
        Self::start(move || {
            let info = info.clone();
            Box::new(move |command| match command {
                "PROTOCOLINFO 1" => {
                    "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250 OK\r\n".into()
                }
                other => info(other),
            })
        })
        .await
    }

    /// Names the cookie at `path` and proves it knows `cookie`; a `cookie` that differs from
    /// the file's contents makes it an impostor.
    pub async fn safe_cookie(socks: &Endpoint, path: &Path, cookie: [u8; 32]) -> FakeControl {
        let info = info_replies(socks);
        let path = path.display().to_string().replace('\\', "\\\\");
        Self::start(move || {
            let (info, path) = (info.clone(), path.clone());
            let mut expected = None;
            Box::new(move |command| {
                if command == "PROTOCOLINFO 1" {
                    return format!(
                        "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE,SAFECOOKIE \
                         COOKIEFILE=\"{path}\"\r\n250 OK\r\n"
                    );
                }
                if let Some(nonce) = command.strip_prefix("AUTHCHALLENGE SAFECOOKIE ") {
                    let (reply, proof) = challenge(&cookie, nonce);
                    expected = Some(proof);
                    return reply;
                }
                match (command.strip_prefix("AUTHENTICATE "), &expected) {
                    (Some(given), Some(proof)) if given == proof => "250 OK\r\n".into(),
                    (Some(_), _) => "515 Authentication failed\r\n".into(),
                    _ => info(command),
                }
            })
        })
        .await
    }

    /// Answers each connection's commands with these replies in order, then closes it.
    pub async fn scripted(replies: Vec<String>) -> FakeControl {
        Self::start(move || {
            let mut replies = replies.clone().into_iter();
            Box::new(move |_| replies.next().unwrap_or_default())
        })
        .await
    }

    async fn start(responder: impl Fn() -> Responder + Send + 'static) -> FakeControl {
        let commands = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&commands);
        let (address, task) =
            listen(move |stream| serve_control(stream, responder(), Arc::clone(&log))).await;
        FakeControl {
            address,
            commands,
            task,
        }
    }

    pub fn endpoint(&self) -> Endpoint {
        Endpoint::Tcp(self.address)
    }

    /// Every command received so far.
    pub fn commands(&self) -> Vec<String> {
        lock(&self.commands).clone()
    }
}

/// Replies to everything a client asks once it is authenticated.
fn info_replies(socks: &Endpoint) -> impl Fn(&str) -> String + Clone + Send + 'static {
    let listener = match socks {
        Endpoint::Tcp(address) => address.to_string(),
        #[cfg(unix)]
        Endpoint::Unix(path) => format!("unix:{}", path.display()),
    };
    // Halfway the first time it is asked, then ready.
    let asked = Arc::new(Mutex::new(false));
    move |command| match command {
        "GETINFO status/bootstrap-phase" => {
            let ready = std::mem::replace(&mut *lock(&asked), true);
            let (percent, summary) = if ready {
                (100, "Done")
            } else {
                (45, "Halfway")
            };
            format!(
                "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS={percent} TAG=x \
                 SUMMARY=\"{summary}\"\r\n250 OK\r\n"
            )
        }
        "GETINFO net/listeners/socks" => {
            format!("250-net/listeners/socks=\"{listener}\"\r\n250 OK\r\n")
        }
        _ => "250 OK\r\n".into(),
    }
}

/// The reply to `AUTHCHALLENGE SAFECOOKIE <nonce>`, and the proof the client must send next.
fn challenge(cookie: &[u8; 32], client_nonce: &str) -> (String, String) {
    use hmac::Mac;
    let client_nonce = hex::decode(client_nonce).expect("hex nonce");
    let server_nonce = [7u8; 32];
    let proof = |direction: &str| {
        let key = format!("Tor safe cookie authentication {direction} hash");
        let mac = cookie_mac(key.as_bytes(), cookie, &client_nonce, &server_nonce);
        hex::encode(mac.finalize().into_bytes())
    };
    let reply = format!(
        "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
        proof("server-to-controller").to_uppercase(),
        hex::encode(server_nonce)
    );
    (reply, proof("controller-to-server"))
}

async fn serve_control(
    stream: TcpStream,
    mut respond: Responder,
    commands: Arc<Mutex<Vec<String>>>,
) {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    while let Ok(Some(command)) = lines.next_line().await {
        let reply = respond(&command);
        lock(&commands).push(command);
        if reply.is_empty() || write.write_all(reply.as_bytes()).await.is_err() {
            return;
        }
    }
}
