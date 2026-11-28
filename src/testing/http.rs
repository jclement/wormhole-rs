//! An in-process HTTP/1.1 server for the `update` tests: canned responses by path over plain
//! TCP on 127.0.0.1, one request per connection (the client sends `Connection: close`). It
//! records each request's path and `User-Agent` so tests can assert what was asked for.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// One canned response.
#[derive(Debug, Clone)]
pub enum Route {
    /// `200 OK` with `Content-Length`.
    Body(Vec<u8>),
    /// `200 OK` with `Transfer-Encoding: chunked`, in chunks of the given size.
    Chunked(Vec<u8>, usize),
    /// `200 OK` with no length: the body ends when the connection closes.
    UntilClose(Vec<u8>),
    /// A `302` to the given location (absolute, or a path on this server).
    Redirect(String),
    /// Any other status, with an empty body.
    Status(u16),
}

/// A request the server saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenRequest {
    /// Request target (path and query).
    pub path: String,
    /// The `User-Agent` header, if sent.
    pub user_agent: Option<String>,
}

/// A running test server; stops when dropped.
pub struct HttpTestServer {
    base_url: String,
    routes: Arc<Mutex<HashMap<String, Route>>>,
    seen: Arc<Mutex<Vec<SeenRequest>>>,
    task: JoinHandle<()>,
}

impl HttpTestServer {
    /// Starts serving `routes` (path → response); unknown paths get 404.
    pub async fn start(routes: HashMap<String, Route>) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base_url = format!("http://{}", listener.local_addr()?);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let routes = Arc::new(Mutex::new(routes));
        let task = {
            let (seen, routes) = (seen.clone(), routes.clone());
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let (routes, seen) = (routes.clone(), seen.clone());
                    tokio::spawn(async move {
                        let _ = serve(socket, &routes, &seen).await;
                    });
                }
            })
        };
        Ok(Self {
            base_url,
            routes,
            seen,
            task,
        })
    }

    /// `http://127.0.0.1:<port>`.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// `base_url` + `path`.
    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    /// Adds or replaces a route (responses that embed the server's own URL need it to be
    /// running first).
    pub fn route(&self, path: &str, route: Route) {
        if let Ok(mut routes) = self.routes.lock() {
            routes.insert(path.to_owned(), route);
        }
    }

    /// Every request served so far, in order.
    pub fn seen(&self) -> Vec<SeenRequest> {
        self.seen.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

impl Drop for HttpTestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(
    mut socket: tokio::net::TcpStream,
    routes: &Mutex<HashMap<String, Route>>,
    seen: &Mutex<Vec<SeenRequest>>,
) -> std::io::Result<()> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 16 * 1024 {
        if socket.read(&mut byte).await? == 0 {
            return Ok(());
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head);
    let path = text.split_whitespace().nth(1).unwrap_or("/").to_owned();
    let user_agent = text
        .lines()
        .find_map(|l| l.strip_prefix("User-Agent: "))
        .map(str::to_owned);
    if let Ok(mut seen) = seen.lock() {
        seen.push(SeenRequest {
            path: path.clone(),
            user_agent,
        });
    }
    let route = routes.lock().ok().and_then(|r| r.get(&path).cloned());
    let response = render(&route.unwrap_or(Route::Status(404)));
    socket.write_all(&response).await?;
    socket.shutdown().await
}

fn render(route: &Route) -> Vec<u8> {
    match route {
        Route::Body(body) => {
            let mut out =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
            out.extend_from_slice(body);
            out
        }
        Route::Chunked(body, size) => {
            let mut out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            for chunk in body.chunks((*size).max(1)) {
                out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                out.extend_from_slice(chunk);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
            out
        }
        Route::UntilClose(body) => {
            let mut out = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
            out.extend_from_slice(body);
            out
        }
        Route::Redirect(location) => {
            format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n")
                .into_bytes()
        }
        Route::Status(code) => {
            format!("HTTP/1.1 {code} Nope\r\nContent-Length: 0\r\n\r\n").into_bytes()
        }
    }
}
