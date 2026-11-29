//! A deliberately small HTTP/1.1 GET client for `update`: one request per connection
//! (`Connection: close`), HTTPS through the rustls stack the mailbox client already uses, the
//! Mozilla root store from `webpki-roots`, a bounded number of redirects (GitHub release
//! downloads redirect once to a CDN), and a hard cap on every response body.
//!
//! Why not `ureq`/`reqwest`: we need exactly "GET these three URLs", and the TLS, socket and
//! header-parsing pieces (`tokio-rustls`, `httparse`, `http::Uri`) were already in the tree.
//! What we do not support, on purpose: proxies, compression, keep-alive, cookies, auth.
//!
//! Plain `http://` is refused unless the client was built with
//! [`HttpClient::allowing_plain_http`], which only the in-process test server uses; a
//! redirect from HTTPS to HTTP is refused under the same rule.

use std::sync::Arc;
use std::time::Duration;

use http::Uri;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{self, ClientConfig};

/// Most redirects followed before giving up (GitHub needs one; a loop needs to end).
pub const MAX_REDIRECTS: usize = 5;

/// Cap on the status line plus headers, which arrive before we know anything else.
const MAX_HEAD_BYTES: usize = 32 * 1024;

/// Most header lines parsed; GitHub sends about 30.
const MAX_HEADERS: usize = 64;

/// Longest chunk-size or trailer line in a chunked body.
const MAX_CHUNK_LINE: usize = 1024;

/// Default deadline for one whole request (connect, TLS, headers and body), so a stalled
/// server cannot hang `update` forever. Downloads of a few MiB fit comfortably.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

/// Why a GET failed.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    /// The URL could not be parsed or lacks a host.
    #[error("invalid URL {0:?}")]
    BadUrl(String),
    /// The URL (or a redirect) is not HTTPS.
    #[error("refusing non-HTTPS URL {0:?}")]
    Insecure(String),
    /// The TLS configuration could not be built (a broken crypto provider).
    #[error("setting up TLS: {0}")]
    Tls(String),
    /// TCP connect failed.
    #[error("connecting to {host}: {source}")]
    Connect {
        /// Host and port we tried.
        host: String,
        /// The socket error.
        source: std::io::Error,
    },
    /// The TLS handshake or a later read/write failed.
    #[error("talking to {host}: {source}")]
    Io {
        /// Host we were talking to.
        host: String,
        /// The I/O (or TLS, wrapped as I/O by tokio-rustls) error.
        source: std::io::Error,
    },
    /// The whole request took longer than the client's timeout.
    #[error("timed out after {0:?}")]
    Timeout(Duration),
    /// More than [`MAX_REDIRECTS`] redirects.
    #[error("too many redirects (more than {0})")]
    TooManyRedirects(usize),
    /// The server answered with a status other than 200 or a redirect.
    #[error("server answered HTTP {0}")]
    Status(u16),
    /// The body (or the headers) exceeded the caller's limit.
    #[error("response larger than {0} bytes")]
    TooLarge(usize),
    /// The response was not valid HTTP/1.1.
    #[error("malformed HTTP response: {0}")]
    Malformed(String),
}

/// An HTTP GET client. Cheap to clone.
#[derive(Clone)]
pub struct HttpClient {
    tls: TlsConnector,
    user_agent: String,
    allow_plain_http: bool,
    timeout: Duration,
}

impl HttpClient {
    /// An HTTPS-only client sending `user_agent` (which must carry no personal details:
    /// `wormhole-rs/<version>`), with the default timeout.
    pub fn new(user_agent: impl Into<String>) -> Result<Self, HttpError> {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        // An explicit provider rather than the process default: nothing else in the binary
        // installs one, and this way the choice is visible here.
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| HttpError::Tls(err.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            tls: TlsConnector::from(Arc::new(config)),
            user_agent: user_agent.into(),
            allow_plain_http: false,
            timeout: DEFAULT_TIMEOUT,
        })
    }

    /// Also accept `http://` URLs. For the in-process test server only.
    pub fn allowing_plain_http(mut self) -> Self {
        self.allow_plain_http = true;
        self
    }

    /// Replaces the per-request deadline.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// GETs `url`, following up to [`MAX_REDIRECTS`] redirects, and returns the body of the
    /// final 200 response. Fails with [`HttpError::TooLarge`] as soon as the body is known to
    /// exceed `limit` bytes, without reading the rest.
    pub async fn get(&self, url: &str, accept: &str, limit: usize) -> Result<Vec<u8>, HttpError> {
        let mut current = url.to_owned();
        for _ in 0..=MAX_REDIRECTS {
            let target = Target::parse(&current, self.allow_plain_http)?;
            let request = self.get_once(&target, accept, limit);
            let reply = tokio::time::timeout(self.timeout, request)
                .await
                .map_err(|_| HttpError::Timeout(self.timeout))??;
            match reply {
                Reply::Body(body) => return Ok(body),
                Reply::Redirect(location) => current = target.resolve(&location)?,
            }
        }
        Err(HttpError::TooManyRedirects(MAX_REDIRECTS))
    }

    /// One request, without following redirects. Connects directly on purpose: `update` has
    /// no Tor option, and the background check does not run with Tor (`cli::run`).
    #[allow(clippy::disallowed_methods)]
    async fn get_once(
        &self,
        target: &Target,
        accept: &str,
        limit: usize,
    ) -> Result<Reply, HttpError> {
        let address = format!("{}:{}", target.host, target.port);
        let tcp = TcpStream::connect(&address)
            .await
            .map_err(|source| HttpError::Connect {
                host: address.clone(),
                source,
            })?;
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: {accept}\r\n\
             Accept-Encoding: identity\r\nConnection: close\r\n\r\n",
            target.path, target.host_header, self.user_agent
        );
        let io_error = |source| HttpError::Io {
            host: target.host.clone(),
            source,
        };
        if !target.tls {
            return exchange(tcp, &request, limit)
                .await
                .map_err(|e| e.at(target));
        }
        let name = ServerName::try_from(target.host.clone())
            .map_err(|_| HttpError::BadUrl(target.host.clone()))?;
        let stream = self.tls.connect(name, tcp).await.map_err(io_error)?;
        exchange(stream, &request, limit)
            .await
            .map_err(|e| e.at(target))
    }
}

/// What one request produced.
enum Reply {
    Body(Vec<u8>),
    Redirect(String),
}

/// A parsed request target.
struct Target {
    tls: bool,
    host: String,
    port: u16,
    /// `Host:` header value (with the port when it is not the scheme's default).
    host_header: String,
    /// Path and query, at least `/`.
    path: String,
}

impl Target {
    fn parse(url: &str, allow_plain_http: bool) -> Result<Self, HttpError> {
        let uri: Uri = url.parse().map_err(|_| HttpError::BadUrl(url.to_owned()))?;
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") if allow_plain_http => false,
            Some("http") => return Err(HttpError::Insecure(url.to_owned())),
            _ => return Err(HttpError::BadUrl(url.to_owned())),
        };
        let authority = uri
            .authority()
            .ok_or_else(|| HttpError::BadUrl(url.to_owned()))?;
        if authority.as_str().contains('@') {
            // userinfo would be sent nowhere useful and only hides the real host
            return Err(HttpError::BadUrl(url.to_owned()));
        }
        let host = authority.host().trim_matches(['[', ']']).to_owned();
        if host.is_empty() {
            return Err(HttpError::BadUrl(url.to_owned()));
        }
        let default_port = if tls { 443 } else { 80 };
        let port = authority.port_u16().unwrap_or(default_port);
        let host_header = match authority.port_u16() {
            Some(port) if port != default_port => format!("{}:{port}", authority.host()),
            _ => authority.host().to_owned(),
        };
        let path = uri.path_and_query().map_or("/", |p| p.as_str()).to_owned();
        let path = if path.is_empty() { "/".into() } else { path };
        Ok(Self {
            tls,
            host,
            port,
            host_header,
            path,
        })
    }

    /// Turns a `Location` header into an absolute URL: absolute URLs as they are, and
    /// absolute paths (`/x`) against this target's origin. Relative paths are not used by
    /// GitHub and are refused rather than guessed at.
    fn resolve(&self, location: &str) -> Result<String, HttpError> {
        if location.starts_with("https://") || location.starts_with("http://") {
            return Ok(location.to_owned());
        }
        if location.starts_with('/') && !location.starts_with("//") {
            let scheme = if self.tls { "https" } else { "http" };
            return Ok(format!("{scheme}://{}{location}", self.host_header));
        }
        Err(HttpError::Malformed(format!(
            "unsupported redirect location {location:?}"
        )))
    }
}

/// An error from the exchange, before we know which host to blame for I/O failures.
enum ExchangeError {
    Io(std::io::Error),
    Http(HttpError),
}

impl ExchangeError {
    fn at(self, target: &Target) -> HttpError {
        match self {
            ExchangeError::Io(source) => HttpError::Io {
                host: target.host.clone(),
                source,
            },
            ExchangeError::Http(err) => err,
        }
    }
}

impl From<std::io::Error> for ExchangeError {
    fn from(err: std::io::Error) -> Self {
        ExchangeError::Io(err)
    }
}

impl From<HttpError> for ExchangeError {
    fn from(err: HttpError) -> Self {
        ExchangeError::Http(err)
    }
}

/// Sends `request` and reads one response from `stream`.
async fn exchange<S>(mut stream: S, request: &str, limit: usize) -> Result<Reply, ExchangeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let (head, leftover) = read_head(&mut stream).await?;
    let head = parse_head(&head)?;
    if let Some(location) = head.location.filter(|_| is_redirect(head.status)) {
        return Ok(Reply::Redirect(location));
    }
    if head.status != 200 {
        return Err(HttpError::Status(head.status).into());
    }
    let mut body = BufReader::new(leftover.as_slice().chain(stream));
    let bytes = if head.chunked {
        read_chunked(&mut body, limit).await?
    } else if let Some(length) = head.content_length {
        read_exact_length(&mut body, length, limit).await?
    } else {
        read_to_end_limited(&mut body, limit).await?
    };
    Ok(Reply::Body(bytes))
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Reads until the blank line ending the headers; returns the head and any body bytes that
/// arrived in the same reads.
async fn read_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(Vec<u8>, Vec<u8>), ExchangeError> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = find_head_end(&buffer) {
            let leftover = buffer.split_off(end);
            return Ok((buffer, leftover));
        }
        if buffer.len() > MAX_HEAD_BYTES {
            return Err(HttpError::TooLarge(MAX_HEAD_BYTES).into());
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(
                HttpError::Malformed("connection closed before the headers ended".into()).into(),
            );
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

/// The parts of a response head we act on.
struct Head {
    status: u16,
    location: Option<String>,
    content_length: Option<usize>,
    chunked: bool,
}

fn parse_head(bytes: &[u8]) -> Result<Head, HttpError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut response = httparse::Response::new(&mut headers);
    match response.parse(bytes) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => return Err(HttpError::Malformed("truncated head".into())),
        Err(err) => return Err(HttpError::Malformed(err.to_string())),
    }
    let status = response
        .code
        .ok_or_else(|| HttpError::Malformed("no status code".into()))?;
    let mut head = Head {
        status,
        location: None,
        content_length: None,
        chunked: false,
    };
    for header in response.headers.iter() {
        let value = std::str::from_utf8(header.value)
            .map_err(|_| HttpError::Malformed(format!("non-UTF-8 {} header", header.name)))?
            .trim();
        if header.name.eq_ignore_ascii_case("location") {
            head.location = Some(value.to_owned());
        } else if header.name.eq_ignore_ascii_case("content-length") {
            let length = value
                .parse()
                .map_err(|_| HttpError::Malformed(format!("bad Content-Length {value:?}")))?;
            if head
                .content_length
                .is_some_and(|previous| previous != length)
            {
                return Err(HttpError::Malformed(
                    "conflicting Content-Length headers".into(),
                ));
            }
            head.content_length = Some(length);
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            head.chunked = value
                .rsplit(',')
                .next()
                .is_some_and(|last| last.trim().eq_ignore_ascii_case("chunked"));
        }
    }
    Ok(head)
}

async fn read_exact_length<R: AsyncRead + Unpin>(
    reader: &mut R,
    length: usize,
    limit: usize,
) -> Result<Vec<u8>, ExchangeError> {
    if length > limit {
        return Err(HttpError::TooLarge(limit).into());
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            ExchangeError::Http(HttpError::Malformed(
                "body shorter than Content-Length".into(),
            ))
        } else {
            ExchangeError::Io(err)
        }
    })?;
    Ok(body)
}

async fn read_to_end_limited<R: AsyncRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Vec<u8>, ExchangeError> {
    let mut body = Vec::new();
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    reader.take(cap).read_to_end(&mut body).await?;
    if body.len() > limit {
        return Err(HttpError::TooLarge(limit).into());
    }
    Ok(body)
}

/// Decodes a `Transfer-Encoding: chunked` body, stopping as soon as it passes `limit`.
async fn read_chunked<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Vec<u8>, ExchangeError> {
    let mut body = Vec::new();
    loop {
        let line = read_line(reader).await?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| HttpError::Malformed(format!("bad chunk size {size_text:?}")))?;
        if size == 0 {
            // trailers, then the blank line that ends the message
            while !read_line(reader).await?.is_empty() {}
            return Ok(body);
        }
        if size > limit.saturating_sub(body.len()) {
            return Err(HttpError::TooLarge(limit).into());
        }
        let start = body.len();
        body.resize(start + size, 0);
        reader.read_exact(&mut body[start..]).await?;
        if !read_line(reader).await?.is_empty() {
            return Err(HttpError::Malformed("chunk longer than its size".into()).into());
        }
    }
}

/// Reads one CRLF-terminated line of at most [`MAX_CHUNK_LINE`] bytes, without the CRLF.
async fn read_line<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<String, ExchangeError> {
    let mut line = Vec::new();
    let cap = MAX_CHUNK_LINE as u64 + 2;
    (&mut *reader)
        .take(cap)
        .read_until(b'\n', &mut line)
        .await?;
    let Some(stripped) = line.strip_suffix(b"\r\n") else {
        return Err(HttpError::Malformed("unterminated or over-long chunk line".into()).into());
    };
    String::from_utf8(stripped.to_vec())
        .map_err(|_| HttpError::Malformed("non-UTF-8 chunk line".into()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_parse_with_defaults() {
        let t = Target::parse("https://api.github.com/repos/x/y?a=1", false).unwrap();
        assert!(t.tls);
        assert_eq!((t.host.as_str(), t.port), ("api.github.com", 443));
        assert_eq!(t.host_header, "api.github.com");
        assert_eq!(t.path, "/repos/x/y?a=1");
        let t = Target::parse("http://127.0.0.1:8080", true).unwrap();
        assert_eq!((t.port, t.path.as_str()), (8080, "/"));
        assert_eq!(t.host_header, "127.0.0.1:8080");
    }

    #[test]
    fn plain_http_and_odd_urls_are_refused() {
        assert!(matches!(
            Target::parse("http://example.com/", false),
            Err(HttpError::Insecure(_))
        ));
        for bad in ["ftp://x/", "https://", "not a url", "https://user@host/"] {
            assert!(Target::parse(bad, true).is_err(), "{bad}");
        }
    }

    #[test]
    fn redirects_resolve_absolute_and_root_relative_only() {
        let t = Target::parse("https://github.com/a/b", false).unwrap();
        assert_eq!(
            t.resolve("https://cdn.example/x").unwrap(),
            "https://cdn.example/x"
        );
        assert_eq!(t.resolve("/c/d").unwrap(), "https://github.com/c/d");
        assert!(t.resolve("relative/path").is_err());
        assert!(t.resolve("//evil.example/x").is_err());
    }

    #[tokio::test]
    async fn chunked_bodies_decode_and_respect_the_limit() {
        let raw = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nTrailer: x\r\n\r\n";
        let mut reader = BufReader::new(&raw[..]);
        let body = read_chunked(&mut reader, 100).await.ok().unwrap();
        assert_eq!(body, b"Wikipedia");
        let mut reader = BufReader::new(&raw[..]);
        assert!(matches!(
            read_chunked(&mut reader, 8).await,
            Err(ExchangeError::Http(HttpError::TooLarge(8)))
        ));
        let mut reader = BufReader::new(&b"zz\r\n"[..]);
        assert!(read_chunked(&mut reader, 8).await.is_err());
    }

    #[test]
    fn heads_reject_conflicting_lengths() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n";
        assert!(parse_head(head).is_err());
        let head = b"HTTP/1.1 302 Found\r\nLocation: /x\r\n\r\n";
        let parsed = parse_head(head).unwrap();
        assert_eq!(
            (parsed.status, parsed.location.as_deref()),
            (302, Some("/x"))
        );
    }
}
