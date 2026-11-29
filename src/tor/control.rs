//! The little of Tor's control protocol (`control-spec`) we need: authenticate, ask where the
//! SOCKS listeners are, and, for a Tor we launched, own it and watch it start.
//!
//! Whatever answers on the port is not trusted: lines, replies and waits are bounded, and text
//! is escaped before it goes into an error.
//!
//! **Cookies.** The port names the cookie file, so a hostile listener could name any file.
//! - Only `SAFECOOKIE` is used, never the older `COOKIE`, which hands the file's contents to
//!   whoever is listening. With `SAFECOOKIE` the other side must first prove that it knows the
//!   contents, and only an HMAC ever leaves this process.
//! - [`CookiePolicy`] decides from the text of the path alone, before any filesystem call.
//!   Even looking a path up can cause network traffic outside Tor: with autofs, anything
//!   under `/net/<host>/` contacts that host. So a port we found by ourselves can only name
//!   files on a fixed list. A port the user named is trusted further.
//! - An allowed file is used only if it is a regular file (not a symlink) of exactly 32
//!   bytes. If the user's home folder is on a network mount, so is the cookie in it, and the
//!   OS reads it over that mount, like any file the user has there.
//! - The contents never appear in an error or in `Debug` output.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::time::timeout;

use super::printable;
use crate::net::{BoxRead, BoxWrite, Endpoint};

/// How long connecting, or one command and its reply, may take. Tor answers locally at once.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest reply line accepted.
const MAX_LINE_BYTES: usize = 8 * 1024;
/// Most lines accepted in one reply; ours have at most five.
const MAX_REPLY_LINES: usize = 64;
/// Size of a cookie, and of each nonce and hash.
const COOKIE_LEN: usize = 32;
/// The names Tor gives its cookie file: its default, and Debian's `CookieAuthFile`.
const COOKIE_NAMES: [&str; 2] = ["control_auth_cookie", "control.authcookie"];

const SERVER_HASH_KEY: &[u8] = b"Tor safe cookie authentication server-to-controller hash";
const CLIENT_HASH_KEY: &[u8] = b"Tor safe cookie authentication controller-to-server hash";

/// Which cookie file may be read.
#[derive(Debug)]
pub enum CookiePolicy {
    /// A port we found by ourselves: one of these paths, character for character.
    Listed(Vec<PathBuf>),
    /// A port the user named: an absolute path whose file name is one that Tor uses. On
    /// Windows it must start with a drive letter.
    WellKnownName,
    /// A Tor we launched: this file, whatever the port says.
    Exactly(PathBuf),
}

/// An open control connection. Errors are plain sentences; the caller adds which port.
pub struct ControlConnection {
    reader: BufReader<BoxRead>,
    writer: BoxWrite,
}

impl std::fmt::Debug for ControlConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ControlConnection")
    }
}

/// What `PROTOCOLINFO` says about authentication.
#[derive(Debug, Default, PartialEq)]
struct AuthInfo {
    methods: Vec<String>,
    cookie_file: Option<String>,
}

impl ControlConnection {
    /// Connects, without sending anything yet.
    pub async fn open(endpoint: &Endpoint) -> Result<Self, String> {
        let stream = timeout(COMMAND_TIMEOUT, endpoint.connect())
            .await
            .map_err(|_| "timed out connecting".to_owned())?
            .map_err(|err| format!("cannot connect ({err})"))?;
        let (reader, writer) = stream.into_split();
        Ok(ControlConnection {
            reader: BufReader::new(reader),
            writer,
        })
    }

    /// Authenticates with `NULL` if Tor needs no secret, otherwise with `SAFECOOKIE`.
    pub async fn authenticate(&mut self, cookies: &CookiePolicy) -> Result<(), String> {
        let info = parse_auth_info(&self.command("PROTOCOLINFO 1").await?)?;
        let offers = |method: &str| info.methods.iter().any(|offered| offered == method);
        if offers("NULL") {
            return self.command("AUTHENTICATE").await.map(drop);
        }
        if !offers("SAFECOOKIE") {
            return Err(
                "it offers neither cookie (SAFECOOKIE) nor open authentication, and passwords \
                 are not supported"
                    .into(),
            );
        }
        let cookie = read_cookie(&cookie_path(cookies, info.cookie_file.as_deref())?)?;
        let mut client_nonce = [0u8; COOKIE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut client_nonce);
        let challenge = format!("AUTHCHALLENGE SAFECOOKIE {}", hex::encode(client_nonce));
        let reply = self.command(&challenge).await?;
        let answer = answer_challenge(&cookie, &client_nonce, &reply)?;
        let authenticate = format!("AUTHENTICATE {}", hex::encode(answer));
        self.command(&authenticate).await.map(drop)
    }

    /// Where Tor's SOCKS ports actually listen, e.g. `127.0.0.1:9050` or `unix:/run/tor/socks`.
    pub async fn socks_listeners(&mut self) -> Result<Vec<String>, String> {
        parse_quoted_list(&self.get_info("net/listeners/socks").await?)
    }

    /// How far Tor has got with connecting to its network: percent and a description (not
    /// escaped).
    pub async fn bootstrap_phase(&mut self) -> Result<(u8, String), String> {
        let phase = self.get_info("status/bootstrap-phase").await?;
        let fields = parse_fields(&phase)?;
        let percent = field(&fields, "PROGRESS")
            .and_then(|text| text.parse::<u8>().ok())
            .filter(|percent| *percent <= 100)
            .ok_or("it sent a malformed bootstrap status")?;
        let summary = field(&fields, "SUMMARY").unwrap_or_default().to_owned();
        Ok((percent, summary))
    }

    /// Makes Tor exit as soon as this connection closes, however we end.
    pub async fn take_ownership(&mut self) -> Result<(), String> {
        self.command("TAKEOWNERSHIP").await.map(drop)
    }

    /// `GETINFO key` for a single-line value.
    async fn get_info(&mut self, key: &str) -> Result<String, String> {
        let lines = self.command(&format!("GETINFO {key}")).await?;
        lines
            .iter()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
            .map(str::to_owned)
            .ok_or_else(|| format!("it did not answer GETINFO {key}"))
    }

    /// Sends one command and returns its reply's lines without their status codes. Any status
    /// but 250 is an error. Commands can hold secrets, so errors never repeat them.
    async fn command(&mut self, command: &str) -> Result<Vec<String>, String> {
        let exchange = async {
            self.writer
                .write_all(format!("{command}\r\n").as_bytes())
                .await
                .map_err(|err| format!("sending a command failed ({err})"))?;
            self.read_reply().await
        };
        timeout(COMMAND_TIMEOUT, exchange)
            .await
            .map_err(|_| "it did not answer in time".to_owned())?
    }

    async fn read_reply(&mut self) -> Result<Vec<String>, String> {
        let mut lines = Vec::new();
        while lines.len() < MAX_REPLY_LINES {
            let line = self.read_line().await?;
            let (Some(status), Some(separator), Some(text)) =
                (line.get(..3), line.get(3..4), line.get(4..))
            else {
                return Err("it does not speak the Tor control protocol".into());
            };
            if !status.bytes().all(|b| b.is_ascii_digit()) {
                return Err("it does not speak the Tor control protocol".into());
            }
            if status != "250" {
                return Err(format!("it answered \"{}\"", printable(&line)));
            }
            lines.push(text.to_owned());
            match separator {
                " " => return Ok(lines),
                "-" => {}
                // "+" starts a multi-line value; nothing we ask for has one.
                _ => return Err("it sent a reply of an unexpected form".into()),
            }
        }
        Err("its reply has too many lines".into())
    }

    /// One line without its line ending. Reads byte by byte (from a buffer) so that it stops
    /// at the limit.
    async fn read_line(&mut self) -> Result<String, String> {
        let mut line = Vec::new();
        loop {
            let byte = self
                .reader
                .read_u8()
                .await
                .map_err(|err| match err.kind() {
                    std::io::ErrorKind::UnexpectedEof => "it closed the connection".to_owned(),
                    _ => format!("reading its reply failed ({err})"),
                })?;
            if byte == b'\n' {
                break;
            }
            if line.len() == MAX_LINE_BYTES {
                return Err("its reply has a line that is too long".into());
            }
            line.push(byte);
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        String::from_utf8(line).map_err(|_| "its reply is not valid text".into())
    }
}

// ---- Cookie authentication ----

/// The cookie file to read: ours for a Tor we launched, otherwise the one the port named, if
/// the policy allows that path. Compares text only and must never touch the filesystem (see
/// the module docs), so nothing is canonicalized either.
fn cookie_path(policy: &CookiePolicy, named: Option<&str>) -> Result<PathBuf, String> {
    let named = match policy {
        CookiePolicy::Exactly(path) => return Ok(path.clone()),
        CookiePolicy::Listed(_) | CookiePolicy::WellKnownName => {
            named.ok_or("it did not name its cookie file")?
        }
    };
    if let CookiePolicy::Listed(listed) = policy {
        // `OsStr`, because `Path` ignores repeated slashes and `.` when it compares.
        return listed
            .iter()
            .find(|path| path.as_os_str() == named)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "its cookie file is not at a known place, so it was not read: \"{}\"",
                    printable(named)
                )
            });
    }
    let path = Path::new(named);
    let known_name = path
        .file_name()
        .is_some_and(|name| COOKIE_NAMES.iter().any(|known| name == *known));
    if !path.is_absolute() || !is_on_a_disk(path) || !known_name {
        return Err(format!(
            "it named an unexpected cookie file, which was not read: \"{}\" (expected a full \
             path ending in {})",
            printable(named),
            COOKIE_NAMES.join(" or ")
        ));
    }
    Ok(path.to_owned())
}

/// On Windows, only a drive path (`C:\...`): opening `\\server\share\...` would connect to
/// that server, outside Tor, and offer it the user's credentials.
#[cfg(windows)]
fn is_on_a_disk(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    matches!(
        path.components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))
    )
}

#[cfg(not(windows))]
fn is_on_a_disk(_path: &Path) -> bool {
    true
}

/// Reads a cookie: a regular file of exactly 32 bytes. On Unix it is opened without following
/// a symlink and without blocking, so a FIFO cannot hang us.
fn read_cookie(path: &Path) -> Result<[u8; COOKIE_LEN], String> {
    #[cfg(test)]
    tests::record_read(path)?;
    let shown = printable(&path.to_string_lossy());
    let cannot_read = |err: std::io::Error| {
        let hint = match err.kind() {
            std::io::ErrorKind::PermissionDenied => {
                "; on Debian, join the debian-tor group to use this port"
            }
            _ => "",
        };
        format!("cannot read its cookie file \"{shown}\" ({err}){hint}")
    };
    let wrong_kind = || format!("its cookie file \"{shown}\" is not a {COOKIE_LEN}-byte file");

    // Check before opening too: opening a device can have side effects.
    let found = std::fs::symlink_metadata(path).map_err(cannot_read)?;
    if !found.is_file() {
        return Err(wrong_kind());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, flags.bits() as i32);
    }
    let mut file = options.open(path).map_err(cannot_read)?;
    let opened = file.metadata().map_err(cannot_read)?;
    if !opened.is_file() || opened.len() != COOKIE_LEN as u64 {
        return Err(wrong_kind());
    }
    let mut cookie = [0u8; COOKIE_LEN];
    file.read_exact(&mut cookie).map_err(cannot_read)?;
    Ok(cookie)
}

/// Checks Tor's answer to our `AUTHCHALLENGE`, which proves that it knows the cookie, and
/// returns our own proof.
fn answer_challenge(
    cookie: &[u8; COOKIE_LEN],
    client_nonce: &[u8; COOKIE_LEN],
    reply: &[String],
) -> Result<[u8; COOKIE_LEN], String> {
    let malformed = || "it sent a malformed AUTHCHALLENGE reply".to_owned();
    let text = reply
        .first()
        .and_then(|line| line.strip_prefix("AUTHCHALLENGE "))
        .ok_or_else(malformed)?;
    let fields = parse_fields(text)?;
    let decode = |name| -> Option<[u8; COOKIE_LEN]> {
        let mut bytes = [0u8; COOKIE_LEN];
        hex::decode_to_slice(field(&fields, name)?, &mut bytes).ok()?;
        Some(bytes)
    };
    let server_hash = decode("SERVERHASH").ok_or_else(malformed)?;
    let server_nonce = decode("SERVERNONCE").ok_or_else(malformed)?;
    let proof = |key| cookie_mac(key, cookie, client_nonce, &server_nonce);
    proof(SERVER_HASH_KEY)
        .verify_slice(&server_hash)
        .map_err(|_| {
            "it does not know its own cookie (wrong server hash), so it may not be Tor".to_owned()
        })?;
    Ok(proof(CLIENT_HASH_KEY).finalize().into_bytes().into())
}

/// `HMAC-SHA256(key, cookie | client nonce | server nonce)`, not yet finished so that it can
/// be either produced or verified in constant time.
pub(crate) fn cookie_mac(
    key: &[u8],
    cookie: &[u8],
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC takes a key of any length"));
    mac.update(cookie);
    mac.update(client_nonce);
    mac.update(server_nonce);
    mac
}

// ---- Parsing ----

fn parse_auth_info(lines: &[String]) -> Result<AuthInfo, String> {
    let text = lines
        .iter()
        .find_map(|line| line.strip_prefix("AUTH "))
        .ok_or("it did not say how to authenticate")?;
    let fields = parse_fields(text)?;
    let methods = field(&fields, "METHODS")
        .ok_or("it did not say how to authenticate")?
        .split(',')
        .map(str::to_owned)
        .collect();
    Ok(AuthInfo {
        methods,
        cookie_file: field(&fields, "COOKIEFILE").map(str::to_owned),
    })
}

/// The value of `name` in parsed fields.
fn field<'a>(fields: &'a [(String, String)], name: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// Parses `KEY=value KEY="quoted value" WORD ...`. A bare word gets an empty value.
fn parse_fields(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut fields = Vec::new();
    let mut rest = text.trim_start();
    while !rest.is_empty() {
        let key_end = rest.find(['=', ' ']).unwrap_or(rest.len());
        let key = rest[..key_end].to_owned();
        rest = &rest[key_end..];
        let mut value = String::new();
        if let Some(after) = rest.strip_prefix('=') {
            (value, rest) = take_value(after)?;
        }
        fields.push((key, value));
        rest = rest.trim_start();
    }
    Ok(fields)
}

/// Parses a space-separated list of values, each quoted or bare.
fn parse_quoted_list(text: &str) -> Result<Vec<String>, String> {
    let mut values = Vec::new();
    let mut rest = text.trim_start();
    while !rest.is_empty() {
        let (value, after) = take_value(rest)?;
        values.push(value);
        rest = after.trim_start();
    }
    Ok(values)
}

/// Takes one value off the front: a quoted string, or everything up to a space.
fn take_value(text: &str) -> Result<(String, &str), String> {
    if let Some(quoted) = text.strip_prefix('"') {
        return take_quoted(quoted);
    }
    let end = text.find(' ').unwrap_or(text.len());
    Ok((text[..end].to_owned(), &text[end..]))
}

/// The rest of a quoted string whose opening quote has been taken, with the C escapes Tor
/// writes: `\n`, `\t`, `\r`, one to three octal digits, and otherwise the character itself.
/// Returns what follows the closing quote as well.
fn take_quoted(text: &str) -> Result<(String, &str), String> {
    let malformed = || "it sent a malformed quoted string".to_owned();
    let bytes = text.as_bytes();
    let mut value = Vec::new();
    let mut at = 0;
    loop {
        let byte = *bytes.get(at).ok_or_else(malformed)?;
        at += 1;
        match byte {
            b'"' => {
                let value = String::from_utf8(value).map_err(|_| malformed())?;
                return Ok((value, &text[at..]));
            }
            b'\\' => {
                let (unescaped, length) = unescape(&bytes[at..]).ok_or_else(malformed)?;
                value.push(unescaped);
                at += length;
            }
            other => value.push(other),
        }
    }
}

/// Decodes the escape after a backslash: the byte it means and how many bytes it took.
fn unescape(after: &[u8]) -> Option<(u8, usize)> {
    let digits = after
        .iter()
        .take(3)
        .take_while(|byte| (b'0'..=b'7').contains(byte))
        .count();
    if digits > 0 {
        let code = after[..digits]
            .iter()
            .fold(0u32, |code, digit| code * 8 + u32::from(digit - b'0'));
        return Some((u8::try_from(code).ok()?, digits));
    }
    let byte = match after.first()? {
        b'n' => b'\n',
        b't' => b'\t',
        b'r' => b'\r',
        other => *other,
    };
    Some((byte, 1))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::testing::tor::{FakeControl, closed_endpoint};
    use proptest::prelude::*;

    const COOKIE: [u8; COOKIE_LEN] = [0x5a; COOKIE_LEN];

    thread_local! {
        /// Every path [`read_cookie`] was called with on this thread, which is the whole of a
        /// `#[tokio::test]` (its runtime is single-threaded).
        static READS: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    /// Runs first in [`read_cookie`], before any filesystem call. It refuses `/net`, so even a
    /// build with the path check broken cannot trigger a real automount in a test.
    pub(super) fn record_read(path: &Path) -> Result<(), String> {
        READS.with_borrow_mut(|reads| reads.push(path.to_owned()));
        match path.starts_with("/net") {
            true => Err("tests never touch /net".into()),
            false => Ok(()),
        }
    }

    /// The paths read on this thread so far.
    pub(in crate::tor) fn reads() -> Vec<PathBuf> {
        READS.with_borrow(Clone::clone)
    }

    /// Both proofs for fixed inputs. The fake server uses [`cookie_mac`] too, so on its own it
    /// would agree with a wrong one. The expected values come from Python:
    ///
    /// ```python
    /// cookie, client, server = bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96))
    /// for way in ("server-to-controller", "controller-to-server"):
    ///     key = f"Tor safe cookie authentication {way} hash".encode()
    ///     print(hmac.new(key, cookie + client + server, hashlib.sha256).hexdigest())
    /// ```
    #[test]
    fn safecookie_proofs_match_python() {
        const SERVER: &str = "3c8780ab52365c0d080750447e5f64dabc00428c6c434579c2043e18c1f85389";
        const CLIENT: &str = "b47642df2d5abb84f69e6d02d41bed6b44aee33e69562528a82166fc98bc0b1e";
        let bytes = |from: u8| -> [u8; 32] { std::array::from_fn(|i| from + i as u8) };
        let (cookie, client, server) = (bytes(0), bytes(32), bytes(64));
        let reply = |hash: &str| {
            let nonce = hex::encode(server);
            [format!(
                "AUTHCHALLENGE SERVERHASH={hash} SERVERNONCE={nonce}"
            )]
        };
        let proof = answer_challenge(&cookie, &client, &reply(SERVER)).unwrap();
        assert_eq!(hex::encode(proof), CLIENT);
        assert!(answer_challenge(&cookie, &client, &reply(CLIENT)).is_err());
    }

    #[test]
    fn listed_paths_match_only_character_for_character() {
        let listed = CookiePolicy::Listed(vec!["/run/tor/control.authcookie".into()]);
        assert!(cookie_path(&listed, Some("/run/tor/control.authcookie")).is_ok());
        for other in [
            "",
            "/net/attacker.invalid/control_auth_cookie",
            "/net/attacker.invalid/control.authcookie",
            "/srv/tor/control.authcookie",
            "/run/tor/../tor/control.authcookie",
            "/run/tor/./control.authcookie",
            "/run//tor/control.authcookie",
            "//run/tor/control.authcookie",
            "/run/tor/control.authcookie/",
            "/run/tor-evil/control.authcookie",
            "/run/tor/control.authcookie2",
            "/net/h/run/tor/control.authcookie",
            "run/tor/control.authcookie",
        ] {
            assert!(cookie_path(&listed, Some(other)).is_err(), "{other:?}");
        }
        assert!(cookie_path(&listed, None).is_err());
        assert!(cookie_path(&CookiePolicy::Listed(vec![]), Some("/x")).is_err());
    }

    /// A directory holding a cookie file with Tor's default name.
    fn cookie_file(contents: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(COOKIE_NAMES[0]);
        std::fs::write(&path, contents).unwrap();
        (dir, path)
    }

    async fn authenticate(control: &FakeControl) -> Result<(), String> {
        ControlConnection::open(&control.endpoint())
            .await?
            .authenticate(&CookiePolicy::WellKnownName)
            .await
    }

    #[tokio::test]
    async fn safecookie_proves_both_sides_without_sending_the_cookie() {
        let (_dir, path) = cookie_file(&COOKIE);
        let control = FakeControl::safe_cookie(&closed_endpoint().await, &path, COOKIE).await;
        let mut connection = ControlConnection::open(&control.endpoint()).await.unwrap();
        connection
            .authenticate(&CookiePolicy::WellKnownName)
            .await
            .unwrap();
        assert_eq!(connection.socks_listeners().await.unwrap().len(), 1);
        let sent = control.commands().join("\n").to_lowercase();
        assert!(!sent.contains(&hex::encode(COOKIE)));
    }

    #[tokio::test]
    async fn a_server_that_does_not_know_the_cookie_gets_no_proof() {
        let (_dir, path) = cookie_file(&COOKIE);
        let control = FakeControl::safe_cookie(&closed_endpoint().await, &path, [1; 32]).await;
        let err = authenticate(&control).await.unwrap_err();
        assert!(err.contains("wrong server hash"), "{err}");
        assert!(!err.contains(&hex::encode(COOKIE)));
        let sent = control.commands();
        assert!(
            !sent.iter().any(|c| c.starts_with("AUTHENTICATE")),
            "{sent:?}"
        );
    }

    #[tokio::test]
    async fn null_authentication_works() {
        let control = FakeControl::null_auth(&closed_endpoint().await).await;
        authenticate(&control).await.unwrap();
        assert_eq!(control.commands(), ["PROTOCOLINFO 1", "AUTHENTICATE"]);
    }

    #[tokio::test]
    async fn the_plain_cookie_method_and_passwords_are_never_used() {
        let (_dir, path) = cookie_file(&COOKIE);
        for methods in ["COOKIE", "HASHEDPASSWORD", "COOKIE,HASHEDPASSWORD"] {
            let control = FakeControl::scripted(vec![format!(
                "250-AUTH METHODS={methods} COOKIEFILE=\"{}\"\r\n250 OK\r\n",
                path.display()
            )])
            .await;
            let err = authenticate(&control).await.unwrap_err();
            assert!(err.contains("passwords are not supported"), "{err}");
            assert_eq!(control.commands(), ["PROTOCOLINFO 1"]);
        }
    }

    #[tokio::test]
    async fn hostile_replies_are_bounded_and_escaped() {
        let cases = [
            ("".to_owned(), "closed the connection"),
            ("HTTP/1.1 400 Bad Request\r\n".into(), "does not speak"),
            ("é50 OK\r\n".into(), "does not speak"),
            ("x".repeat(MAX_LINE_BYTES + 10), "too long"),
            ("250-a\r\n".repeat(MAX_REPLY_LINES + 1), "too many lines"),
            ("250+info=\r\nx\r\n.\r\n".into(), "unexpected form"),
            ("250 OK\r\n".into(), "did not say how"),
            ("515 \x1b]0;owned\x07\r\n".into(), "\\u{1b}]0;owned\\u{7}"),
            (
                "250-AUTH METHODS=SAFECOOKIE COOKIEFILE=\"/unterminated\r\n250 OK\r\n".into(),
                "malformed quoted string",
            ),
            (
                "250-AUTH METHODS=SAFECOOKIE COOKIEFILE=\"/etc/pass\\033wd\"\r\n250 OK\r\n".into(),
                "/etc/pass\\u{1b}wd",
            ),
        ];
        for (reply, expected) in cases {
            let control = FakeControl::scripted(vec![reply]).await;
            let err = authenticate(&control).await.unwrap_err();
            assert!(err.contains(expected), "{expected:?} not in {err:?}");
            assert!(!err.contains('\x1b'));
        }
    }

    #[test]
    fn only_expected_cookie_paths_are_allowed() {
        let allowed = |path: &str| cookie_path(&CookiePolicy::WellKnownName, Some(path)).is_ok();
        #[cfg(unix)]
        {
            assert!(allowed("/run/tor/control.authcookie"));
            assert!(allowed("/home/u/.tor/control_auth_cookie"));
            assert!(!allowed("/home/u/.ssh/id_ed25519"));
            assert!(!allowed("/run/tor/control_auth_cookie/../../../etc/key"));
        }
        #[cfg(windows)]
        {
            assert!(allowed(r"C:\tor\control_auth_cookie"));
            assert!(!allowed(r"\\evil.example\share\control_auth_cookie"));
            assert!(!allowed(r"\\?\UNC\evil.example\share\control_auth_cookie"));
        }
        assert!(!allowed("control_auth_cookie"));
        assert!(!allowed(""));
        assert!(cookie_path(&CookiePolicy::WellKnownName, None).is_err());
        let ours = CookiePolicy::Exactly("/ours".into());
        assert_eq!(
            cookie_path(&ours, Some("/etc/passwd")).unwrap(),
            Path::new("/ours")
        );
    }

    #[test]
    fn a_cookie_must_be_exactly_32_bytes() {
        for len in [0, 31, 33, 4096] {
            let (_dir, path) = cookie_file(&vec![b'k'; len]);
            let err = read_cookie(&path).unwrap_err();
            assert!(err.contains("not a 32-byte file"), "{len}: {err}");
            assert!(!err.contains("kkkk"));
        }
        let (_dir, path) = cookie_file(&COOKIE);
        assert_eq!(read_cookie(&path).unwrap(), COOKIE);
    }

    #[cfg(unix)]
    #[test]
    fn a_cookie_must_be_a_regular_file() {
        let (dir, path) = cookie_file(&COOKIE);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_cookie(&link).is_err());
        assert!(read_cookie(dir.path()).is_err());
        assert!(read_cookie(Path::new("/dev/zero")).is_err());
    }

    #[test]
    fn quoted_strings_and_fields_parse() {
        assert_eq!(
            parse_quoted_list(r#""127.0.0.1:9050" "unix:/a b\"\\\101" bare"#).unwrap(),
            ["127.0.0.1:9050", "unix:/a b\"\\A", "bare"]
        );
        assert!(parse_quoted_list("").unwrap().is_empty());
        for bad in ["\"open", "\"\\", "\"\\777\"", "\"\\377\""] {
            assert!(parse_quoted_list(bad).is_err(), "{bad:?}");
        }
        let fields =
            parse_fields(r#"NOTICE BOOTSTRAP PROGRESS=45 SUMMARY="Asking for relays""#).unwrap();
        assert_eq!(field(&fields, "PROGRESS"), Some("45"));
        assert_eq!(field(&fields, "SUMMARY"), Some("Asking for relays"));
        assert_eq!(field(&fields, "NOTICE"), Some(""));
        assert_eq!(field(&fields, "WARNING"), None);
    }

    proptest! {
        #[test]
        fn parsers_never_panic(text in any::<String>()) {
            let _ = parse_fields(&text);
            let _ = parse_quoted_list(&text);
            let _ = parse_auth_info(&[format!("AUTH {text}")]);
            let _ = answer_challenge(&COOKIE, &COOKIE, &[format!("AUTHCHALLENGE {text}")]);
        }
    }
}
