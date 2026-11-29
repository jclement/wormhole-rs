//! `--launch-tor`: a private Tor for one run. Unix only (see `launch_tor` in the parent
//! module for why not Windows).
//!
//! - `tor` comes from the user's PATH and is run without a shell. Both of its configuration
//!   files are empty files of ours, so neither the system's nor the user's torrc is read.
//! - Its data, log and control cookie live in a new 0700 directory with a random name. Both
//!   ports are on 127.0.0.1 with numbers the kernel picks, and the control port needs the
//!   cookie.
//! - It is stopped in two independent ways. Dropping [`LaunchedTor`] kills it, waits for it
//!   and deletes the directory (success, error, Ctrl-C). If we are killed outright, Tor exits
//!   by itself: it is owned by our control connection (`TAKEOWNERSHIP`), and until that is
//!   set up it watches our process id (`__OwningControllerProcess`). Only the directory is
//!   left behind then.
//! - It gets its own process group, so a Ctrl-C in the terminal does not reach it and we can
//!   still close the mailbox through it.

use std::ffi::OsString;
use std::io::Read;
use std::net::SocketAddr;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tokio::time::{sleep, timeout};

use super::control::{ControlConnection, CookiePolicy};
use super::{TorError, first_working, printable, usable_listeners};
use crate::net::{Dialer, Endpoint};
use crate::transfer::temp::TempPath;

/// How long Tor may take to start and connect to its network. Usually under a minute.
const START_TIMEOUT: Duration = Duration::from_secs(180);
/// How often to look for the control port, then for progress.
const POLL_INTERVAL: Duration = Duration::from_millis(200);
/// How much of Tor's log to look at when it fails.
const MAX_LOG_BYTES: u64 = 16 * 1024;
/// How much of the file naming the control port to read; it holds one short line.
const MAX_PORT_FILE_BYTES: u64 = 256;

/// What to run and how long to wait. [`Default`] is `tor` from PATH; tests use a script.
#[derive(Debug, Clone)]
pub struct LaunchOptions {
    pub program: OsString,
    pub start_timeout: Duration,
}

impl Default for LaunchOptions {
    fn default() -> Self {
        LaunchOptions {
            program: "tor".into(),
            start_timeout: START_TIMEOUT,
        }
    }
}

/// A running Tor of ours. Dropping it kills Tor, waits for it, and deletes its directory.
#[derive(Debug)]
pub struct LaunchedTor {
    child: Child,
    /// Owns Tor once `TAKEOWNERSHIP` is done: Tor exits when this closes.
    control: Option<ControlConnection>,
    /// Deleted when dropped, which is after [`Drop::drop`] below has stopped Tor.
    directory: TempPath,
}

impl Drop for LaunchedTor {
    fn drop(&mut self) {
        // SIGKILL is fine: everything Tor would save on a clean exit is about to be deleted.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts Tor and waits until it can carry connections. If this fails or is dropped, Tor is
/// stopped and its directory deleted.
pub async fn launch(
    options: &LaunchOptions,
    status: &(dyn Fn(&str) + Sync),
) -> Result<(Dialer, LaunchedTor), TorError> {
    status(" launching a new Tor process, this may take a while..");
    let mut tor = spawn(options)?;
    let started = timeout(options.start_timeout, tor.bring_up(status)).await;
    let reason = match started {
        Ok(Ok(dialer)) => return Ok((dialer, tor)),
        Ok(Err(reason)) => reason,
        Err(_) => format!(
            "it was not ready after {} seconds",
            options.start_timeout.as_secs()
        ),
    };
    let log = tor.last_log_line();
    let detail = log.map_or(String::new(), |line| format!(" (Tor said: {line})"));
    Err(TorError::Launch(format!("{reason}{detail}")))
}

/// Runs Tor in a fresh private directory.
fn spawn(options: &LaunchOptions) -> Result<LaunchedTor, TorError> {
    let failed = |what: &str, err: std::io::Error| TorError::Launch(format!("{what} ({err})"));
    // Tor needs absolute paths. Canonicalizing also removes macOS's /var symlink.
    let parent = std::env::temp_dir()
        .canonicalize()
        .map_err(|err| failed("cannot use the temporary directory", err))?;
    let directory = TempPath::create_dir(&parent, "wormhole-tor")
        .map_err(|err| failed("cannot create a private directory", err))?;
    let path = directory.path();
    for empty in ["torrc", "torrc-defaults"] {
        std::fs::write(path.join(empty), "")
            .map_err(|err| failed("cannot write to its private directory", err))?;
    }
    let open_log = || {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path.join("log"))
            .map_err(|err| failed("cannot create its log", err))
    };
    let (stdout, stderr) = (open_log()?, open_log()?);
    let child = Command::new(&options.program)
        .args(arguments(path))
        .current_dir(path)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .process_group(0)
        .spawn()
        .map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => TorError::Launch(
                "there is no tor program on your PATH. Install Tor, or start Tor Browser and \
                 use --tor"
                    .into(),
            ),
            _ => failed("running tor failed", err),
        })?;
    Ok(LaunchedTor {
        child,
        control: None,
        directory,
    })
}

/// Tor's command line; all of its files go in `directory`.
fn arguments(directory: &Path) -> Vec<OsString> {
    let file = |name: &str| directory.join(name).into_os_string();
    vec![
        "-f".into(),
        file("torrc"),
        "--defaults-torrc".into(),
        file("torrc-defaults"),
        "--DataDirectory".into(),
        file("data"),
        "--SocksPort".into(),
        "127.0.0.1:auto".into(),
        "--ControlPort".into(),
        "127.0.0.1:auto".into(),
        "--ControlPortWriteToFile".into(),
        file("control-port"),
        "--CookieAuthentication".into(),
        "1".into(),
        "--CookieAuthFile".into(),
        file("cookie"),
        "--__OwningControllerProcess".into(),
        std::process::id().to_string().into(),
        "--Log".into(),
        "warn stdout".into(),
    ]
}

impl LaunchedTor {
    /// Waits for the control port, takes ownership, waits for Tor to connect to its network,
    /// and returns a dialer for its SOCKS port.
    async fn bring_up(&mut self, status: &(dyn Fn(&str) + Sync)) -> Result<Dialer, String> {
        let endpoint = self.wait_for_control_port().await?;
        let mut control = ControlConnection::open(&endpoint).await?;
        let cookie = CookiePolicy::Exactly(self.directory.path().join("cookie"));
        control.authenticate(&cookie).await?;
        control.take_ownership().await?;
        let control = self.control.insert(control);

        let mut shown = None;
        loop {
            let (percent, summary) = control.bootstrap_phase().await?;
            if shown != Some(percent) {
                status(&format!(" Tor: {percent}% ({})", printable(&summary)));
                shown = Some(percent);
            }
            if percent == 100 {
                break;
            }
            if let Ok(Some(exit)) = self.child.try_wait() {
                return Err(format!("it stopped while starting ({exit})"));
            }
            sleep(POLL_INTERVAL).await;
        }
        let listeners = control.socks_listeners().await?;
        first_working(&usable_listeners(&listeners, &endpoint, None)).await
    }

    /// Waits for Tor to write down its control port (it does so in one rename, after creating
    /// the cookie), or to exit.
    async fn wait_for_control_port(&mut self) -> Result<Endpoint, String> {
        let path = self.directory.path().join("control-port");
        loop {
            if let Some(endpoint) = read_control_port(&path) {
                return Ok(endpoint);
            }
            if let Ok(Some(exit)) = self.child.try_wait() {
                return Err(format!("it stopped while starting ({exit})"));
            }
            sleep(POLL_INTERVAL).await;
        }
    }

    /// The last thing Tor logged, made safe to print.
    fn last_log_line(&self) -> Option<String> {
        let text = read_start(&self.directory.path().join("log"), MAX_LOG_BYTES)?;
        let line = text.lines().rev().find(|line| !line.trim().is_empty())?;
        Some(printable(line))
    }
}

/// Parses Tor's `PORT=127.0.0.1:12345` file; `None` until it is complete. Only loopback is
/// believed, since that is all we asked for.
fn read_control_port(path: &Path) -> Option<Endpoint> {
    let text = read_start(path, MAX_PORT_FILE_BYTES)?;
    let line = text.strip_suffix('\n')?.trim_end();
    let address: SocketAddr = line.strip_prefix("PORT=")?.parse().ok()?;
    address.ip().is_loopback().then_some(Endpoint::Tcp(address))
}

/// At most `limit` bytes from the start of a file.
fn read_start(path: &Path, limit: u64) -> Option<String> {
    let mut bytes = Vec::new();
    let file = std::fs::File::open(path).ok()?;
    file.take(limit).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_loopback_port_file_counts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("port");
        assert_eq!(read_control_port(&path), None);
        for text in [
            "",
            "PORT=127.0.0.1:12",
            "PORT=10.0.0.1:9051\n",
            "UNIX_PORT=/x\n",
        ] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(read_control_port(&path), None, "{text:?}");
        }
        std::fs::write(&path, "PORT=127.0.0.1:1234\n").unwrap();
        assert_eq!(
            read_control_port(&path),
            Some(Endpoint::Tcp("127.0.0.1:1234".parse().unwrap()))
        );
    }

    #[test]
    fn tor_gets_private_files_and_loopback_ports() {
        let arguments: Vec<String> = arguments(Path::new("/private dir"))
            .into_iter()
            .map(|argument| argument.into_string().unwrap())
            .collect();
        let value = |option: &str| {
            let at = arguments.iter().position(|a| a == option).expect(option);
            arguments[at + 1].as_str()
        };
        assert_eq!(value("-f"), "/private dir/torrc");
        assert_eq!(value("--defaults-torrc"), "/private dir/torrc-defaults");
        assert_eq!(value("--SocksPort"), "127.0.0.1:auto");
        assert_eq!(value("--ControlPort"), "127.0.0.1:auto");
        assert_eq!(
            value("--__OwningControllerProcess"),
            std::process::id().to_string()
        );
    }
}
