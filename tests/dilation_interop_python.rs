//! Dilation interop against the real Python implementation: our `dilation::dilate` on one
//! end, upstream's `w.dilate()` (magic-wormhole 0.25.0, `tests/vectors/dilation_interop.py`)
//! on the other, through a real Python mailbox server and, for the relay case, a real
//! Python transit relay. Covers both roles (our dilation side is pinned to win or lose),
//! subchannels opened from each side with echo both ways, and forced reconnections from
//! our side and from Python's.
//!
//! Ignored by default: it needs `uvx` and fetches Python packages, so it is not part of
//! `mise run test` (which must not touch the network). Run it by hand with
//!
//! ```sh
//! mise exec -- cargo test --test dilation_interop_python -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Everything runs on 127.0.0.1; the public servers are never contacted.

use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use wormhole::core::{Wormhole, WormholeConfig};
use wormhole::dilation::{self, Dilated, DilationConfig, Role, Subchannel};

const PYTHON_WORMHOLE: &str = "magic-wormhole==0.25.0";
const PYTHON_DILATE: &str = "magic-wormhole[dilate]==0.25.0";
const PROMPT: Duration = Duration::from_secs(90);
const LEADER_SIDE: &str = "ffffffffffffffff";
const FOLLOWER_SIDE: &str = "0000000000000000";

/// Kills the child process when dropped, so a failing assertion cannot leak it.
struct Reaper(Child);

impl Drop for Reaper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_for_port(port: u16, what: &str) {
    let deadline = Instant::now() + PROMPT;
    while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err() {
        assert!(Instant::now() < deadline, "{what} did not start");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Starts a Python server (`twistd -n <plugin> ...`) from `package` on a free port.
fn start_twistd(package: &str, plugin: &str, port_flag: &str) -> (Reaper, u16) {
    let port = free_port();
    let workdir = tempfile::tempdir().unwrap().keep();
    let child = Command::new("uvx")
        .current_dir(&workdir)
        .args(["--from", package, "twistd", "-n", "--pidfile=", plugin])
        .arg(format!("{port_flag}=tcp:{port}:interface=127.0.0.1"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("uvx is installed");
    let reaper = Reaper(child);
    wait_for_port(port, plugin);
    (reaper, port)
}

/// The Python peer: its process, its stdin (for `quit`), and its stdout lines.
struct PythonPeer {
    _child: Reaper,
    stdin: ChildStdin,
    lines: mpsc::UnboundedReceiver<String>,
}

impl PythonPeer {
    fn start(mailbox_url: &str, extra: &[String]) -> PythonPeer {
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/dilation_interop.py"
        );
        let mut child = Command::new("uvx")
            .args([
                "--with",
                PYTHON_DILATE,
                "--from",
                PYTHON_WORMHOLE,
                "python",
                script,
            ])
            .args(["--relay-url", mailbox_url])
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("uvx is installed");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::unbounded_channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                println!("python: {line}");
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        PythonPeer {
            _child: Reaper(child),
            stdin,
            lines,
        }
    }

    /// Waits for the next non-diagnostic line starting with `prefix`; returns its remainder.
    async fn expect(&mut self, prefix: &str) -> String {
        let deadline = tokio::time::Instant::now() + PROMPT;
        loop {
            let line = tokio::time::timeout_at(deadline, self.lines.recv())
                .await
                .unwrap_or_else(|_| panic!("timed out waiting for python {prefix:?}"))
                .unwrap_or_else(|| panic!("python exited before {prefix:?}"));
            if let Some(rest) = line.strip_prefix(prefix) {
                return rest.trim().to_owned();
            }
            assert!(!line.contains("FAIL"), "python reported: {line}");
        }
    }

    fn quit(&mut self) {
        let _ = writeln!(self.stdin, "quit");
    }
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + 5) % 256) as u8).collect()
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(PROMPT, future)
        .await
        .expect("timed out")
}

/// Echoes every `echo` subchannel Python opens.
async fn serve_echo(dilated: &Dilated) {
    let mut listener = dilated.listen("echo").await.unwrap();
    tokio::spawn(async move {
        while let Some(channel) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(channel);
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });
}

/// Writes `data` in paced chunks to Python's echo; returns what came back. Python's echo
/// protocol is not half-closeable, so we read until we have everything, then close.
async fn echo_through_python(
    channel: Subchannel,
    data: &[u8],
    on_progress: impl Fn(usize),
) -> Vec<u8> {
    let (mut read, mut write) = tokio::io::split(channel);
    let to_send = data.to_vec();
    let writer = tokio::spawn(async move {
        for chunk in to_send.chunks(64 * 1024) {
            write.write_all(chunk).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        write
    });
    let mut back = Vec::with_capacity(data.len());
    let mut buf = vec![0u8; 64 * 1024];
    while back.len() < data.len() {
        let n = read.read(&mut buf).await.unwrap();
        assert!(n > 0, "python closed early after {} bytes", back.len());
        back.extend_from_slice(&buf[..n]);
        on_progress(back.len());
    }
    let mut write = writer.await.unwrap();
    write.shutdown().await.unwrap();
    back
}

struct Scenario {
    side: &'static str,
    python_args: Vec<String>,
    dilation: DilationConfig,
    /// Kill our connection once this many echoed bytes are back (0 = never).
    kill_at: usize,
    expect_relay: bool,
}

async fn run(scenario: Scenario) {
    let (_mailbox, port) = start_twistd(
        "magic-wormhole-mailbox-server",
        "wormhole-mailbox",
        "--port",
    );
    let url = format!("ws://127.0.0.1:{port}/v1");
    let payload = 2 * 1024 * 1024;
    let mut args = vec!["--payload".to_owned(), payload.to_string()];
    args.extend(scenario.python_args);
    let mut python = PythonPeer::start(&url, &args);
    let code = python.expect("CODE").await;

    let mut config = WormholeConfig::new(&url);
    dilation::enable(&mut config);
    let wormhole = within(Wormhole::join(config, &code)).await.unwrap();
    let dilation_config = DilationConfig {
        side_for_tests: Some(scenario.side.to_owned()),
        ..scenario.dilation
    };
    let dilated = dilation::dilate(wormhole, dilation_config).await.unwrap();
    serve_echo(&dilated).await;
    within(dilated.when_dilated()).await.unwrap();
    python.expect("DILATED").await;
    let expected_role = if scenario.side == LEADER_SIDE {
        Role::Leader
    } else {
        Role::Follower
    };
    assert_eq!(dilated.status().borrow().role, Some(expected_role));
    let connection = dilated.status().borrow().connection.clone().unwrap();
    println!("rust: connected via {connection}");
    assert_eq!(
        connection.contains("relay"),
        scenario.expect_relay,
        "{connection}"
    );

    // Our subchannel to Python's echo, optionally killing the connection mid-stream.
    let data = pattern(3 * 1024 * 1024 + 17);
    let channel = within(dilated.open("echo")).await.unwrap();
    let killed = std::sync::atomic::AtomicBool::new(false);
    let back = within(echo_through_python(channel, &data, |received| {
        if scenario.kill_at > 0
            && received >= scenario.kill_at
            && !killed.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            println!("rust: killing the connection at {received} bytes");
            dilated.kill_connection_for_tests();
        }
    }))
    .await;
    assert!(back == data, "echo through python differs");

    // Python's subchannel to our echo.
    let ok = python.expect("PY-OPEN-OK").await;
    assert!(ok.starts_with(&payload.to_string()), "{ok}");
    let status = dilated.status().borrow().clone();
    println!("rust: final status {status:?}");
    if scenario.kill_at > 0 || args.iter().any(|a| a == "--kill-at") {
        assert!(
            status.connections_made >= 2,
            "expected a reconnection: {status:?}"
        );
    }
    python.quit();
    within(dilated.close()).await.unwrap();
}

fn direct() -> DilationConfig {
    DilationConfig {
        advertise_addresses: Some(vec!["127.0.0.1".parse().unwrap()]),
        ..DilationConfig::default()
    }
}

#[tokio::test]
#[ignore = "needs uvx and Python packages; run by hand (see the file header)"]
async fn python_interop_rust_leads_and_kills() {
    run(Scenario {
        side: LEADER_SIDE,
        python_args: vec![],
        dilation: direct(),
        kill_at: 1024 * 1024,
        expect_relay: false,
    })
    .await;
}

#[tokio::test]
#[ignore = "needs uvx and Python packages; run by hand (see the file header)"]
async fn python_interop_rust_follows_and_kills() {
    run(Scenario {
        side: FOLLOWER_SIDE,
        python_args: vec![],
        dilation: direct(),
        kill_at: 1024 * 1024,
        expect_relay: false,
    })
    .await;
}

#[tokio::test]
#[ignore = "needs uvx and Python packages; run by hand (see the file header)"]
async fn python_interop_python_leads_and_kills() {
    run(Scenario {
        side: FOLLOWER_SIDE,
        python_args: vec!["--kill-at".into(), (512 * 1024).to_string()],
        dilation: direct(),
        kill_at: 0,
        expect_relay: false,
    })
    .await;
}

#[tokio::test]
#[ignore = "needs uvx and Python packages; run by hand (see the file header)"]
async fn python_interop_through_python_relay() {
    let (_relay, relay_port) =
        start_twistd("magic-wormhole-transit-relay", "transitrelay", "--port");
    let relay = format!("tcp:127.0.0.1:{relay_port}");
    let dilation = DilationConfig {
        listen: false,
        ..DilationConfig::default()
    }
    .with_relay(&relay)
    .unwrap();
    run(Scenario {
        side: LEADER_SIDE,
        python_args: vec![
            "--no-listen".into(),
            "--transit-relay".into(),
            relay.clone(),
        ],
        dilation,
        kill_at: 1024 * 1024,
        expect_relay: true,
    })
    .await;
}
