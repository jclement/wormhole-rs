//! Interop against the real Python implementation: our `Transit`/`RecordPipe` on one end,
//! upstream's `TransitSender`/`TransitReceiver` (tests/vectors/transit_interop.py) on the
//! other, directly and through a real `magic-wormhole-transit-relay`.
//!
//! Ignored by default: it needs `uvx` and fetches Python packages, so it is not part of
//! `mise run test` (which must not touch the network). Run it with
//!
//! ```sh
//! cargo test --test transit_interop_python -- --ignored --nocapture
//! ```

use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use wormhole::transit::{
    PathKind, Transit, TransitConfig, TransitKey, TransitMessage, TransitRole,
};

const PYTHON_WORMHOLE: &str = "magic-wormhole==0.25.0";
const PYTHON_RELAY: &str = "magic-wormhole-transit-relay";
const KEY: [u8; 32] = [0x5a; 32];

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
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

/// Starts upstream's transit relay on a free loopback port and waits until it accepts.
fn start_python_relay() -> (Reaper, String) {
    let port = free_port();
    let child = Command::new("uvx")
        .args([
            "--from",
            PYTHON_RELAY,
            "twistd",
            "-n",
            "--pidfile=",
            "transitrelay",
        ])
        .arg(format!("--port=tcp:{port}:interface=127.0.0.1"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("uvx is installed");
    let reaper = Reaper(child);
    let started = Instant::now();
    while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err() {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "python relay did not start"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    (reaper, format!("tcp:127.0.0.1:{port}"))
}

/// The Python peer process and its stdio.
struct PythonPeer {
    _process: Reaper,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl PythonPeer {
    fn spawn(role: &str, relay: Option<&str>, no_listen: bool) -> PythonPeer {
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/transit_interop.py"
        );
        let mut child = Command::new("uvx")
            .args([
                "--from",
                PYTHON_WORMHOLE,
                "python",
                script,
                role,
                &hex::encode(KEY),
            ])
            .arg(relay.unwrap_or("-"))
            .arg(if no_listen { "1" } else { "0" })
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("uvx is installed");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        PythonPeer {
            _process: Reaper(child),
            stdin,
            stdout,
        }
    }

    fn read_json(&mut self) -> serde_json::Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).expect("read from python");
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("python said {line:?}: {e}"))
    }
}

/// Connects our side (`role`) to a Python peer of the opposite role and runs the echo exchange.
async fn run(role: TransitRole, relay: Option<&str>) {
    let relay_only = relay.is_some();
    let python_role = if role == TransitRole::Sender {
        "receiver"
    } else {
        "sender"
    };
    let mut config = TransitConfig {
        relays: Vec::new(),
        allow_direct: !relay_only,
        allow_relay: relay_only,
        advertise_addresses: Some(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        connect_timeout: Duration::from_secs(30),
        ..TransitConfig::default()
    };
    if let Some(relay) = relay {
        config = config.with_relay(relay).expect("relay url");
    }
    let mut python = PythonPeer::spawn(python_role, relay, relay_only);
    let theirs: TransitMessage =
        serde_json::from_value(python.read_json()).expect("python transit message");
    let transit = Transit::new(role, config).await.expect("transit");
    writeln!(
        python.stdin,
        "{}",
        serde_json::to_string(&transit.message()).expect("encode")
    )
    .expect("write to python");
    python.stdin.flush().expect("flush");

    let ours = transit.message();
    let mut pipe = match transit.connect(&TransitKey::new(KEY), &theirs).await {
        Ok(pipe) => pipe,
        // Say which hints each side offered: a hang here has to be diagnosable from CI logs.
        Err(e) => {
            panic!("connecting to python failed: {e}\n  ours:   {ours:?}\n  theirs: {theirs:?}")
        }
    };
    let connected = tokio::task::spawn_blocking(move || (python.read_json(), python))
        .await
        .expect("join");
    let (said, _python) = connected;
    println!("{role:?} rs {} <-> py {}", pipe.path(), said["connected"]);
    assert_eq!(
        pipe.path().kind,
        if relay_only {
            PathKind::Relay
        } else {
            PathKind::Direct
        }
    );

    let big: Vec<u8> = (0..1_000_000u32).map(|i| (i % 253) as u8).collect();
    for record in [b"hello".to_vec(), Vec::new(), big] {
        pipe.send_record(&record).await.expect("send");
        let mut reversed = record.clone();
        reversed.reverse();
        assert_eq!(pipe.receive_record().await.expect("echo"), reversed);
    }
    pipe.send_record(b"bye").await.expect("bye");
    assert_eq!(pipe.receive_record().await.expect("done"), b"done");
}

#[tokio::test]
#[ignore = "needs uvx and network access to fetch magic-wormhole"]
async fn rust_sender_python_receiver_direct() {
    run(TransitRole::Sender, None).await;
}

#[tokio::test]
#[ignore = "needs uvx and network access to fetch magic-wormhole"]
async fn rust_receiver_python_sender_direct() {
    run(TransitRole::Receiver, None).await;
}

#[tokio::test]
#[ignore = "needs uvx and network access to fetch magic-wormhole and its transit relay"]
async fn rust_sender_python_receiver_via_python_relay() {
    let (_relay, url) = start_python_relay();
    run(TransitRole::Sender, Some(&url)).await;
}

#[tokio::test]
#[ignore = "needs uvx and network access to fetch magic-wormhole and its transit relay"]
async fn rust_receiver_python_sender_via_python_relay() {
    let (_relay, url) = start_python_relay();
    run(TransitRole::Receiver, Some(&url)).await;
}
