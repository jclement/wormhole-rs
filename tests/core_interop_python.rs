//! Interop smoke test: a text exchange between our core layer and the real Python client,
//! through a real Python mailbox server. Ignored by default (it needs Python and is not part
//! of `mise run test`); the full cross-implementation suite is the docker harness in
//! `interop/`.
//!
//! To run it, make a throwaway venv with both upstream packages and point the test at it:
//!
//! ```sh
//! uv venv /tmp/wh-venv
//! uv pip install --python /tmp/wh-venv/bin/python magic-wormhole magic-wormhole-mailbox-server
//! WORMHOLE_PY_VENV=/tmp/wh-venv mise exec -- cargo test --test core_interop_python -- --ignored --nocapture
//! ```
//!
//! The test starts its own `twistd wormhole-mailbox` on a free localhost port and stops it
//! afterwards. It never touches the public servers.
//!
//! Sending text needs only the core layer plus the two-message offer/answer of DESIGN.md
//! §transfer; that minimal exchange is written out here so this test does not depend on
//! `src/transfer/`.

#![allow(clippy::disallowed_methods)] // tests may connect however they like

use std::io::Read;
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;
use wormhole::core::{Mood, Wormhole, WormholeConfig, wordlist};

/// Kills and reaps a child process however the test ends.
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn venv_bin(name: &str) -> PathBuf {
    let venv = std::env::var("WORMHOLE_PY_VENV").unwrap_or_else(|_| {
        panic!("set WORMHOLE_PY_VENV to a venv with magic-wormhole and magic-wormhole-mailbox-server installed (see the top of this file)")
    });
    let path = PathBuf::from(venv).join("bin").join(name);
    assert!(path.exists(), "{} not found", path.display());
    path
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Starts the Python mailbox server and waits until it accepts connections.
fn start_python_mailbox() -> (ChildGuard, String) {
    let port = free_port();
    let workdir = tempfile::tempdir().unwrap().keep();
    let child = Command::new(venv_bin("twistd"))
        .current_dir(&workdir)
        .args([
            "-n",
            "wormhole-mailbox",
            "--port",
            &format!("tcp:{port}:interface=127.0.0.1"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start twistd wormhole-mailbox");
    let guard = ChildGuard(child);
    let deadline = Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            Instant::now() < deadline,
            "python mailbox server did not start"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    (guard, format!("ws://127.0.0.1:{port}/v1"))
}

/// Runs the Python `wormhole` CLI against `url`, returning the child and its pipes.
fn python_wormhole(url: &str, args: &[&str]) -> Child {
    Command::new(venv_bin("wormhole"))
        .args(["--relay-url", url, "--transit-helper", "tcp:127.0.0.1:1"])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run python wormhole")
}

/// Waits for `child` (off the async runtime) and returns (success, stdout, stderr).
async fn finish(child: Child) -> (bool, String, String) {
    tokio::task::spawn_blocking(move || {
        let mut child = child;
        let mut stdout = String::new();
        let mut stderr = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        let status = child.wait().unwrap();
        (status.success(), stdout, stderr)
    })
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "needs a Python venv; see the top of this file"]
async fn rust_sends_text_to_python() {
    let (_server, url) = start_python_mailbox();
    let text = "hello from rust ✓";

    let pending = Wormhole::create(WormholeConfig::new(&url), 2)
        .await
        .unwrap();
    let code = pending.code().to_owned();
    println!("rust send: code {code}");
    let python = python_wormhole(&url, &["receive", "--verify", "--hide-progress", &code]);

    let mut wormhole = tokio::time::timeout(Duration::from_secs(60), pending.establish())
        .await
        .expect("python joined in time")
        .expect("key established");
    wormhole
        .send_json(&json!({"offer": {"message": text}}))
        .await
        .unwrap();
    let answer = wormhole.receive_json().await.unwrap();
    assert_eq!(answer, json!({"answer": {"message_ack": "ok"}}));
    let verifier = hex::encode(wormhole.verifier());
    wormhole.close(Mood::Happy).await.unwrap();

    let (ok, stdout, stderr) = finish(python).await;
    println!("python receive stdout: {stdout:?}\nstderr: {stderr}");
    assert!(ok, "python receive failed");
    assert_eq!(stdout.trim_end_matches('\n'), text);
    assert!(
        stderr.contains(&format!("Verifier {verifier}")),
        "verifier {verifier} not shown by python"
    );
}

#[tokio::test]
#[ignore = "needs a Python venv; see the top of this file"]
async fn python_sends_text_to_rust() {
    let (_server, url) = start_python_mailbox();
    let text = "hello from python ✓";
    // A sender-chosen code lets the test know it without scraping Python's output.
    let code = wordlist::make_code("42", 2);
    let python = python_wormhole(&url, &["send", "--code", &code, "--text", text]);

    let mut wormhole = tokio::time::timeout(Duration::from_secs(60), async {
        // Python may not have claimed the nameplate yet; joining first is fine either way,
        // because the mailbox queues our pake until it arrives.
        Wormhole::join(WormholeConfig::new(&url), &code).await
    })
    .await
    .expect("python joined in time")
    .expect("key established");
    let offer = wormhole.receive_json().await.unwrap();
    assert_eq!(offer, json!({"offer": {"message": text}}));
    wormhole
        .send_json(&json!({"answer": {"message_ack": "ok"}}))
        .await
        .unwrap();
    wormhole.close(Mood::Happy).await.unwrap();

    let (ok, stdout, stderr) = finish(python).await;
    println!("python send stdout: {stdout:?}\nstderr: {stderr}");
    assert!(ok, "python send failed");
    assert!(
        stderr.contains("text message sent"),
        "python did not confirm the send"
    );
}

#[tokio::test]
#[ignore = "needs a Python venv; see the top of this file"]
async fn wrong_code_against_python_is_wrong_code() {
    let (_server, url) = start_python_mailbox();
    let code = wordlist::make_code("43", 2);
    let python = python_wormhole(&url, &["send", "--code", &code, "--text", "secret"]);
    let result = tokio::time::timeout(
        Duration::from_secs(60),
        Wormhole::join(WormholeConfig::new(&url), "43-wrong-code"),
    )
    .await
    .expect("finished in time");
    assert!(
        matches!(result, Err(wormhole::core::WormholeError::WrongCode)),
        "{:?}",
        result.err()
    );
    let (ok, _stdout, stderr) = finish(python).await;
    println!("python send stderr: {stderr}");
    assert!(!ok, "python should fail on a wrong code");
    assert!(stderr.contains("WrongPasswordError") || stderr.to_lowercase().contains("wrong"));
}
