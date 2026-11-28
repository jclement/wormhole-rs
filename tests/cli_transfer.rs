//! The built `wormhole-rs` binary against in-process servers: flags, Python-format output
//! lines (the ones `interop/run.sh` greps), exit codes, prompts on stdin, and Ctrl-C.

mod transfer_support;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use transfer_support::{Servers, pattern};

const BIN: &str = env!("CARGO_BIN_EXE_wormhole-rs");

struct Running {
    child: Child,
    /// Stderr lines as they arrive.
    lines: mpsc::Receiver<String>,
    stdout: thread::JoinHandle<String>,
}

impl Running {
    /// Waits for a stderr line starting with `prefix` and returns the rest of it.
    fn wait_for(&self, prefix: &str, seen: &mut Vec<String>) -> String {
        let deadline = Instant::now() + Duration::from_secs(20);
        while let Ok(line) = self
            .lines
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            seen.push(line.clone());
            if let Some(rest) = line.strip_prefix(prefix) {
                return rest.to_owned();
            }
        }
        panic!("no line starting {prefix:?}; saw {seen:?}");
    }

    /// Waits for exit (with a deadline) and returns (code, stdout, all stderr).
    fn finish(mut self, mut seen: Vec<String>) -> (i32, String, String) {
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                panic!("process did not exit; stderr so far: {seen:?}");
            }
            thread::sleep(Duration::from_millis(20));
        };
        seen.extend(self.lines.try_iter());
        while let Ok(line) = self.lines.recv_timeout(Duration::from_millis(200)) {
            seen.push(line);
        }
        let stdout = self.stdout.join().unwrap();
        (status.code().unwrap_or(-1), stdout, seen.join("\n"))
    }
}

fn run(servers: &Servers, cwd: &Path, args: &[&str], stdin: Option<&str>) -> Running {
    let mut child = Command::new(BIN)
        .arg("--relay-url")
        .arg(servers.mailbox.url())
        .arg("--transit-helper")
        .arg(servers.relay.url())
        .args(args)
        .current_dir(cwd)
        .env_remove("WORMHOLE_RELAY_URL")
        .env_remove("WORMHOLE_TRANSIT_HELPER")
        .env_remove("WORMHOLE_ACCEPT_FILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wormhole-rs");
    let mut input = child.stdin.take().unwrap();
    if let Some(text) = stdin {
        input.write_all(text.as_bytes()).unwrap();
    }
    drop(input);
    let stderr = child.stderr.take().unwrap();
    let (tx, lines) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut stdout = child.stdout.take().unwrap();
    let stdout = thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });
    Running {
        child,
        lines,
        stdout,
    }
}

/// Sender first; the receiver gets the printed code. Returns both (code, stdout, stderr).
fn pair(
    servers: &Servers,
    send_dir: &Path,
    send_args: &[&str],
    recv_dir: &Path,
    recv_args: &[&str],
    recv_stdin: Option<&str>,
) -> ((i32, String, String), (i32, String, String)) {
    let sender = run(servers, send_dir, send_args, None);
    let mut seen = Vec::new();
    let code = sender.wait_for("Wormhole code is: ", &mut seen);
    let mut args = recv_args.to_vec();
    args.push(&code);
    let receiver = run(servers, recv_dir, &args, recv_stdin);
    let r = receiver.finish(Vec::new());
    let s = sender.finish(seen);
    (s, r)
}

#[tokio::test(flavor = "multi_thread")]
async fn text_send_and_receive() {
    let servers = Servers::start().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_owned();
    let ((sc, _, serr), (rc, rout, _)) = tokio::task::spawn_blocking(move || {
        pair(
            &servers,
            &path,
            &["send", "--no-qr", "--text", "hello ✓ via cli"],
            &path,
            &["receive"],
            None,
        )
    })
    .await
    .unwrap();
    assert_eq!((sc, rc), (0, 0), "{serr}");
    assert_eq!(rout, "hello ✓ via cli\n");
    assert!(serr.contains("Sending text message (15 Bytes)"), "{serr}");
    assert!(
        serr.contains("On the other computer, please run:\n\nwormhole receive "),
        "{serr}"
    );
    assert!(serr.contains("text message sent"), "{serr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn file_over_the_relay_prints_python_lines() {
    let servers = Servers::start().await;
    let relay = servers.relay.url();
    let (src, dst) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let data = pattern(700_000, 4);
    fs::write(src.path().join("big.bin"), &data).unwrap();
    let (s, d) = (src.path().to_owned(), dst.path().to_owned());
    let ((sc, _, serr), (rc, _, rerr)) = tokio::task::spawn_blocking(move || {
        pair(
            &servers,
            &s,
            &[
                "send",
                "--hide-progress",
                "--no-qr",
                "--no-listen",
                "big.bin",
            ],
            &d,
            &["receive", "--hide-progress", "--accept-file", "--no-listen"],
            None,
        )
    })
    .await
    .unwrap();
    assert_eq!((sc, rc), (0, 0), "send: {serr}\nrecv: {rerr}");
    assert_eq!(fs::read(dst.path().join("big.bin")).unwrap(), data);
    assert!(
        serr.contains("Sending 700.0 kB file named 'big.bin'"),
        "{serr}"
    );
    assert!(
        serr.contains(&format!("Sending (->relay:{relay})..")),
        "{serr}"
    );
    assert!(
        serr.contains("Confirmation received. Transfer complete."),
        "{serr}"
    );
    assert!(
        rerr.contains("Receiving file (700.0 kB) into: 'big.bin'"),
        "{rerr}"
    );
    assert!(
        rerr.contains(&format!("Receiving (->relay:{relay})..")),
        "{rerr}"
    );
    assert!(rerr.contains("Received file written to: "), "{rerr}");
}

/// Direct transit is not asserted here: the binary advertises the host's real addresses, and
/// a host firewall (macOS's application firewall does this to unsigned binaries) may drop
/// inbound connections on them, leaving the relay to win. Direct paths are covered by the
/// loopback tests in `transfer_exchange.rs` and by the docker interop harness.
#[tokio::test(flavor = "multi_thread")]
async fn directory_send_and_receive() {
    let servers = Servers::start().await;
    let (src, dst) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let tree = src.path().join("tree");
    fs::create_dir_all(tree.join("sub")).unwrap();
    fs::write(tree.join("a.txt"), b"hello\n").unwrap();
    fs::write(tree.join("sub/b.bin"), pattern(50_000, 2)).unwrap();
    let (s, d) = (src.path().to_owned(), dst.path().to_owned());
    let ((sc, _, serr), (rc, _, rerr)) = tokio::task::spawn_blocking(move || {
        pair(
            &servers,
            &s,
            &["send", "--hide-progress", "--no-qr", "tree"],
            &d,
            &["receive", "--accept-file"],
            None,
        )
    })
    .await
    .unwrap();
    assert_eq!((sc, rc), (0, 0), "send: {serr}\nrecv: {rerr}");
    assert_eq!(
        fs::read(dst.path().join("tree/sub/b.bin")).unwrap(),
        pattern(50_000, 2)
    );
    assert!(
        serr.contains("Sending (") && rerr.contains("Receiving ("),
        "{serr}\n{rerr}"
    );
    assert!(rerr.contains("Receiving directory ("), "{rerr}");
    assert!(rerr.contains("2 files, "), "{rerr}");
    assert!(rerr.contains("Received files written to: "), "{rerr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_code_fails_both() {
    let servers = Servers::start().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_owned();
    let ((sc, _, serr), (rc, rout, rerr)) = tokio::task::spawn_blocking(move || {
        let sender = run(
            &servers,
            &path,
            &[
                "send",
                "--no-qr",
                "--code",
                "77-right-code",
                "--text",
                "secret",
            ],
            None,
        );
        let mut seen = Vec::new();
        sender.wait_for("Wormhole code is: ", &mut seen);
        let receiver = run(&servers, &path, &["receive", "77-wrong-code"], None);
        let r = receiver.finish(Vec::new());
        (sender.finish(seen), r)
    })
    .await
    .unwrap();
    assert_ne!(sc, 0, "{serr}");
    assert_ne!(rc, 0, "{rerr}");
    assert!(!rout.contains("secret"));
    assert!(rerr.contains("Key confirmation failed"), "{rerr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn allocate_and_reject_on_stdin() {
    let servers = Servers::start().await;
    let (src, dst) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    fs::write(src.path().join("f.txt"), b"unwanted").unwrap();
    let (s, d) = (src.path().to_owned(), dst.path().to_owned());
    let ((sc, _, serr), (rc, _, rerr)) = tokio::task::spawn_blocking(move || {
        let receiver = run(&servers, &d, &["receive", "--allocate"], Some("n\n"));
        let mut seen = Vec::new();
        let code = receiver.wait_for("Allocated code: ", &mut seen);
        let sender = run(
            &servers,
            &s,
            &["send", "--no-qr", "--code", &code, "f.txt"],
            None,
        );
        let snd = sender.finish(Vec::new());
        (snd, receiver.finish(seen))
    })
    .await
    .unwrap();
    assert_eq!(sc, 1, "{serr}");
    assert_eq!(rc, 1, "{rerr}");
    assert!(rerr.contains("wormhole send --code "), "{rerr}");
    assert!(rerr.contains("ok? (Y/n): "), "{rerr}");
    assert!(
        serr.contains("TransferError: remote error, transfer abandoned: transfer rejected"),
        "{serr}"
    );
    assert!(fs::read_dir(dst.path()).unwrap().next().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn text_from_stdin_and_qr() {
    let servers = Servers::start().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_owned();
    let ((sc, _, serr), (rc, rout, _)) = tokio::task::spawn_blocking(move || {
        let sender = run(
            &servers,
            &path,
            &["send", "--text", "-"],
            Some("piped in\n"),
        );
        let mut seen = Vec::new();
        let code = sender.wait_for("Wormhole code is: ", &mut seen);
        let receiver = run(&servers, &path, &["receive", &code], None);
        let r = receiver.finish(Vec::new());
        (sender.finish(seen), r)
    })
    .await
    .unwrap();
    assert_eq!((sc, rc), (0, 0), "{serr}");
    assert_eq!(rout, "piped in\n\n");
    assert!(serr.contains("Reading text message from stdin.."), "{serr}");
    assert!(
        serr.contains('\u{2588}'),
        "QR code drawn by default: {serr}"
    );
}

#[test]
fn version_and_usage_errors() {
    let out = Command::new(BIN).arg("--version").output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.starts_with(&format!("wormhole-rs {} — ", env!("CARGO_PKG_VERSION"))),
        "{text}"
    );

    let out = Command::new(BIN)
        .args(["--relay-url", "ws://127.0.0.1:9/v1", "receive", "-c", "3"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Must use --allocate with --code-length")
    );

    let out = Command::new(BIN)
        .args(["send", "--bogus"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = Command::new(BIN)
        .args(["--transit-helper", "http://nope", "send", "--text", "x"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_while_waiting_closes_the_mailbox() {
    let servers = Servers::start().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_owned();
    let url = servers.mailbox.url();
    let (code, err, servers) = tokio::task::spawn_blocking(move || {
        let sender = run(&servers, &path, &["send", "--no-qr", "--text", "x"], None);
        let mut seen = Vec::new();
        sender.wait_for("Wormhole code is: ", &mut seen);
        thread::sleep(Duration::from_millis(200));
        let pid = sender.child.id().to_string();
        assert!(
            Command::new("kill")
                .args(["-INT", &pid])
                .status()
                .unwrap()
                .success()
        );
        let (code, _, err) = sender.finish(seen);
        (code, err, servers)
    })
    .await
    .unwrap();
    assert_eq!(code, 130, "{err}");
    assert!(err.contains("cancelled"), "{err}");
    assert!(
        servers.mailbox.nameplates(wormhole::APPID).is_empty(),
        "{url}"
    );
    assert_eq!(servers.mailbox.mailbox_count(wormhole::APPID), 0);
}
