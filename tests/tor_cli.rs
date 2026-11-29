//! The built binary's Tor options: against a fake control port and SOCKS proxy, and, for
//! `--launch-tor`, a shell script standing in for `tor`.

mod transfer_support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use tokio::task::spawn_blocking;

use transfer_support::{Servers, listing};
use wormhole::net::Endpoint;
use wormhole::testing::tor::{FakeControl, FakeSocks, Script, Target, closed_endpoint};

const MAILBOX: &str = "mailbox.wormhole-test.invalid";
const RELAY: &str = "relay.wormhole-test.invalid";

fn mailbox_address(servers: &Servers) -> std::net::SocketAddr {
    let url = servers.mailbox.url();
    let address = url.trim_start_matches("ws://").trim_end_matches("/v1");
    address.parse().unwrap()
}

/// A command with the given mailbox and relay, and nothing from our environment that matters.
fn wormhole(mailbox: &str, relay: &str, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wormhole-rs"));
    command
        .args(["--relay-url", mailbox, "--transit-helper", relay])
        .args(args)
        .env_remove("WORMHOLE_ACCEPT_FILE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_goes_through_the_tor_behind_a_control_port() {
    let servers = Servers::start().await;
    let socks = FakeSocks::start(Script::Password).await;
    socks.route(MAILBOX, mailbox_address(&servers));
    socks.route(RELAY, servers.relay.address());
    let control = FakeControl::null_auth(&socks.endpoint()).await;
    let port = control.endpoint().to_string();
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().to_owned();
    std::fs::write(cwd.join("in.bin"), b"generic test data").unwrap();

    let expected_port = port.clone();
    let (sent, received) = spawn_blocking(move || {
        let mailbox = format!("ws://{MAILBOX}:4000/v1");
        let relay = format!("tcp:{RELAY}:4001");
        let tor = format!("--tor-control-port={port}");
        let run = |args: &[&str]| {
            let mut command = wormhole(&mailbox, &relay, args);
            command.current_dir(&cwd).spawn().unwrap()
        };
        // With --tor, and with only the option that implies it.
        let sender = run(&["send", "--tor", &tor, "--code", "77-a-b", "in.bin"]);
        let receiver = run(&["receive", &tor, "--accept-file", "-o", "out.bin", "77-a-b"]);
        let received = receiver.wait_with_output().unwrap();
        (sender.wait_with_output().unwrap(), received)
    })
    .await
    .unwrap();

    for (output, verb) in [(&sent, "Sending"), (&received, "Receiving")] {
        let text = stderr(output);
        assert!(output.status.success(), "{text}");
        let using = format!(" using Tor via control port at {expected_port}\n");
        assert!(text.starts_with(&using), "{text}");
        let path = format!("{verb} (tor->relay:tcp:{RELAY}:4001)..\n");
        assert!(text.contains(&path), "{text}");
    }
    assert_eq!(
        std::fs::read(dir.path().join("out.bin")).unwrap(),
        b"generic test data"
    );
    let requests = socks.requests();
    assert!(
        requests
            .iter()
            .all(|r| matches!(&r.target, Target::Name(_)))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unusable_tor_stops_the_command_before_it_connects() {
    let servers = Servers::start().await;
    let without_socks = FakeControl::null_auth(&closed_endpoint().await).await;
    let cases = [
        (closed_endpoint().await.to_string(), "cannot connect"),
        (without_socks.endpoint().to_string(), "is Tor running?"),
        ("tcp:tor.invalid:9051".to_owned(), "must be an IP address"),
        (String::new(), "invalid Tor control port"),
    ];
    for (port, expected) in cases {
        let url = servers.mailbox.url();
        let relay = servers.relay.url();
        let output = spawn_blocking(move || {
            let tor = format!("--tor-control-port={port}");
            wormhole(&url, &relay, &["send", &tor, "--text", "x"])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        let text = stderr(&output);
        assert_eq!(output.status.code(), Some(1), "{text}");
        assert!(
            text.starts_with("ERROR: ") && text.contains(expected),
            "{text}"
        );
    }
    assert_eq!(servers.mailbox.total_connections(), 0);
}

// ---- --launch-tor ----

const COOKIE: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

/// Puts a fake `tor` in `dir/bin`. It records its arguments and process id, then runs
/// `behaviour` with `$DIR` set to its private directory.
#[cfg(unix)]
fn fake_tor(dir: &Path, behaviour: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(dir.join("tmp")).unwrap();
    let script = format!(
        "#!/bin/sh\n\
         DIR=$(dirname \"$2\")\n\
         ls -ld \"$DIR\" > '{0}/mode'\n\
         echo \"$@\" > '{0}/args'\n\
         echo $$ > '{0}/pid'\n\
         {behaviour}\n",
        dir.display()
    );
    let tor = bin.join("tor");
    std::fs::write(&tor, script).unwrap();
    std::fs::set_permissions(&tor, std::fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

/// The behaviour of a Tor that starts: it writes its cookie and its control port (really the
/// test's), then runs until it is killed.
#[cfg(unix)]
fn starts_at(control: &Endpoint) -> String {
    let Endpoint::Tcp(address) = control else {
        panic!("fake control ports are TCP");
    };
    format!(
        "printf %s '{}' > \"$DIR/cookie\"\n\
         echo 'PORT={address}' > \"$DIR/new\"\n\
         mv \"$DIR/new\" \"$DIR/control-port\"\n\
         exec sleep 300",
        std::str::from_utf8(COOKIE).unwrap()
    )
}

#[cfg(unix)]
fn with_fake_tor(mut command: Command, dir: &Path, bin: &Path) -> Command {
    let path = std::env::var("PATH").unwrap_or_default();
    command
        .env("PATH", format!("{}:{path}", bin.display()))
        .env("TMPDIR", dir.join("tmp"));
    command
}

/// Checks that the fake Tor ran, is gone, and left nothing in the temporary directory.
#[cfg(unix)]
fn assert_cleaned_up(dir: &Path) {
    let pid = std::fs::read_to_string(dir.join("pid")).expect("the fake tor ran");
    let alive = Command::new("kill")
        .args(["-0", pid.trim()])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!alive.success(), "tor is still running");
    assert_eq!(listing(&dir.join("tmp")), Vec::<String>::new());
}

#[cfg(unix)]
async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[cfg(unix)]
fn interrupt(pid: u32) {
    let pid = pid.to_string();
    let status = Command::new("kill").args(["-INT", &pid]).status().unwrap();
    assert!(status.success());
}

/// A launched Tor's fake parts, whose SOCKS proxy reaches the servers.
#[cfg(unix)]
async fn launchable(servers: &Servers) -> (FakeSocks, FakeControl) {
    let socks = FakeSocks::start(Script::Password).await;
    socks.route(MAILBOX, mailbox_address(servers));
    // It names some other cookie file, which must be ignored in favour of our own.
    let elsewhere = Path::new("/etc/passwd");
    let control = FakeControl::safe_cookie(&socks.endpoint(), elsewhere, *COOKIE).await;
    (socks, control)
}

/// Runs `send --launch-tor` until it waits for a receiver, then interrupts it.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_launched_tor_is_private_owned_and_stopped_on_ctrl_c() {
    let servers = Servers::start().await;
    let (_socks, control) = launchable(&servers).await;
    let dir = tempfile::tempdir().unwrap();
    let bin = fake_tor(dir.path(), &starts_at(&control.endpoint()));
    let mailbox = format!("ws://{MAILBOX}:4000/v1");
    let args = ["send", "--launch-tor", "--text", "x"];
    let child = with_fake_tor(
        wormhole(&mailbox, "tcp:r.invalid:1", &args),
        dir.path(),
        &bin,
    )
    .spawn()
    .unwrap();
    until("the mailbox", || {
        servers.mailbox.mailbox_count(wormhole::APPID) == 1
    })
    .await;

    let mode = std::fs::read_to_string(dir.path().join("mode")).unwrap();
    assert!(mode.starts_with("drwx------"), "{mode}");
    let tor_args = std::fs::read_to_string(dir.path().join("args")).unwrap();
    for expected in [
        "--defaults-torrc".to_owned(),
        "--SocksPort 127.0.0.1:auto".to_owned(),
        "--ControlPort 127.0.0.1:auto".to_owned(),
        format!("--__OwningControllerProcess {}", child.id()),
    ] {
        assert!(tor_args.contains(&expected), "{expected}: {tor_args}");
    }
    assert!(control.commands().iter().any(|c| c == "TAKEOWNERSHIP"));

    interrupt(child.id());
    let output = spawn_blocking(move || child.wait_with_output().unwrap())
        .await
        .unwrap();
    let text = stderr(&output);
    assert_eq!(output.status.code(), Some(130), "{text}");
    let expected = " launching a new Tor process, this may take a while..\n \
                    Tor: 45% (Halfway)\n Tor: 100% (Done)\n";
    assert!(text.starts_with(expected), "{text}");
    assert_cleaned_up(dir.path());
}

/// The second Ctrl-C exits without running destructors; Tor must be stopped all the same.
/// Waiting for the text to send keeps the command from acting on the first one.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_second_ctrl_c_still_stops_tor() {
    let socks = FakeSocks::start(Script::Password).await;
    let control = FakeControl::safe_cookie(&socks.endpoint(), Path::new("/x"), *COOKIE).await;
    let dir = tempfile::tempdir().unwrap();
    let bin = fake_tor(dir.path(), &starts_at(&control.endpoint()));
    let mailbox = format!("ws://{MAILBOX}:4000/v1");
    let command = wormhole(&mailbox, "tcp:r.invalid:1", &["send", "--launch-tor"]);
    let mut child = with_fake_tor(command, dir.path(), &bin)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take();
    let asked = || {
        let commands = control.commands();
        commands.iter().any(|c| c == "GETINFO net/listeners/socks")
    };
    until("Tor to be ready", asked).await;
    until("the proxy probe", || socks.connections() == 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    interrupt(child.id());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(child.try_wait().unwrap().is_none(), "still reading stdin");
    interrupt(child.id());
    let status = spawn_blocking(move || child.wait().unwrap()).await.unwrap();
    drop(stdin);
    assert_eq!(status.code(), Some(130));
    assert_cleaned_up(dir.path());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_while_tor_starts_stops_it() {
    let dir = tempfile::tempdir().unwrap();
    let bin = fake_tor(dir.path(), "exec sleep 300");
    let args = ["send", "--launch-tor", "--text", "x"];
    let command = wormhole("ws://m.invalid/v1", "tcp:r.invalid:1", &args);
    let child = with_fake_tor(command, dir.path(), &bin).spawn().unwrap();
    until("tor", || dir.path().join("pid").exists()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    interrupt(child.id());
    let output = spawn_blocking(move || child.wait_with_output().unwrap())
        .await
        .unwrap();
    assert_eq!(output.status.code(), Some(130), "{}", stderr(&output));
    assert_cleaned_up(dir.path());
}

/// Cleanup after an error, with Tor still running: the mailbox cannot be reached.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_launched_tor_is_stopped_after_an_error() {
    let servers = Servers::start().await;
    let (socks, control) = launchable(&servers).await;
    let dir = tempfile::tempdir().unwrap();
    let bin = fake_tor(dir.path(), &starts_at(&control.endpoint()));
    let args = ["receive", "--launch-tor", "1-a-b"];
    let command = wormhole("ws://unrouted.invalid/v1", "tcp:r.invalid:1", &args);
    let mut command = with_fake_tor(command, dir.path(), &bin);
    let output = spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("host unreachable"),
        "{}",
        stderr(&output)
    );
    assert_eq!(socks.requests().len(), 1);
    assert_cleaned_up(dir.path());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_tor_that_exits_is_reported_with_its_own_words() {
    let dir = tempfile::tempdir().unwrap();
    let bin = fake_tor(dir.path(), "printf '[err] bad \\033[2J option\\n'; exit 1");
    let args = ["send", "--launch-tor", "--text", "x"];
    let command = wormhole("ws://m.invalid/v1", "tcp:r.invalid:1", &args);
    let mut command = with_fake_tor(command, dir.path(), &bin);
    let output = spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    let text = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    let said = "(Tor said: [err] bad \\u{1b}[2J option)";
    assert!(
        text.contains("cannot launch Tor") && text.contains(said),
        "{text}"
    );
    assert_cleaned_up(dir.path());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_tor_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let args = ["send", "--launch-tor", "--text", "x"];
    let output = wormhole("ws://m.invalid/v1", "tcp:r.invalid:1", &args)
        .env("PATH", dir.path())
        .env("TMPDIR", dir.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("no tor program on your PATH"));
    assert_eq!(listing(dir.path()), Vec::<String>::new());
}
