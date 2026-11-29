//! Full send/receive exchanges through the real transfer code, an in-process mailbox and
//! an in-process transit relay: text, files (direct and relayed, empty, unicode names),
//! directories, `--allocate`, `-0`, `-o` and `--verify`.

mod transfer_support;

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use transfer_support::*;
use wormhole::transfer::receive::{CodeSource, ReceiveOptions, Received, receive};
use wormhole::transfer::send::{SendOptions, SendWhat, send};
use wormhole::transfer::{CancelToken, TransferConfig, TransferError};
use wormhole::ui::{Direction, Event, OfferKind};

fn send_options(cwd: &Path) -> SendOptions {
    SendOptions {
        code: None,
        code_length: 2,
        verify: false,
        cwd: cwd.to_owned(),
    }
}

fn receive_options(cwd: &Path, code: CodeSource) -> ReceiveOptions {
    ReceiveOptions {
        code,
        accept_file: true,
        verify: false,
        output: None,
        only_text: false,
        cwd: cwd.to_owned(),
    }
}

/// Runs a sender (allocating) and a receiver (using the sender's code) side by side.
async fn exchange(
    send_config: &TransferConfig,
    recv_config: &TransferConfig,
    what: SendWhat,
    send_dir: &Path,
    recv_dir: &Path,
    receiver: Scripted,
) -> (
    Result<(), TransferError>,
    Result<Received, TransferError>,
    Vec<Event>,
    Vec<Event>,
) {
    let (stx, mut srx) = events();
    let (rtx, mut rrx) = events();
    let cancel = CancelToken::never();
    let options = send_options(send_dir);
    let yes = Scripted::accepting();
    let sender = send(send_config, what, &options, &stx, &yes, &cancel);
    let recv = async {
        let code = next_code(&mut srx).await;
        let options = receive_options(recv_dir, CodeSource::Given(code));
        receive(recv_config, &options, &rtx, &receiver, &cancel).await
    };
    let (sent, received) = within(async { tokio::join!(sender, recv) }).await;
    (sent, received, drain(&mut srx), drain(&mut rrx))
}

fn sha_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn done_sha(events: &[Event]) -> Option<String> {
    events.iter().find_map(|e| match e {
        Event::Done { sha256, .. } => sha256.clone(),
        _ => None,
    })
}

fn transit_description(events: &[Event]) -> String {
    events
        .iter()
        .find_map(|e| match e {
            Event::TransitConnected { description, .. } => Some(description.clone()),
            _ => None,
        })
        .expect("transit event")
}

#[tokio::test]
async fn text_message_round_trip() {
    let servers = Servers::start().await;
    let dir = tempfile::tempdir().unwrap();
    let text = "hello ✓ with\nnewlines and 'quotes'";
    let (sent, received, sevents, revents) = exchange(
        &servers.config(),
        &servers.config(),
        SendWhat::Text(text.into()),
        dir.path(),
        dir.path(),
        Scripted::accepting(),
    )
    .await;
    sent.unwrap();
    assert_eq!(received.unwrap(), Received::Text(text.into()));
    assert!(revents.contains(&Event::TextReceived(text.into())));
    assert!(
        sevents
            .iter()
            .any(|e| matches!(e, Event::Done { sha256: None, .. }))
    );
    assert_eq!(servers.relay.pairs(), 0, "text never uses transit");
    assert!(listing(dir.path()).is_empty());
}

/// Polish P1: a receiver given its code (on the command line or at the prompt) reports it,
/// so the TUI shows the code instead of "waiting for a code…".
#[tokio::test]
async fn receiver_reports_the_code_it_was_given() {
    let servers = Servers::start().await;
    let dir = tempfile::tempdir().unwrap();
    let config = servers.config();
    let (stx, mut srx) = events();
    let (rtx, mut rrx) = events();
    let cancel = CancelToken::never();
    let yes = Scripted::accepting();
    let options = send_options(dir.path());
    let sender = send(
        &config,
        SendWhat::Text("hi".into()),
        &options,
        &stx,
        &yes,
        &cancel,
    );
    let recv = async {
        let code = next_code(&mut srx).await;
        let options = receive_options(dir.path(), CodeSource::Given(code.clone()));
        (receive(&config, &options, &rtx, &yes, &cancel).await, code)
    };
    let (sent, (received, code)) = within(async { tokio::join!(sender, recv) }).await;
    sent.unwrap();
    received.unwrap();
    let revents = drain(&mut rrx);
    assert!(revents.contains(&Event::Code(code)), "{revents:?}");
}

async fn file_round_trip(relay_only: bool, name: &str, data: Vec<u8>) {
    let servers = Servers::start().await;
    let (src, dst) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    fs::write(src.path().join(name), &data).unwrap();
    let config = if relay_only {
        servers.relay_config()
    } else {
        servers.config()
    };
    let (sent, received, sevents, revents) = exchange(
        &config,
        &config,
        SendWhat::Path(PathBuf::from(name)),
        src.path(),
        dst.path(),
        Scripted::accepting(),
    )
    .await;
    sent.unwrap();
    let path = dst.path().join(name);
    assert_eq!(received.unwrap(), Received::File(path.clone()));
    assert_eq!(fs::read(&path).unwrap(), data);
    assert_eq!(
        listing(dst.path()),
        vec![name.to_owned()],
        "no temp files left"
    );
    let expected = sha_hex(&data);
    assert_eq!(done_sha(&sevents).as_deref(), Some(expected.as_str()));
    assert_eq!(done_sha(&revents).as_deref(), Some(expected.as_str()));
    let description = transit_description(&sevents);
    if relay_only {
        assert!(description.starts_with("->relay:tcp:"), "{description}");
        assert_eq!(servers.relay.pairs(), 1);
    } else {
        assert!(!description.contains("relay"), "{description}");
    }
    assert!(revents.contains(&Event::Offer {
        direction: Direction::Receiving,
        kind: OfferKind::File {
            name: name.to_owned(),
            size: data.len() as u64
        }
    }));
}

#[tokio::test]
async fn file_direct() {
    file_round_trip(false, "big.bin", pattern(1_500_000, 7)).await;
}

#[tokio::test]
async fn file_relay_only() {
    file_round_trip(true, "big.bin", pattern(300_000, 9)).await;
}

#[tokio::test]
async fn empty_file() {
    file_round_trip(false, "empty", Vec::new()).await;
}

#[tokio::test]
async fn unicode_file_name() {
    file_round_trip(true, "ünïcødé 文件 ✓.txt", b"unicode\n".to_vec()).await;
}

#[tokio::test]
async fn directory_round_trip() {
    let servers = Servers::start().await;
    let (src, dst) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let tree = src.path().join("tree");
    fs::create_dir_all(tree.join("sub/deeper")).unwrap();
    fs::create_dir_all(tree.join("with space")).unwrap();
    fs::write(tree.join("a.txt"), b"hello\n").unwrap();
    fs::write(tree.join("sub/b.bin"), pattern(300_000, 3)).unwrap();
    fs::write(tree.join("sub/deeper/c.txt"), b"deep\n").unwrap();
    fs::write(tree.join("with space/d.txt"), b"spaced\n").unwrap();
    let (sent, received, _, revents) = exchange(
        &servers.config(),
        &servers.config(),
        SendWhat::Path("tree/".into()),
        src.path(),
        dst.path(),
        Scripted::accepting(),
    )
    .await;
    sent.unwrap();
    let out = dst.path().join("tree");
    assert_eq!(received.unwrap(), Received::Directory(out.clone()));
    for rel in ["a.txt", "sub/b.bin", "sub/deeper/c.txt", "with space/d.txt"] {
        assert_eq!(
            fs::read(out.join(rel)).unwrap(),
            fs::read(tree.join(rel)).unwrap(),
            "{rel}"
        );
    }
    assert_eq!(listing(dst.path()), vec!["tree".to_owned()]);
    assert!(revents.iter().any(|e| matches!(
        e,
        Event::Offer {
            kind: OfferKind::Directory { file_count: 4, .. },
            ..
        }
    )));
}

#[tokio::test]
async fn receiver_allocates_and_sender_types_the_code() {
    let servers = Servers::start().await;
    let dir = tempfile::tempdir().unwrap();
    let config = servers.config();
    let (rtx, mut rrx) = events();
    let (stx, _srx) = events();
    let cancel = CancelToken::never();
    let recv_opts = receive_options(dir.path(), CodeSource::Allocate { code_length: 3 });
    let yes = Scripted::accepting();
    let receiver = receive(&config, &recv_opts, &rtx, &yes, &cancel);
    let sender = async {
        let code = next_code(&mut rrx).await;
        assert_eq!(code.matches('-').count(), 3, "{code}");
        let mut options = send_options(dir.path());
        options.code = Some(code);
        send(
            &config,
            SendWhat::Text("typed".into()),
            &options,
            &stx,
            &Scripted::accepting(),
            &cancel,
        )
        .await
    };
    let (received, sent) = within(async { tokio::join!(receiver, sender) }).await;
    sent.unwrap();
    assert_eq!(received.unwrap(), Received::Text("typed".into()));
}

#[tokio::test]
async fn zero_mode_and_prompted_code() {
    let servers = Servers::start().await;
    let dir = tempfile::tempdir().unwrap();
    let config = servers.config();
    let (stx, _srx) = events();
    let (rtx, _rrx) = events();
    let cancel = CancelToken::never();
    let mut options = send_options(dir.path());
    options.code = Some("0-".into());
    let yes = Scripted::accepting();
    let sender = send(
        &config,
        SendWhat::Text("zero".into()),
        &options,
        &stx,
        &yes,
        &cancel,
    );
    let prompter = Scripted {
        code: Some("  0-  ".into()),
        ..Scripted::accepting()
    };
    let recv_opts = receive_options(dir.path(), CodeSource::Prompt { code_length: 2 });
    let receiver = receive(&config, &recv_opts, &rtx, &prompter, &cancel);
    let (sent, received) = within(async { tokio::join!(sender, receiver) }).await;
    sent.unwrap();
    assert_eq!(received.unwrap(), Received::Text("zero".into()));
}

#[tokio::test]
async fn output_flag_into_existing_directory_and_over_named_file() {
    let servers = Servers::start().await;
    let (src, dst) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    fs::write(src.path().join("f.txt"), b"new contents").unwrap();
    fs::create_dir(dst.path().join("box")).unwrap();
    fs::write(dst.path().join("old.txt"), b"old").unwrap();
    for (output, expect) in [
        ("box", dst.path().join("box/f.txt")),
        ("old.txt", dst.path().join("old.txt")),
    ] {
        let config = servers.config();
        let (stx, mut srx) = events();
        let (rtx, _rrx) = events();
        let cancel = CancelToken::never();
        let options = send_options(src.path());
        let yes = Scripted::accepting();
        let sender = send(
            &config,
            SendWhat::Path("f.txt".into()),
            &options,
            &stx,
            &yes,
            &cancel,
        );
        let recv = async {
            let mut opts =
                receive_options(dst.path(), CodeSource::Given(next_code(&mut srx).await));
            opts.output = Some(output.into());
            receive(&config, &opts, &rtx, &Scripted::accepting(), &cancel).await
        };
        let (sent, received) = within(async { tokio::join!(sender, recv) }).await;
        sent.unwrap();
        assert_eq!(received.unwrap(), Received::File(expect.clone()));
        assert_eq!(fs::read(&expect).unwrap(), b"new contents");
    }
}

#[tokio::test]
async fn verify_yes_sends_and_no_aborts_on_both_ends() {
    let servers = Servers::start().await;
    let dir = tempfile::tempdir().unwrap();
    for ok in [true, false] {
        let config = servers.config();
        let (stx, mut srx) = events();
        let (rtx, mut rrx) = events();
        let cancel = CancelToken::never();
        let mut options = send_options(dir.path());
        options.verify = true;
        let prompter = Scripted {
            verifier_ok: ok,
            ..Scripted::accepting()
        };
        let sender = send(
            &config,
            SendWhat::Text("v".into()),
            &options,
            &stx,
            &prompter,
            &cancel,
        );
        let recv = async {
            let opts = receive_options(dir.path(), CodeSource::Given(next_code(&mut srx).await));
            receive(&config, &opts, &rtx, &Scripted::accepting(), &cancel).await
        };
        let (sent, received) = within(async { tokio::join!(sender, recv) }).await;
        // Both sides computed the same verifier.
        let verifier = |events: Vec<Event>| {
            events.into_iter().find_map(|e| match e {
                Event::KeyEstablished { verifier } => Some(verifier),
                _ => None,
            })
        };
        assert_eq!(verifier(drain(&mut srx)), verifier(drain(&mut rrx)));
        if ok {
            sent.unwrap();
            received.unwrap();
        } else {
            assert!(matches!(sent, Err(TransferError::Rejected(_))), "{sent:?}");
            assert!(
                matches!(received, Err(TransferError::PeerError(ref e)) if e.contains("verification")),
                "{received:?}"
            );
        }
    }
}

/// The receiver's own check: refusing stops both ends even with `--accept-file`, before the
/// text is shown or our transit hints are sent.
#[tokio::test]
async fn receiver_verify_yes_receives_and_no_aborts_on_both_ends() {
    let servers = Servers::start().await;
    let src = tempfile::tempdir().unwrap();
    fs::write(src.path().join("f"), b"data").unwrap();
    for what in [SendWhat::Text("secret".into()), SendWhat::Path("f".into())] {
        for ok in [true, false] {
            let dst = tempfile::tempdir().unwrap();
            let config = servers.config();
            let (stx, mut srx) = events();
            let (rtx, mut rrx) = events();
            let cancel = CancelToken::never();
            let options = send_options(src.path());
            let yes = Scripted::accepting();
            let sender = send(&config, what.clone(), &options, &stx, &yes, &cancel);
            let prompter = Scripted {
                verifier_ok: ok,
                ..Scripted::accepting()
            };
            let recv = async {
                let code = CodeSource::Given(next_code(&mut srx).await);
                let mut opts = receive_options(dst.path(), code);
                opts.verify = true;
                receive(&config, &opts, &rtx, &prompter, &cancel).await
            };
            let (sent, received) = within(async { tokio::join!(sender, recv) }).await;
            let seen = drain(&mut rrx);
            if ok {
                sent.unwrap();
                received.unwrap();
                continue;
            }
            assert!(
                matches!(received, Err(TransferError::Rejected(ref e)) if e.contains("verification")),
                "{received:?}"
            );
            assert!(
                matches!(sent, Err(TransferError::PeerError(ref e)) if e.contains("verification")),
                "{sent:?}"
            );
            assert!(
                !seen
                    .iter()
                    .any(|e| matches!(e, Event::Offer { .. } | Event::TextReceived(_))),
                "nothing from the peer is shown: {seen:?}"
            );
            assert!(listing(dst.path()).is_empty());
        }
    }
}

/// Both ends ask. One refusal is enough, whichever side it comes from; the other end learns
/// of it once its own question has been answered.
#[tokio::test]
async fn both_verify_and_either_refusal_aborts() {
    let servers = Servers::start().await;
    let dir = tempfile::tempdir().unwrap();
    for (send_ok, recv_ok) in [(true, true), (true, false), (false, true)] {
        let config = servers.config();
        let (stx, mut srx) = events();
        let (rtx, mut rrx) = events();
        let cancel = CancelToken::never();
        let answering = |ok| Scripted {
            verifier_ok: ok,
            ..Scripted::accepting()
        };
        let (send_prompter, recv_prompter) = (answering(send_ok), answering(recv_ok));
        let mut options = send_options(dir.path());
        options.verify = true;
        let what = SendWhat::Text("v".into());
        let sender = send(&config, what, &options, &stx, &send_prompter, &cancel);
        let recv = async {
            let code = CodeSource::Given(next_code(&mut srx).await);
            let mut opts = receive_options(dir.path(), code);
            opts.verify = true;
            receive(&config, &opts, &rtx, &recv_prompter, &cancel).await
        };
        let (sent, received) = within(async { tokio::join!(sender, recv) }).await;
        let all_ok = send_ok && recv_ok;
        assert_eq!(sent.is_ok(), all_ok, "{sent:?}");
        assert_eq!(received.is_ok(), all_ok, "{received:?}");
        let shown = drain(&mut rrx)
            .iter()
            .any(|e| matches!(e, Event::TextReceived(_)));
        assert_eq!(shown, all_ok);
    }
}
