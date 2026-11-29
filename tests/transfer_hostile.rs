//! Failure paths: rejection, refusing to clobber, `--only-text`, wrong code, Ctrl-C while
//! waiting and mid-transfer, a receiver reporting the wrong sha256, and hostile senders
//! (zip-slip, oversized data, absurd size fields). The hostile peers are built from the
//! public core + transit API so they speak the protocol exactly, except where they lie.

mod transfer_support;

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::json;
use transfer_support::*;
use wormhole::core::{Mood, Wormhole, WormholeError};
use wormhole::transfer::messages::{
    Offer, PeerMessage, TransitAck, offer_message, transit_message,
};
use wormhole::transfer::receive::{CodeSource, ReceiveOptions, Received, receive};
use wormhole::transfer::send::{SendOptions, SendWhat, send};
use wormhole::transfer::{CancelToken, TransferConfig, TransferError};
use wormhole::transit::{RecordPipe, Transit, TransitKey, TransitMessage, TransitRole};
use wormhole::ui::Event;

fn recv_opts(cwd: &Path, code: String) -> ReceiveOptions {
    ReceiveOptions {
        code: CodeSource::Given(code),
        accept_file: true,
        verify: false,
        output: None,
        only_text: false,
        cwd: cwd.to_owned(),
    }
}

fn send_opts(cwd: &Path) -> SendOptions {
    SendOptions {
        code: None,
        code_length: 2,
        verify: false,
        cwd: cwd.to_owned(),
    }
}

fn transit_key(wormhole: &Wormhole) -> TransitKey {
    TransitKey::from_slice(&wormhole.derive_key(&format!("{}/transit-key", wormhole::APPID), 32))
        .unwrap()
}

/// A real sender against a real receiver configured by `tweak`; returns both results and
/// the receiver's directory listing afterwards.
async fn real_pair(
    servers: &Servers,
    file: (&str, &[u8]),
    receiver: Scripted,
    tweak: impl FnOnce(&mut ReceiveOptions),
    dst: &Path,
) -> (Result<(), TransferError>, Result<Received, TransferError>) {
    let src = tempfile::tempdir().unwrap();
    fs::write(src.path().join(file.0), file.1).unwrap();
    let config = servers.config();
    let (stx, mut srx) = events();
    let (rtx, _rrx) = events();
    let cancel = CancelToken::never();
    let options = send_opts(src.path());
    let yes = Scripted::accepting();
    let sender = send(
        &config,
        SendWhat::Path(file.0.into()),
        &options,
        &stx,
        &yes,
        &cancel,
    );
    let recv = async {
        let mut opts = recv_opts(dst, next_code(&mut srx).await);
        tweak(&mut opts);
        receive(&config, &opts, &rtx, &receiver, &cancel).await
    };
    within(async { tokio::join!(sender, recv) }).await
}

#[tokio::test]
async fn user_rejection_reaches_the_sender() {
    let servers = Servers::start().await;
    let dst = tempfile::tempdir().unwrap();
    let prompter = Scripted::rejecting();
    let asked = prompter.asked_accept.clone();
    let (sent, received) = real_pair(
        &servers,
        ("f", b"data"),
        prompter,
        |o| o.accept_file = false,
        dst.path(),
    )
    .await;
    assert!(asked.load(Ordering::SeqCst), "the user was asked");
    assert!(
        matches!(received, Err(TransferError::Rejected(_))),
        "{received:?}"
    );
    assert!(
        matches!(sent, Err(TransferError::PeerError(ref e)) if e == "transfer rejected"),
        "{sent:?}"
    );
    assert!(listing(dst.path()).is_empty());
    assert_eq!(servers.relay.pairs(), 0);
}

#[tokio::test]
async fn existing_file_is_not_clobbered() {
    let servers = Servers::start().await;
    let dst = tempfile::tempdir().unwrap();
    fs::write(dst.path().join("f"), b"precious").unwrap();
    let (sent, received) = real_pair(
        &servers,
        ("f", b"intruder"),
        Scripted::accepting(),
        |_| {},
        dst.path(),
    )
    .await;
    assert!(
        matches!(received, Err(TransferError::Rejected(ref e)) if e.contains("refusing to overwrite")),
        "{received:?}"
    );
    assert!(matches!(sent, Err(TransferError::PeerError(_))));
    assert_eq!(fs::read(dst.path().join("f")).unwrap(), b"precious");
    assert_eq!(listing(dst.path()), vec!["f"]);
}

#[tokio::test]
async fn only_text_refuses_files() {
    let servers = Servers::start().await;
    let dst = tempfile::tempdir().unwrap();
    let (sent, received) = real_pair(
        &servers,
        ("f", b"x"),
        Scripted::accepting(),
        |o| o.only_text = true,
        dst.path(),
    )
    .await;
    assert!(matches!(received, Err(TransferError::Rejected(_))));
    assert!(matches!(sent, Err(TransferError::PeerError(_))));
    assert!(listing(dst.path()).is_empty());
}

#[tokio::test]
async fn wrong_code_fails_both_ends_and_leaks_nothing() {
    let servers = Servers::start().await;
    let dir = tempfile::tempdir().unwrap();
    let config = servers.config();
    let (stx, mut srx) = events();
    let (rtx, mut rrx) = events();
    let cancel = CancelToken::never();
    let options = send_opts(dir.path());
    let yes = Scripted::accepting();
    let sender = send(
        &config,
        SendWhat::Text("secret".into()),
        &options,
        &stx,
        &yes,
        &cancel,
    );
    let recv = async {
        let code = next_code(&mut srx).await;
        let nameplate = code.split('-').next().unwrap().to_owned();
        let opts = recv_opts(dir.path(), format!("{nameplate}-wrong-guess"));
        receive(&config, &opts, &rtx, &yes, &cancel).await
    };
    let (sent, received) = within(async { tokio::join!(sender, recv) }).await;
    assert!(
        matches!(sent, Err(TransferError::Wormhole(WormholeError::WrongCode))),
        "{sent:?}"
    );
    assert!(
        matches!(
            received,
            Err(TransferError::Wormhole(WormholeError::WrongCode))
        ),
        "{received:?}"
    );
    assert!(
        !drain(&mut rrx)
            .iter()
            .any(|e| matches!(e, Event::TextReceived(_)))
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(servers.mailbox.live_connections(), 0);
}

#[tokio::test]
async fn cancel_while_waiting_closes_the_mailbox() {
    let servers = Servers::start().await;
    let dir = tempfile::tempdir().unwrap();
    let config = servers.config();
    let (stx, mut srx) = events();
    let (handle, cancel) = CancelToken::new();
    let options = send_opts(dir.path());
    let yes = Scripted::accepting();
    let sender = send(
        &config,
        SendWhat::Text("never read".into()),
        &options,
        &stx,
        &yes,
        &cancel,
    );
    let canceller = async {
        next_code(&mut srx).await;
        // `open` and `add` have no server reply, so give the mock a moment to apply them.
        for _ in 0..100 {
            if servers.mailbox.mailbox_count(wormhole::APPID) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(servers.mailbox.mailbox_count(wormhole::APPID), 1);
        handle.cancel();
    };
    let (sent, ()) = within(async { tokio::join!(sender, canceller) }).await;
    assert!(matches!(sent, Err(TransferError::Cancelled)), "{sent:?}");
    // Closed (not just dropped): the server forgot both the nameplate and the mailbox.
    assert!(servers.mailbox.nameplates(wormhole::APPID).is_empty());
    assert_eq!(servers.mailbox.mailbox_count(wormhole::APPID), 0);
}

#[tokio::test]
async fn cancel_mid_transfer_leaves_no_partial_file() {
    let servers = Servers::start().await;
    let (src, dst) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    fs::write(src.path().join("big"), pattern(40 << 20, 5)).unwrap();
    let config = servers.relay_config();
    let (stx, mut srx) = events();
    let (rtx, mut rrx) = events();
    let never = CancelToken::never();
    let (handle, cancel) = CancelToken::new();
    let options = send_opts(src.path());
    let yes = Scripted::accepting();
    let sender = send(
        &config,
        SendWhat::Path("big".into()),
        &options,
        &stx,
        &yes,
        &never,
    );
    let recv = async {
        let opts = recv_opts(dst.path(), next_code(&mut srx).await);
        receive(&config, &opts, &rtx, &yes, &cancel).await
    };
    let watcher = async {
        while let Some(event) = rrx.recv().await {
            if matches!(event, Event::Progress { done, .. } if done > 0) {
                handle.cancel();
                return;
            }
        }
    };
    let (sent, received, ()) = within(async { tokio::join!(sender, recv, watcher) }).await;
    assert!(
        matches!(received, Err(TransferError::Cancelled)),
        "{received:?}"
    );
    assert!(sent.is_err(), "the sender notices the receiver went away");
    assert!(
        listing(dst.path()).is_empty(),
        "left behind: {:?}",
        listing(dst.path())
    );
}

/// Review finding 9: Ctrl-C once every byte has arrived, while the zip is being unpacked,
/// must not publish the directory (and must not wait for the unpack to finish first).
#[tokio::test]
async fn cancel_while_unpacking_publishes_nothing() {
    let servers = Servers::start().await;
    let (src, dst) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let tree = src.path().join("tree");
    fs::create_dir_all(&tree).unwrap();
    for n in 0..200 {
        fs::write(tree.join(format!("f{n}")), pattern(20_000, n as u8)).unwrap();
    }
    let config = servers.config();
    let (stx, mut srx) = events();
    let (rtx, mut rrx) = events();
    let never = CancelToken::never();
    let (handle, cancel) = CancelToken::new();
    let options = send_opts(src.path());
    let yes = Scripted::accepting();
    let sender = send(
        &config,
        SendWhat::Path("tree".into()),
        &options,
        &stx,
        &yes,
        &never,
    );
    let recv = async {
        let opts = recv_opts(dst.path(), next_code(&mut srx).await);
        receive(&config, &opts, &rtx, &yes, &cancel).await
    };
    let watcher = async {
        while let Some(event) = rrx.recv().await {
            if matches!(event, Event::Progress { done, total } if total > 0 && done == total) {
                break;
            }
        }
        // Cancel once unpacking has begun: its staging directory (".tree.<random>.part",
        // a directory, unlike the downloaded zip) exists.
        let staging_exists = || {
            fs::read_dir(dst.path()).unwrap().any(|entry| {
                let entry = entry.unwrap();
                entry.file_name().to_string_lossy().starts_with(".tree.")
                    && entry.file_type().unwrap().is_dir()
            })
        };
        while !staging_exists() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        handle.cancel();
    };
    let (_sent, received, ()) = within(async { tokio::join!(sender, recv, watcher) }).await;
    assert!(
        matches!(received, Err(TransferError::Cancelled)),
        "{received:?}"
    );
    assert!(
        listing(dst.path()).is_empty(),
        "published or left behind after Ctrl-C: {:?}",
        listing(dst.path())
    );
}

/// A receiver that does everything right except report a wrong sha256.
async fn lying_receiver(config: TransferConfig, code: String, ack: TransitAck) {
    let mut w = Wormhole::join(
        wormhole::core::WormholeConfig::new(config.mailbox_url.clone()),
        &code,
    )
    .await
    .unwrap();
    let mut peer_hints = None;
    let mut size = 0u64;
    while size == 0 {
        let message = PeerMessage::parse(&w.receive_json().await.unwrap());
        if let Some(Ok(hints)) = message.transit {
            peer_hints = Some(hints);
        }
        if let Some(Offer::File { filesize, .. }) = message.offer {
            size = filesize;
        }
    }
    let transit = Transit::new(TransitRole::Receiver, config.transit.clone())
        .await
        .unwrap();
    w.send_json(&transit_message(&transit.message()).unwrap())
        .await
        .unwrap();
    w.send_json(&json!({"answer": {"file_ack": "ok"}}))
        .await
        .unwrap();
    let mut pipe = transit
        .connect(&transit_key(&w), &peer_hints.unwrap())
        .await
        .unwrap();
    let mut got = 0u64;
    while got < size {
        got += pipe.receive_record().await.unwrap().len() as u64;
    }
    pipe.send_record(&ack.to_bytes()).await.unwrap();
    let _ = pipe.close().await;
    let _ = w.close(Mood::Happy).await;
}

#[tokio::test]
async fn sender_detects_a_wrong_sha256() {
    for (ack, expect_hash_error) in [
        (TransitAck::ok("00".repeat(32)), true),
        (
            TransitAck {
                ack: "nope".into(),
                sha256: None,
            },
            false,
        ),
    ] {
        let servers = Servers::start().await;
        let src = tempfile::tempdir().unwrap();
        fs::write(src.path().join("f"), pattern(100_000, 1)).unwrap();
        let config = servers.config();
        let (stx, mut srx) = events();
        let cancel = CancelToken::never();
        let options = send_opts(src.path());
        let yes = Scripted::accepting();
        let sender = send(
            &config,
            SendWhat::Path("f".into()),
            &options,
            &stx,
            &yes,
            &cancel,
        );
        let liar = async { lying_receiver(config.clone(), next_code(&mut srx).await, ack).await };
        let (sent, ()) = within(async { tokio::join!(sender, liar) }).await;
        if expect_hash_error {
            assert!(matches!(sent, Err(TransferError::HashMismatch)), "{sent:?}");
        } else {
            assert!(
                matches!(sent, Err(TransferError::Protocol(ref m)) if m.contains("remote says")),
                "{sent:?}"
            );
        }
    }
}

/// A sender that offers `offer` and then streams `records` (whatever the offer claimed).
async fn hostile_sender(
    config: TransferConfig,
    offer: Offer,
    records: Vec<Vec<u8>>,
    code_tx: tokio::sync::oneshot::Sender<String>,
) {
    let pending = Wormhole::create(
        wormhole::core::WormholeConfig::new(config.mailbox_url.clone()),
        2,
    )
    .await
    .unwrap();
    code_tx.send(pending.code().to_owned()).unwrap();
    let mut w = pending.establish().await.unwrap();
    let transit = Transit::new(TransitRole::Sender, config.transit.clone())
        .await
        .unwrap();
    w.send_json(&transit_message(&transit.message()).unwrap())
        .await
        .unwrap();
    w.send_json(&offer_message(&offer)).await.unwrap();
    let mut peer = TransitMessage {
        abilities: vec![],
        hints: vec![],
    };
    loop {
        let message = PeerMessage::parse(&w.receive_json().await.unwrap());
        if let Some(Ok(hints)) = message.transit {
            peer = hints;
        }
        if message.answer.is_some() || message.error.is_some() {
            if message.error.is_some() {
                return;
            }
            break;
        }
    }
    let mut pipe: RecordPipe = transit.connect(&transit_key(&w), &peer).await.unwrap();
    for record in records {
        if pipe.send_record(&record).await.is_err() {
            return;
        }
    }
    // Hang up: a hostile sender gives the receiver nothing more to wait for.
    let _ = pipe.close().await;
    let _ = w.close(Mood::Happy).await;
}

async fn receive_from_hostile(
    offer: Offer,
    records: Vec<Vec<u8>>,
    dst: &Path,
) -> Result<Received, TransferError> {
    let servers = Servers::start().await;
    let config = servers.config();
    let (code_tx, code_rx) = tokio::sync::oneshot::channel();
    let (rtx, _rrx) = events();
    let cancel = CancelToken::never();
    let yes = Scripted::accepting();
    let sender = tokio::spawn(hostile_sender(config.clone(), offer, records, code_tx));
    let received = within(async {
        let opts = recv_opts(dst, code_rx.await.unwrap());
        receive(&config, &opts, &rtx, &yes, &cancel).await
    })
    .await;
    sender.abort();
    received
}

fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in entries {
        zip.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

#[tokio::test]
async fn zip_slip_is_refused_and_nothing_escapes() {
    let outer = tempfile::tempdir().unwrap();
    let dst = outer.path().join("inbox");
    fs::create_dir(&dst).unwrap();
    let zip = zip_bytes(&[("ok.txt", b"fine"), ("../escaped.txt", b"pwned")]);
    let offer = Offer::Directory {
        mode: "zipfile/deflated".into(),
        dirname: "evil".into(),
        zipsize: zip.len() as u64,
        numbytes: 9,
        numfiles: 2,
    };
    let received = receive_from_hostile(offer, vec![zip], &dst).await;
    assert!(
        matches!(received, Err(TransferError::Zip(_))),
        "{received:?}"
    );
    assert!(listing(&dst).is_empty(), "{:?}", listing(&dst));
    assert_eq!(listing(outer.path()), vec!["inbox"]);
}

#[tokio::test]
async fn zip_bomb_stops_at_numbytes() {
    let dst = tempfile::tempdir().unwrap();
    let zip = zip_bytes(&[("zeros", &vec![0u8; 4 << 20])]);
    let offer = Offer::Directory {
        mode: "zipfile/deflated".into(),
        dirname: "bomb".into(),
        zipsize: zip.len() as u64,
        numbytes: 1000,
        numfiles: 1,
    };
    let received = receive_from_hostile(offer, vec![zip], dst.path()).await;
    assert!(
        matches!(received, Err(TransferError::Zip(_))),
        "{received:?}"
    );
    assert!(listing(dst.path()).is_empty());
}

#[tokio::test]
async fn sender_sending_more_than_offered_is_cut_off() {
    let dst = tempfile::tempdir().unwrap();
    let offer = Offer::File {
        filename: "f".into(),
        filesize: 10,
    };
    let received = receive_from_hostile(offer, vec![vec![1u8; 8], vec![2u8; 8]], dst.path()).await;
    assert!(
        matches!(received, Err(TransferError::Protocol(ref m)) if m.contains("more than")),
        "{received:?}"
    );
    assert!(listing(dst.path()).is_empty());
}

#[tokio::test]
async fn sender_hanging_up_early_leaves_nothing() {
    let dst = tempfile::tempdir().unwrap();
    let offer = Offer::File {
        filename: "f".into(),
        filesize: 1000,
    };
    let received = receive_from_hostile(offer, vec![vec![1u8; 10]], dst.path()).await;
    assert!(
        matches!(received, Err(TransferError::Protocol(ref m)) if m.contains("dropped")),
        "{received:?}"
    );
    assert!(listing(dst.path()).is_empty());
}

#[tokio::test]
async fn absurd_sizes_are_refused_without_overflow() {
    let dst = tempfile::tempdir().unwrap();
    // u64::MAX bytes can never fit: the free-space check refuses it (where statvfs works).
    let offer = Offer::File {
        filename: "f".into(),
        filesize: u64::MAX,
    };
    let received = receive_from_hostile(offer, vec![], dst.path()).await;
    if cfg!(unix) {
        assert!(
            matches!(received, Err(TransferError::Rejected(ref m)) if m.contains("free space")),
            "{received:?}"
        );
    }
    assert!(listing(dst.path()).is_empty());
}

#[tokio::test]
async fn sizes_over_four_gib_reach_the_prompt_intact() {
    let servers = Servers::start().await;
    let dst = tempfile::tempdir().unwrap();
    let config = servers.config();
    let (code_tx, code_rx) = tokio::sync::oneshot::channel();
    let five_gib = 5u64 << 30;
    let offer = Offer::File {
        filename: "f".into(),
        filesize: five_gib,
    };
    let sender = tokio::spawn(hostile_sender(config.clone(), offer, vec![], code_tx));
    let (rtx, mut rrx) = events();
    let no = Scripted::rejecting();
    let received = within(async {
        let mut opts = recv_opts(dst.path(), code_rx.await.unwrap());
        opts.accept_file = false;
        receive(&config, &opts, &rtx, &no, &CancelToken::never()).await
    })
    .await;
    sender.abort();
    let offered = drain(&mut rrx).into_iter().find_map(|e| match e {
        Event::Offer {
            kind: wormhole::ui::OfferKind::File { size, .. },
            ..
        } => Some(size),
        _ => None,
    });
    // On a disk with less than 5 GiB free the free-space check refuses before the prompt.
    match offered {
        Some(size) => {
            assert_eq!(size, five_gib);
            assert!(
                matches!(received, Err(TransferError::Rejected(ref m)) if m == "transfer rejected")
            );
        }
        None => assert!(
            matches!(received, Err(TransferError::Rejected(ref m)) if m.contains("free space"))
        ),
    }
}

#[tokio::test]
async fn unknown_offer_is_answered_with_an_error() {
    let dst = tempfile::tempdir().unwrap();
    let offer = Offer::Unknown(json!({"teleport": {"where": "mars"}}));
    let received = receive_from_hostile(offer, vec![], dst.path()).await;
    assert!(
        matches!(received, Err(TransferError::Rejected(_))),
        "{received:?}"
    );
}

/// A prompter whose user presses Ctrl-C at the code prompt: in raw mode that is a key, not
/// a signal, so the prompter fires the cancel handle itself and returns no code.
struct InterruptedAtPrompt(wormhole::transfer::CancelHandle);

impl wormhole::transfer::Prompter for InterruptedAtPrompt {
    async fn confirm_verifier(&self, _verifier: &str) -> bool {
        false
    }
    async fn accept_offer(&self, _offer: &wormhole::ui::OfferKind) -> bool {
        false
    }
    async fn input_code(
        &self,
        _lister: wormhole::transfer::NameplateLister,
        _len: usize,
    ) -> Option<String> {
        self.0.cancel();
        None
    }
}

/// Review finding 17: Ctrl-C at the code prompt is a cancellation (exit 130), never the
/// usage error "no code was entered" (exit 1). Repeated because, before the fix, which of
/// the two won was a coin toss inside a `select!`.
#[tokio::test]
async fn ctrl_c_at_the_code_prompt_is_cancelled() {
    let servers = Servers::start().await;
    let dir = tempfile::tempdir().unwrap();
    let config = servers.config();
    for _ in 0..20 {
        let (handle, cancel) = CancelToken::new();
        let (rtx, _rrx) = events();
        let mut opts = recv_opts(dir.path(), String::new());
        opts.code = CodeSource::Prompt { code_length: 2 };
        let prompter = InterruptedAtPrompt(handle);
        let received = within(receive(&config, &opts, &rtx, &prompter, &cancel)).await;
        assert!(
            matches!(received, Err(TransferError::Cancelled)),
            "{received:?}"
        );
    }
}
