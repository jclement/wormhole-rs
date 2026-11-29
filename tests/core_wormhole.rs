//! Integration tests for the core layer: two real `Wormhole`s (or a `Wormhole` and a
//! hand-driven raw peer) talking through the in-process mock mailbox server over real
//! websockets. No network beyond 127.0.0.1.

#![allow(clippy::disallowed_methods)] // tests may connect however they like

use std::time::Duration;

use serde_json::{Value, json};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use wormhole::core::mailbox::{MailboxClient, random_side};
use wormhole::core::{Mood, Wormhole, WormholeConfig, WormholeError, crypto, wordlist};
use wormhole::testing::mailbox::MockMailbox;

/// Generous bound for anything that should happen promptly on localhost.
const PROMPT: Duration = Duration::from_secs(10);

fn config(server: &MockMailbox) -> WormholeConfig {
    WormholeConfig::new(server.url())
}

/// Polls `condition` until it holds or `PROMPT` elapses.
async fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + PROMPT;
    while !condition() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for: {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Creates a sender and a receiver and establishes both concurrently.
async fn pair(server: &MockMailbox) -> (Wormhole, Wormhole) {
    let pending = Wormhole::create(config(server), 2).await.expect("create");
    let code = pending.code().to_owned();
    let (sender, receiver) =
        tokio::join!(pending.establish(), Wormhole::join(config(server), &code));
    (
        sender.expect("sender establishes"),
        receiver.expect("receiver establishes"),
    )
}

#[tokio::test]
async fn happy_path_text_exchange() {
    let server = MockMailbox::start().await;
    server.set_motd(Some("be excellent"));

    let mut sender_config = config(&server);
    sender_config.app_versions = json!({"sender": true});
    let pending = Wormhole::create(sender_config, 3).await.unwrap();
    // The code is available before the peer exists.
    let code = pending.code().to_owned();
    assert_eq!(code.split('-').count(), 4, "{code}");
    assert_eq!(wordlist::parse_nameplate(&code).unwrap(), "1");
    assert_eq!(pending.welcome().motd.as_deref(), Some("be excellent"));
    assert_eq!(server.nameplates(wormhole::APPID), vec!["1"]);

    let (sender, receiver) =
        tokio::join!(pending.establish(), Wormhole::join(config(&server), &code));
    let (mut sender, mut receiver) = (sender.unwrap(), receiver.unwrap());

    // Both sides released the nameplate once they heard from each other.
    eventually("nameplate released", || {
        server.nameplates(wormhole::APPID).is_empty()
    })
    .await;
    assert_eq!(receiver.peer_versions(), &json!({"sender": true}));
    assert_eq!(sender.peer_versions(), &json!({}));
    assert_eq!(sender.verifier(), receiver.verifier());
    assert_eq!(sender.code(), receiver.code());
    let purpose = format!("{}/transit-key", wormhole::APPID);
    assert_eq!(
        sender.derive_key(&purpose, 32),
        receiver.derive_key(&purpose, 32)
    );
    assert_ne!(
        sender.derive_key(&purpose, 32),
        sender.derive_key("other", 32)
    );

    sender
        .send_json(&json!({"offer": {"message": "hello"}}))
        .await
        .unwrap();
    assert_eq!(
        receiver.receive_json().await.unwrap(),
        json!({"offer": {"message": "hello"}})
    );
    receiver
        .send_json(&json!({"answer": {"message_ack": "ok"}}))
        .await
        .unwrap();
    assert_eq!(
        sender.receive_json().await.unwrap(),
        json!({"answer": {"message_ack": "ok"}})
    );
    for n in 0..5 {
        sender.send_json(&json!(n)).await.unwrap();
    }
    for n in 0..5 {
        assert_eq!(receiver.receive_json().await.unwrap(), json!(n));
    }

    sender.close(Mood::Happy).await.unwrap();
    receiver.close(Mood::Happy).await.unwrap();
    eventually("mailbox closed", || {
        server.mailbox_count(wormhole::APPID) == 0
    })
    .await;
    eventually("connections closed", || server.live_connections() == 0).await;
}

#[tokio::test]
async fn wrong_code_fails_on_both_ends() {
    let server = MockMailbox::start().await;
    let pending = Wormhole::create(config(&server), 2).await.unwrap();
    let nameplate = wordlist::parse_nameplate(pending.code())
        .unwrap()
        .to_owned();
    let wrong = format!("{nameplate}-not-it");
    let (sender, receiver) =
        tokio::join!(pending.establish(), Wormhole::join(config(&server), &wrong));
    assert!(
        matches!(sender, Err(WormholeError::WrongCode)),
        "{:?}",
        sender.err()
    );
    assert!(
        matches!(receiver, Err(WormholeError::WrongCode)),
        "{:?}",
        receiver.err()
    );
    eventually("connections closed", || server.live_connections() == 0).await;
    eventually("nameplate released", || {
        server.nameplates(wormhole::APPID).is_empty()
    })
    .await;
}

#[tokio::test]
async fn malformed_code_is_rejected_before_claiming() {
    let server = MockMailbox::start().await;
    let result = Wormhole::join(config(&server), "purple-sausages").await;
    assert!(matches!(result, Err(WormholeError::Protocol(_))));
    assert!(server.nameplates(wormhole::APPID).is_empty());
}

/// A peer driven by hand, so the test controls exactly which phases arrive and in what order.
struct RawPeer {
    mailbox: MailboxClient,
    key: [u8; 32],
}

impl RawPeer {
    async fn join(server: &MockMailbox, code: &str) -> RawPeer {
        let side = random_side();
        let mut mailbox = MailboxClient::connect(
            &wormhole::net::Dialer::direct(),
            &server.url(),
            wormhole::APPID,
            &side,
        )
        .await
        .unwrap();
        let nameplate = wordlist::parse_nameplate(code).unwrap();
        let mailbox_id = mailbox.claim(nameplate).await.unwrap();
        mailbox.open(&mailbox_id).await.unwrap();
        let (spake, outbound) = Spake2::<Ed25519Group>::start_symmetric(
            &Password::new(code.as_bytes()),
            &Identity::new(wormhole::APPID.as_bytes()),
        );
        let pake = json!({"pake_v1": hex::encode(outbound)}).to_string();
        mailbox.add("pake", pake.as_bytes()).await.unwrap();
        let theirs = loop {
            let message = mailbox.next_message().await.unwrap();
            if message.phase == "pake" {
                break message;
            }
        };
        let body: Value = serde_json::from_slice(&theirs.body).unwrap();
        let msg = hex::decode(body["pake_v1"].as_str().unwrap()).unwrap();
        let key: [u8; 32] = spake.finish(&msg).unwrap().try_into().unwrap();
        mailbox.release(nameplate).await.unwrap();
        RawPeer { mailbox, key }
    }

    async fn send(&mut self, phase: &str, plaintext: &[u8]) {
        let key = crypto::derive_phase_key(&self.key, self.mailbox.side(), phase);
        self.mailbox
            .add(phase, &crypto::seal(&key, plaintext))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn out_of_order_and_duplicate_messages_are_delivered_once_in_order() {
    let server = MockMailbox::start().await;
    let pending = Wormhole::create(config(&server), 2).await.unwrap();
    let code = pending.code().to_owned();
    let raw = async {
        let mut raw = RawPeer::join(&server, &code).await;
        // App messages before the version message, out of order, with duplicates and a
        // "01" spelling of phase 1, plus phases this client must ignore.
        raw.send("2", br#"{"n":2}"#).await;
        raw.send("0", br#"{"n":0}"#).await;
        raw.send("2", br#"{"n":2}"#).await;
        raw.send("dilate-0", b"ignored").await;
        raw.send("version", br#"{"app_versions": {"raw": 1}}"#)
            .await;
        raw.send("01", br#"{"n":1}"#).await;
        raw.send("1", br#"{"n":"dup of 1"}"#).await;
        raw.send("0", br#"{"n":0}"#).await;
        raw.send("3", br#"{"n":3}"#).await;
        raw
    };
    let (wormhole, raw) = tokio::join!(pending.establish(), raw);
    let mut wormhole = wormhole.unwrap();
    assert_eq!(wormhole.peer_versions(), &json!({"raw": 1}));
    for n in 0..4 {
        let got = tokio::time::timeout(PROMPT, wormhole.receive_json())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, json!({"n": n}));
    }
    // Nothing further is pending: the duplicates were dropped.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), wormhole.receive_json())
            .await
            .is_err()
    );
    drop(raw);
    wormhole.close(Mood::Happy).await.unwrap();
}

/// Review finding 7: a mailbox may replay in any order, so the peer's `version` and phase 0
/// can both precede its `pake`. Everything after `version` in that early batch must survive.
#[tokio::test]
async fn version_and_app_messages_before_pake_are_all_kept() {
    let server = MockMailbox::start().await;
    let pending = Wormhole::create(config(&server), 2).await.unwrap();
    let code = pending.code().to_owned();
    let raw = async {
        // Learn the key from the creator's pake first, then post version, 0 and 1 before our
        // own pake, so the creator sees them in exactly that order.
        let side = random_side();
        let mut mailbox = MailboxClient::connect(
            &wormhole::net::Dialer::direct(),
            &server.url(),
            wormhole::APPID,
            &side,
        )
        .await
        .unwrap();
        let nameplate = wordlist::parse_nameplate(&code).unwrap();
        let mailbox_id = mailbox.claim(nameplate).await.unwrap();
        mailbox.open(&mailbox_id).await.unwrap();
        let theirs = mailbox.next_message().await.unwrap();
        assert_eq!(theirs.phase, "pake");
        let (spake, outbound) = Spake2::<Ed25519Group>::start_symmetric(
            &Password::new(code.as_bytes()),
            &Identity::new(wormhole::APPID.as_bytes()),
        );
        let body: Value = serde_json::from_slice(&theirs.body).unwrap();
        let msg = hex::decode(body["pake_v1"].as_str().unwrap()).unwrap();
        let key: [u8; 32] = spake.finish(&msg).unwrap().try_into().unwrap();
        let mut raw = RawPeer { mailbox, key };
        raw.send("version", br#"{"app_versions": {}}"#).await;
        raw.send("0", br#"{"n":0}"#).await;
        raw.send("1", br#"{"n":1}"#).await;
        let pake = json!({"pake_v1": hex::encode(outbound)}).to_string();
        raw.mailbox.add("pake", pake.as_bytes()).await.unwrap();
        raw
    };
    let (wormhole, _raw) = tokio::join!(pending.establish(), raw);
    let mut wormhole = wormhole.unwrap();
    for n in 0..2 {
        let got = tokio::time::timeout(PROMPT, wormhole.receive_json())
            .await
            .expect("phase replayed before pake was lost")
            .unwrap();
        assert_eq!(got, json!({"n": n}));
    }
}

/// Review finding 2: someone who never sends a pake (an attacker without the code, or a
/// hostile mailbox) must not be able to make us hold unbounded pre-authentication data.
/// 2 MiB of distinct junk phases has to end the wait instead of being retained forever.
#[tokio::test]
async fn pre_pake_flood_is_refused_not_buffered() {
    let server = MockMailbox::start().await;
    let pending = Wormhole::create(config(&server), 2).await.unwrap();
    let code = pending.code().to_owned();
    let flood = async {
        // A raw websocket client whose reads run in their own task: the mock server stops
        // reading while it writes echoes, so a client that only writes would deadlock with it.
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message as Frame;
        let (socket, _) = tokio_tungstenite::connect_async(server.url())
            .await
            .unwrap();
        let (mut write, mut read) = socket.split();
        let (claimed_tx, claimed_rx) = tokio::sync::oneshot::channel();
        let reader = tokio::spawn(async move {
            let mut claimed_tx = Some(claimed_tx);
            while let Some(Ok(frame)) = read.next().await {
                let Ok(text) = frame.to_text() else { continue };
                let value: Value = serde_json::from_str(text).unwrap_or(Value::Null);
                if value["type"] == "claimed"
                    && let Some(tx) = claimed_tx.take()
                {
                    let _ = tx.send(value["mailbox"].as_str().unwrap_or("").to_owned());
                }
            }
        });
        let nameplate = wordlist::parse_nameplate(&code).unwrap();
        let commands = [
            json!({"type": "bind", "appid": wormhole::APPID, "side": random_side()}),
            json!({"type": "claim", "nameplate": nameplate}),
        ];
        for command in commands {
            write.send(Frame::text(command.to_string())).await.unwrap();
        }
        let mailbox_id = claimed_rx.await.unwrap();
        let open = json!({"type": "open", "mailbox": mailbox_id});
        write.send(Frame::text(open.to_string())).await.unwrap();
        let body = "5a".repeat(64 * 1024);
        for n in 0..32 {
            let add = json!({"type": "add", "phase": format!("junk-{n}"), "body": body});
            if write.send(Frame::text(add.to_string())).await.is_err() {
                break;
            }
        }
        (write, reader)
    };
    let (result, _flooder) = tokio::join!(tokio::time::timeout(PROMPT, pending.establish()), flood);
    let result = result.expect("a pre-pake flood was buffered instead of refused");
    assert!(
        matches!(result, Err(WormholeError::Protocol(_))),
        "{:?}",
        result.err()
    );
}

#[tokio::test]
async fn tampered_app_message_is_wrong_code_and_tears_down() {
    let server = MockMailbox::start().await;
    let pending = Wormhole::create(config(&server), 2).await.unwrap();
    let code = pending.code().to_owned();
    let raw = async {
        let mut raw = RawPeer::join(&server, &code).await;
        raw.send("version", br#"{"app_versions": {}}"#).await;
        // Phase 0 sealed under the wrong key.
        let bad = crypto::seal(&[9u8; 32], b"{}");
        raw.mailbox.add("0", &bad).await.unwrap();
        raw
    };
    let (wormhole, _raw) = tokio::join!(pending.establish(), raw);
    let mut wormhole = wormhole.unwrap();
    assert!(matches!(
        wormhole.receive_json().await,
        Err(WormholeError::WrongCode)
    ));
    // The failure sticks.
    assert!(matches!(
        wormhole.send_json(&json!(1)).await,
        Err(WormholeError::WrongCode)
    ));
    assert!(matches!(
        wormhole.close(Mood::Happy).await,
        Err(WormholeError::WrongCode)
    ));
}

#[tokio::test]
async fn welcome_error_is_a_server_error() {
    let server = MockMailbox::start().await;
    server.set_welcome_error(Some("go away"));
    match Wormhole::create(config(&server), 2).await {
        Err(WormholeError::Server(message)) => assert!(message.contains("go away"), "{message}"),
        Err(other) => panic!("expected a server error, got {other:?}"),
        Ok(_) => panic!("expected a server error, got a wormhole"),
    }
    eventually("connections closed", || server.live_connections() == 0).await;
}

#[tokio::test]
async fn third_party_on_a_nameplate_gets_crowded() {
    let server = MockMailbox::start().await;
    let pending = Wormhole::create(config(&server), 2).await.unwrap();
    let code = pending.code().to_owned();
    // A second claimant that never finishes, then a third who must be refused.
    let second = Wormhole::connect(config(&server))
        .await
        .unwrap()
        .use_code(&code)
        .await
        .unwrap();
    let third = Wormhole::connect(config(&server))
        .await
        .unwrap()
        .use_code(&code)
        .await;
    match third {
        Err(WormholeError::Server(message)) => assert_eq!(message, "crowded"),
        Err(other) => panic!("expected crowded, got {other:?}"),
        Ok(_) => panic!("expected crowded, got a pending wormhole"),
    }
    drop((pending, second));
    eventually("connections closed", || server.live_connections() == 0).await;
}

#[tokio::test]
async fn peer_disappearing_leaves_receive_waiting_until_cancelled() {
    let server = MockMailbox::start().await;
    let (sender, mut receiver) = pair(&server).await;
    drop(sender);
    eventually("sender gone", || server.live_connections() == 1).await;
    // The server does not tell us the peer left; the caller's timeout is what ends the wait.
    let waited = tokio::time::timeout(Duration::from_millis(200), receiver.receive_json()).await;
    assert!(waited.is_err(), "receive should still be waiting");
    receiver.close(Mood::Lonely).await.unwrap();
    eventually("connections closed", || server.live_connections() == 0).await;
}

#[tokio::test]
async fn server_dropping_connections_is_an_io_error() {
    let server = MockMailbox::start().await;
    let (mut sender, mut receiver) = pair(&server).await;
    server.drop_all_connections();
    let result = tokio::time::timeout(PROMPT, receiver.receive_json())
        .await
        .unwrap();
    assert!(matches!(result, Err(WormholeError::Io(_))), "{result:?}");
    // Sending notices too, once the socket task has seen the drop.
    let mut send_failed = false;
    for _ in 0..50 {
        if sender.send_json(&json!(1)).await.is_err() {
            send_failed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(send_failed);
}

#[tokio::test]
async fn server_vanishing_mid_key_exchange_fails_cleanly() {
    let server = MockMailbox::start().await;
    server.drop_on_add(Some("version"));
    let pending = Wormhole::create(config(&server), 2).await.unwrap();
    let code = pending.code().to_owned();
    let (sender, receiver) = tokio::join!(
        tokio::time::timeout(PROMPT, pending.establish()),
        tokio::time::timeout(
            Duration::from_millis(500),
            Wormhole::join(config(&server), &code)
        ),
    );
    assert!(matches!(sender.unwrap(), Err(WormholeError::Io(_))));
    // Whichever side added "version" second may still be waiting; it must not hang forever.
    let _ = receiver;
    eventually("connections closed", || server.live_connections() == 0).await;
}

#[tokio::test]
async fn cancelling_establish_closes_the_connection() {
    let server = MockMailbox::start().await;
    let pending = Wormhole::create(config(&server), 2).await.unwrap();
    assert_eq!(server.live_connections(), 1);
    let waited = tokio::time::timeout(Duration::from_millis(100), pending.establish()).await;
    assert!(
        waited.is_err(),
        "nobody joined, so establish must still be waiting"
    );
    eventually("connection closed after cancel", || {
        server.live_connections() == 0
    })
    .await;
}

/// Review finding 8: a peer that completes PAKE but never sends its version must not make
/// `establish_until` deaf to its stop signal.
#[tokio::test]
async fn stop_is_honoured_after_pake_before_version() {
    let server = MockMailbox::start().await;
    let pending = Wormhole::create(config(&server), 2).await.unwrap();
    let code = pending.code().to_owned();
    let raw = RawPeer::join(&server, &code).await; // sends pake, never version
    let stop = tokio::time::sleep(Duration::from_millis(300));
    let result = tokio::time::timeout(PROMPT, pending.establish_until(stop))
        .await
        .expect("establish_until ignored stop after pake");
    assert!(matches!(result, Ok(None)), "{:?}", result.err());
    eventually("mailbox closed", || {
        server.mailbox_count(wormhole::APPID) <= 1
    })
    .await;
    drop(raw);
    eventually("connections closed", || server.live_connections() == 0).await;
}

#[tokio::test]
async fn rendezvous_lists_nameplates_for_completion() {
    let server = MockMailbox::start().await;
    let pending = Wormhole::create(config(&server), 2).await.unwrap();
    let mut rendezvous = Wormhole::connect(config(&server)).await.unwrap();
    let nameplates = rendezvous.list_nameplates().await.unwrap();
    assert_eq!(nameplates, vec!["1"]);
    assert_eq!(wordlist::complete_code("", &nameplates, 2), vec!["1-"]);
    let code = pending.code().to_owned();
    let (sender, receiver) = tokio::join!(pending.establish(), async {
        rendezvous.use_code(&code).await.unwrap().establish().await
    });
    sender.unwrap().close(Mood::Happy).await.unwrap();
    receiver.unwrap().close(Mood::Happy).await.unwrap();
}

/// Review finding 1: nameplates come from the server and end up printed as completion
/// candidates; anything but a plain decimal nameplate is dropped before it gets that far.
/// A hostile server is played by hand: it answers `list` with poisoned entries.
#[tokio::test]
async fn listed_nameplates_are_decimal_only() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as Frame;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        let welcome = json!({"type": "welcome", "welcome": {}});
        socket.send(Frame::text(welcome.to_string())).await.unwrap();
        while let Some(Ok(frame)) = socket.next().await {
            let Ok(text) = frame.to_text() else { continue };
            let command: Value = serde_json::from_str(text).unwrap_or(Value::Null);
            if command["type"] == "list" {
                let reply = json!({"type": "nameplates", "nameplates": [
                    {"id": "1"}, {"id": "\u{1b}]52;c;cHduZWQ=\u{7}"}, {"id": "12abc"},
                    {"id": ""}, {"id": "4\u{1b}[2J"}, {"id": "17"},
                ]});
                socket.send(Frame::text(reply.to_string())).await.unwrap();
            }
        }
    });
    let mut rendezvous = Wormhole::connect(WormholeConfig::new(url)).await.unwrap();
    assert_eq!(rendezvous.list_nameplates().await.unwrap(), vec!["1", "17"]);
    server.abort();
}

#[tokio::test]
async fn unreachable_server_is_an_io_error() {
    // Bind then drop a listener to get a port nothing listens on.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let result =
        Wormhole::create(WormholeConfig::new(format!("ws://127.0.0.1:{port}/v1")), 2).await;
    assert!(matches!(result, Err(WormholeError::Io(_))));
}

/// Regression: v0.1.0 had no rustls crypto provider compiled in, so any `wss://` mailbox URL
/// aborted the process ("Could not automatically determine the process-level CryptoProvider").
/// Against a listener that closes straight away, connecting must now fail cleanly.
#[tokio::test]
async fn wss_urls_fail_cleanly_instead_of_panicking() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            drop(socket);
        }
    });
    let url = format!("wss://127.0.0.1:{port}/v1");
    let result = MailboxClient::connect(
        &wormhole::net::Dialer::direct(),
        &url,
        "appid",
        &random_side(),
    )
    .await;
    assert!(
        result.is_err(),
        "a TLS handshake with a closed socket cannot succeed"
    );
}
