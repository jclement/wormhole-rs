//! `--tor` end to end: transfers whose mailbox and relay are reachable only through a fake
//! SOCKS proxy, under `.invalid` names that no resolver answers. A connection or DNS lookup
//! that bypassed the proxy would fail the transfer.

#![allow(clippy::disallowed_methods)] // tests may connect however they like

mod transfer_support;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use tokio::io::AsyncReadExt;

use transfer_support::*;
use wormhole::core::mailbox::{MailboxClient, random_side};
use wormhole::core::{Wormhole, WormholeConfig};
use wormhole::dilation::{self, DilationConfig};
use wormhole::net::Dialer;
use wormhole::net::socks::SocksProxy;
use wormhole::testing::tor::{FakeSocks, Script, Target, closed_endpoint};
use wormhole::transfer::receive::{CodeSource, ReceiveOptions, receive};
use wormhole::transfer::send::{SendOptions, SendWhat, send};
use wormhole::transfer::ssh::{self, PublicKey};
use wormhole::transfer::{CancelToken, TransferConfig, TransferError};
use wormhole::transit::{
    DirectHint, Hint, PathKind, RelayHint, Transit, TransitConfig, TransitKey, TransitMessage,
    TransitRole,
};
use wormhole::ui::{Event, TransitPath};

const MAILBOX: &str = "mailbox.wormhole-test.invalid";
const RELAY: &str = "relay.wormhole-test.invalid";

fn address_of(url: &str) -> SocketAddr {
    let rest = url.trim_start_matches("ws://").trim_start_matches("tcp:");
    rest.trim_end_matches("/v1").parse().unwrap()
}

/// A proxy that can reach both servers by name.
async fn proxy_to(servers: &Servers) -> FakeSocks {
    let socks = FakeSocks::start(Script::Password).await;
    socks.route(MAILBOX, address_of(&servers.mailbox.url()));
    socks.route(RELAY, servers.relay.address());
    socks
}

fn tor_dialer(socks: &FakeSocks) -> Dialer {
    Dialer::tor(SocksProxy::new(socks.endpoint()))
}

/// The servers by name, through `socks`. Otherwise like the clearnet test config, so
/// `allow_direct` is on and loopback would be advertised if Tor did not prevent it.
fn tor_config(servers: &Servers, socks: &FakeSocks) -> TransferConfig {
    let mut config = servers.config();
    config.mailbox_url = format!("ws://{MAILBOX}:4000/v1");
    config.transit = config
        .transit
        .with_relay(&format!("tcp:{RELAY}:4001"))
        .unwrap();
    config.transit.dialer = tor_dialer(socks);
    config
}

/// Sends a file and receives it; returns the events of each side.
async fn transfer(
    sender: &TransferConfig,
    receiver: &TransferConfig,
    dir: &Path,
) -> (Vec<Event>, Vec<Event>) {
    let (from, to) = (dir.join("from"), dir.join("to"));
    std::fs::create_dir_all(&from).unwrap();
    std::fs::create_dir_all(&to).unwrap();
    let data = pattern(300_000, 9);
    std::fs::write(from.join("data.bin"), &data).unwrap();

    let (stx, mut srx) = events();
    let (rtx, mut rrx) = events();
    let (prompter, cancel) = (Scripted::accepting(), CancelToken::never());
    let send_options = SendOptions {
        code: None,
        code_length: 2,
        verify: false,
        cwd: from,
    };
    let what = SendWhat::Path("data.bin".into());
    let sending = send(sender, what, &send_options, &stx, &prompter, &cancel);
    let receiving = async {
        let options = ReceiveOptions {
            code: CodeSource::Given(next_code(&mut srx).await),
            accept_file: true,
            verify: false,
            output: None,
            only_text: false,
            cwd: to.clone(),
        };
        receive(receiver, &options, &rtx, &prompter, &cancel).await
    };
    let (sent, received) = within(async { tokio::join!(sending, receiving) }).await;
    sent.unwrap();
    received.unwrap();
    assert_eq!(std::fs::read(to.join("data.bin")).unwrap(), data);
    (drain(&mut srx), drain(&mut rrx))
}

fn connected(events: &[Event]) -> (&TransitPath, &str) {
    events
        .iter()
        .find_map(|event| match event {
            Event::TransitConnected { path, description } => Some((path, description.as_str())),
            _ => None,
        })
        .expect("a transit connection")
}

/// Every request was for one of our two servers, by name, with isolation credentials.
fn assert_only_names(socks: &FakeSocks) {
    let requests = socks.requests();
    assert!(!requests.is_empty());
    for request in requests {
        assert!(request.username.is_some(), "{request:?}");
        let expected = match request.port {
            4000 => MAILBOX,
            _ => RELAY,
        };
        assert_eq!(request.target, Target::Name(expected.into()));
    }
}

#[tokio::test]
async fn both_sides_over_tor_use_only_the_proxy_and_the_relay() {
    let servers = Servers::start().await;
    let (send_socks, receive_socks) = (proxy_to(&servers).await, proxy_to(&servers).await);
    let dir = tempfile::tempdir().unwrap();
    let (sent, received) = transfer(
        &tor_config(&servers, &send_socks),
        &tor_config(&servers, &receive_socks),
        dir.path(),
    )
    .await;
    let path = TransitPath::Tor {
        via_relay: true,
        address: format!("tcp:{RELAY}:4001"),
    };
    let description = format!("tor->relay:tcp:{RELAY}:4001");
    for events in [&sent, &received] {
        assert_eq!(connected(events), (&path, description.as_str()));
    }
    for socks in [&send_socks, &receive_socks] {
        assert_only_names(socks);
    }
    assert_eq!(servers.relay.pairs(), 1);
}

/// Only one side uses Tor. The other offers loopback hints and a relay at a loopback address,
/// and none of them may reach the proxy.
#[tokio::test]
async fn one_side_over_tor_interoperates_and_never_asks_for_private_hints() {
    for tor_sends in [true, false] {
        let servers = Servers::start().await;
        let socks = proxy_to(&servers).await;
        let dir = tempfile::tempdir().unwrap();
        let mut clear = servers.config();
        clear.transit.relays = vec![RelayHint {
            hints: vec![DirectHint::new(
                servers.relay.address().ip().to_string(),
                servers.relay.address().port(),
            )],
        }];
        let tor = tor_config(&servers, &socks);
        let (sender, receiver) = match tor_sends {
            true => (&tor, &clear),
            false => (&clear, &tor),
        };
        let (sent, received) = transfer(sender, receiver, dir.path()).await;
        let (tor_side, clear_side) = match tor_sends {
            true => (sent, received),
            false => (received, sent),
        };
        assert!(matches!(
            connected(&tor_side).0,
            TransitPath::Tor {
                via_relay: true,
                ..
            }
        ));
        assert!(matches!(
            connected(&clear_side).0,
            TransitPath::Relay { .. }
        ));
        assert_only_names(&socks);
    }
}

#[tokio::test]
async fn over_tor_there_is_no_listener_and_only_relays_are_offered() {
    let servers = Servers::start().await;
    let socks = proxy_to(&servers).await;
    let config = tor_config(&servers, &socks).transit;
    assert!(config.allow_direct && config.advertise_addresses.is_some());
    let transit = Transit::new(TransitRole::Sender, config).await.unwrap();
    assert_eq!(transit.listening_port(), None);
    let hints = transit.message().hints;
    assert!(
        matches!(&hints[..], [Hint::Relay(relay)] if relay.hints[0].hostname == RELAY),
        "{hints:?}"
    );
}

/// As in Python, a peer's public address is dialled through Tor, and so are its Tor hints.
/// Private ones are skipped, however many there are.
#[tokio::test]
async fn public_and_tor_hints_are_dialled_through_tor() {
    let onion = "wormholetestonly.onion";
    let name = "peer.wormhole-test.example";
    let public = Hint::Direct(DirectHint::new(name, 5000));
    let cases = [
        (public, name, "tor->tcp:peer.wormhole-test.example:5000"),
        (
            Hint::Tor(DirectHint::new(onion, 5000)),
            onion,
            "tor->tor:wormholetestonly.onion:5000",
        ),
    ];
    for (hint, host, description) in cases {
        let loopback = TransitConfig {
            relays: vec![],
            advertise_addresses: Some(vec!["127.0.0.1".parse().unwrap()]),
            ..TransitConfig::default()
        };
        let receiver = Transit::new(TransitRole::Receiver, loopback).await.unwrap();
        let port = receiver.listening_port().unwrap();
        let socks = FakeSocks::start(Script::Password).await;
        socks.route(host, SocketAddr::from(([127, 0, 0, 1], port)));
        let sender_config = TransitConfig {
            relays: vec![],
            dialer: tor_dialer(&socks),
            ..TransitConfig::default()
        };
        let sender = Transit::new(TransitRole::Sender, sender_config)
            .await
            .unwrap();

        // More private hints than are ever dialled come first, then the usable one.
        let private = (0..100).map(|i| Hint::Direct(DirectHint::new(format!("10.0.0.{i}"), port)));
        let mapped = Hint::Direct(DirectHint::new("::ffff:127.0.0.1", port));
        let relay = Hint::Relay(RelayHint {
            hints: vec![DirectHint::new("127.0.0.1", port)],
        });
        let peer = TransitMessage {
            abilities: TransitMessage::our_abilities(),
            hints: private.chain([mapped, relay, hint]).collect(),
        };
        let key = TransitKey::new([7; 32]);
        let ours = sender.message();
        assert!(ours.hints.is_empty());
        let (sent, received) = within(async {
            tokio::join!(sender.connect(&key, &peer), receiver.connect(&key, &ours))
        })
        .await;
        received.unwrap();
        let pipe = sent.unwrap();
        let path = pipe.path();
        assert_eq!(path.description, description);
        assert_eq!((path.kind, path.via_tor), (PathKind::Direct, true));
        assert_eq!(path.remote, None, "the proxy is not the peer");
        let requests = socks.requests();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert_eq!(requests[0].target, Target::Name(host.into()));
    }
}

/// Without Tor, Tor hints are still ignored.
#[tokio::test]
async fn tor_hints_are_not_dialled_directly() {
    let config = TransitConfig {
        relays: vec![],
        allow_direct: true,
        ..TransitConfig::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = TransitMessage {
        abilities: vec![],
        hints: vec![Hint::Tor(DirectHint::new("127.0.0.1", port))],
    };
    let transit = Transit::new(TransitRole::Sender, config).await.unwrap();
    let key = TransitKey::new([7; 32]);
    tokio::select! {
        result = transit.connect(&key, &peer) => panic!("unexpected end: {:?}", result.err()),
        _ = listener.accept() => panic!("a Tor hint was dialled directly"),
        () = tokio::time::sleep(Duration::from_millis(300)) => {}
    }
}

/// The servers are up and reachable directly, but the proxy is down: every command fails
/// without one connection to them.
#[tokio::test]
async fn a_dead_proxy_fails_every_command_without_touching_the_servers() {
    let servers = Servers::start().await;
    let mut config = servers.config();
    config.transit.dialer = Dialer::tor(SocksProxy::new(closed_endpoint().await));
    let (tx, _rx) = events();
    let (prompter, cancel) = (Scripted::accepting(), CancelToken::never());
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().to_owned();

    let send_options = SendOptions {
        code: None,
        code_length: 2,
        verify: false,
        cwd: cwd.clone(),
    };
    let text = SendWhat::Text("x".into());
    let receive_options = ReceiveOptions {
        code: CodeSource::Given("1-a-b".into()),
        accept_file: true,
        verify: false,
        output: None,
        only_text: false,
        cwd,
    };
    let key = PublicKey::parse("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test").unwrap();
    let plan = ssh::plan_invite(&dir.path().join(".ssh")).unwrap();
    let failures: [TransferError; 4] = within(async {
        [
            send(&config, text, &send_options, &tx, &prompter, &cancel)
                .await
                .map(drop)
                .unwrap_err(),
            receive(&config, &receive_options, &tx, &prompter, &cancel)
                .await
                .map(drop)
                .unwrap_err(),
            ssh::accept(&config, "1-a-b", &key, &tx, &cancel)
                .await
                .unwrap_err(),
            ssh::invite(&config, &plan, 2, &tx, &cancel)
                .await
                .map(drop)
                .unwrap_err(),
        ]
    })
    .await;
    for failure in failures {
        let message = failure.to_string();
        assert!(message.contains("is Tor running?"), "{message}");
    }
    assert_eq!(servers.mailbox.total_connections(), 0);
}

/// Dilation reuses its wormhole's dialer, whatever its own config says about listening.
#[tokio::test]
async fn dilation_stays_on_tor() {
    let servers = Servers::start().await;
    let socks = proxy_to(&servers).await;
    let wormhole_config = || {
        let mut config = WormholeConfig::new(format!("ws://{MAILBOX}:4000/v1"));
        config.dialer = tor_dialer(&socks);
        dilation::enable(&mut config);
        config
    };
    let dilation_config = || {
        DilationConfig {
            listen: true,
            advertise_addresses: Some(vec!["127.0.0.1".parse().unwrap()]),
            ..DilationConfig::default()
        }
        .with_relay(&format!("tcp:{RELAY}:4001"))
        .unwrap()
    };
    within(async {
        let pending = Wormhole::create(wormhole_config(), 2).await.unwrap();
        let code = pending.code().to_owned();
        let (a, b) = tokio::join!(
            pending.establish(),
            Wormhole::join(wormhole_config(), &code)
        );
        let (a, b) = tokio::join!(
            dilation::dilate(a.unwrap(), dilation_config()),
            dilation::dilate(b.unwrap(), dilation_config())
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        tokio::try_join!(a.when_dilated(), b.when_dilated()).unwrap();
    })
    .await;
    assert_eq!(servers.relay.pairs(), 1, "connected through the relay");
    assert_only_names(&socks);
}

/// `wss://` over Tor still runs TLS end to end: the first bytes through the proxy are a
/// ClientHello for the URL's host name, not a plaintext websocket request.
#[tokio::test]
async fn wss_over_tor_is_tls_for_the_servers_name() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks = FakeSocks::start(Script::Password).await;
    socks.route(MAILBOX, listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut hello = vec![0u8; 4096];
        let length = stream.read(&mut hello).await.unwrap();
        hello.truncate(length);
        hello
    });
    let url = format!("wss://{MAILBOX}/v1");
    let result = MailboxClient::connect(&tor_dialer(&socks), &url, "app", &random_side()).await;
    assert!(result.is_err(), "the server hung up during the handshake");
    let hello = within(server).await.unwrap();
    assert_eq!(hello[0], 0x16, "a TLS handshake record");
    assert!(
        hello
            .windows(MAILBOX.len())
            .any(|w| w == MAILBOX.as_bytes())
    );
    assert_eq!(socks.requests()[0].port, 443);
}
