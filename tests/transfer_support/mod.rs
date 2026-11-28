//! Shared helpers for the transfer integration tests: in-process servers, configs that use
//! them, a scripted prompter, and event collection. No network beyond 127.0.0.1.

#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::mpsc;

use wormhole::testing::mailbox::MockMailbox;
use wormhole::testing::relay::TestRelay;
use wormhole::transfer::{NameplateLister, Prompter, TransferConfig};
use wormhole::transit::TransitConfig;
use wormhole::ui::{Event, OfferKind};

/// A mailbox and a relay for one test.
pub struct Servers {
    pub mailbox: MockMailbox,
    pub relay: TestRelay,
}

impl Servers {
    pub async fn start() -> Servers {
        Servers {
            mailbox: MockMailbox::start().await,
            relay: TestRelay::start().await.expect("relay"),
        }
    }

    /// Direct (loopback) plus relay, with a short relay head start.
    pub fn config(&self) -> TransferConfig {
        let mut transit = TransitConfig::default()
            .with_relay(&self.relay.url())
            .expect("relay url");
        transit.advertise_addresses = Some(vec!["127.0.0.1".parse().unwrap()]);
        transit.relay_delay = Duration::from_millis(200);
        transit.handshake_timeout = Duration::from_secs(10);
        transit.connect_timeout = Duration::from_secs(20);
        TransferConfig::new(self.mailbox.url(), transit)
    }

    /// Relay only: no listener, no direct hints.
    pub fn relay_config(&self) -> TransferConfig {
        let mut config = self.config();
        config.transit.allow_direct = false;
        config
    }
}

/// Answers prompts from a script and records that they were asked.
#[derive(Clone, Default)]
pub struct Scripted {
    pub accept: bool,
    pub verifier_ok: bool,
    pub code: Option<String>,
    pub asked_accept: Arc<AtomicBool>,
}

impl Scripted {
    pub fn accepting() -> Self {
        Scripted {
            accept: true,
            verifier_ok: true,
            ..Default::default()
        }
    }
    pub fn rejecting() -> Self {
        Scripted::default()
    }
}

impl Prompter for Scripted {
    async fn confirm_verifier(&self, _verifier: &str) -> bool {
        self.verifier_ok
    }
    async fn accept_offer(&self, _offer: &OfferKind) -> bool {
        self.asked_accept.store(true, Ordering::SeqCst);
        self.accept
    }
    async fn input_code(&self, _lister: NameplateLister, _len: usize) -> Option<String> {
        self.code.clone()
    }
}

/// An event channel; the sender half is the sink.
pub fn events() -> (mpsc::UnboundedSender<Event>, mpsc::UnboundedReceiver<Event>) {
    mpsc::unbounded_channel()
}

/// Waits for the sender's `Event::Code` and returns the code.
pub async fn next_code(rx: &mut mpsc::UnboundedReceiver<Event>) -> String {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
            Ok(Some(Event::Code(code))) => return code,
            Ok(Some(_)) => continue,
            other => panic!("no code event: {other:?}"),
        }
    }
}

/// Everything left in the channel.
pub fn drain(rx: &mut mpsc::UnboundedReceiver<Event>) -> Vec<Event> {
    let mut all = Vec::new();
    while let Ok(event) = rx.try_recv() {
        all.push(event);
    }
    all
}

/// Deterministic pseudo-random bytes.
pub fn pattern(len: usize, seed: u8) -> Vec<u8> {
    let mut x = u32::from(seed) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// A generous deadline so a broken test fails instead of hanging.
pub async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), future)
        .await
        .expect("test timed out")
}

/// Names in a directory (to check nothing partial is left behind).
pub fn listing(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}
