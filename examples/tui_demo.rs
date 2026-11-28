//! Replays scripted transfers through the real TUI, so the look can be judged (and tweaked)
//! without a peer, a mailbox server or a network. Nothing here touches the network.
//!
//! ```sh
//! cargo run --example tui_demo                 # every scenario, one after another
//! cargo run --example tui_demo -- send --qr    # one scenario; flags: --qr --verify --fast
//! NO_COLOR=1 cargo run --example tui_demo      # the colourless theme
//! ```
//!
//! Scenarios: `send` (file, direct), `receive` (directory, relay), `text` (receive a message),
//! `fail` (wrong code), `all`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::mpsc::{self, UnboundedSender};
use wormhole::ui::tui::{self, Outcome, Role, TuiOptions};
use wormhole::ui::{Direction, Event, OfferKind, TransitPath};

const CODE: &str = "7-crossover-clockwork";
const MIB: u64 = 1024 * 1024;

/// Demo knobs from the command line.
#[derive(Clone, Copy)]
struct Flags {
    qr: bool,
    verify: bool,
    /// Squash the waits (for a quick look, or for checking the demo itself runs).
    fast: bool,
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |flag: &str| args.iter().any(|arg| arg == flag);
    let flags = Flags {
        qr: has("--qr"),
        verify: has("--verify"),
        fast: has("--fast"),
    };
    let which = args
        .iter()
        .find(|arg| !arg.starts_with("--"))
        .map_or("all", String::as_str);
    const ALL: [&str; 4] = ["send", "receive", "text", "fail"];
    let scenarios: Vec<&str> = match which {
        "all" => ALL.to_vec(),
        one if ALL.contains(&one) => vec![one],
        other => {
            eprintln!("unknown scenario {other:?}; use send, receive, text, fail or all");
            std::process::exit(2);
        }
    };
    if !tui::should_use_tui(false, false) {
        eprintln!("stdout is not an interactive terminal (or CI/TERM=dumb): nothing to show");
        std::process::exit(1);
    }
    for name in scenarios {
        println!("\n$ wormhole-rs {}", command_line(name, flags));
        let outcome = play(name, flags).await?;
        if outcome == Outcome::Interrupted {
            std::process::exit(130);
        }
    }
    Ok(())
}

fn command_line(name: &str, flags: Flags) -> String {
    let verify = if flags.verify { " --verify" } else { "" };
    let qr = if flags.qr { " --qr" } else { "" };
    match name {
        "send" => format!("send{verify}{qr} quarterly-report.pdf"),
        "receive" => format!("receive{verify} {CODE}"),
        "text" => format!("receive{verify} {CODE}"),
        _ => format!("receive{verify} 7-crossover-clockwerk"),
    }
}

async fn play(name: &str, flags: Flags) -> std::io::Result<Outcome> {
    let role = if name == "send" {
        Role::Send
    } else {
        Role::Receive
    };
    let opts = TuiOptions {
        verify: flags.verify,
        qr: flags.qr,
        ..TuiOptions::new(role)
    };
    let (sender, receiver) = mpsc::unbounded_channel();
    let script = Script {
        sender,
        fast: flags.fast,
    };
    let name = name.to_string();
    let producer = tokio::spawn(async move {
        match name.as_str() {
            "send" => script.send_file_direct().await,
            "receive" => script.receive_directory_relay().await,
            "text" => script.receive_text().await,
            _ => script.wrong_code().await,
        }
    });
    let outcome = tui::run(receiver, opts).await?;
    producer.abort();
    Ok(outcome)
}

/// Sends events with human-scale pauses, as a real transfer would.
struct Script {
    sender: UnboundedSender<Event>,
    fast: bool,
}

impl Script {
    async fn emit(&self, event: Event) {
        // A closed channel means the TUI ended (Ctrl-C): just stop.
        let _ = self.sender.send(event);
    }

    async fn pause(&self, millis: u64) {
        let millis = if self.fast { millis / 20 } else { millis };
        tokio::time::sleep(Duration::from_millis(millis)).await;
    }

    async fn rendezvous(&self, motd: bool) {
        self.emit(Event::ConnectingMailbox {
            url: "ws://relay.magic-wormhole.io:4000/v1".into(),
        })
        .await;
        self.pause(700).await;
        if motd {
            self.emit(Event::Motd(
                "Welcome to the demo mailbox. Be excellent to each other.".into(),
            ))
            .await;
        }
        self.emit(Event::Code(CODE.into())).await;
        self.pause(3_500).await;
        self.emit(Event::KeyEstablished {
            verifier: "a3f0c1d2e4b5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f".into(),
        })
        .await;
        self.pause(600).await;
    }

    /// Progress at a wobbling speed around `mib_per_second`, 20 events a second.
    async fn stream(&self, total: u64, mib_per_second: f64) {
        let mut done = 0u64;
        let mut tick = 0u64;
        while done < total {
            tick += 1;
            let wobble = 1.0 + 0.35 * ((tick as f64) / 7.0).sin();
            let speed = if self.fast {
                mib_per_second * 20.0
            } else {
                mib_per_second
            };
            done = (done + (speed * wobble * MIB as f64 / 20.0) as u64).min(total);
            self.emit(Event::Progress { done, total }).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn send_file_direct(self) {
        self.rendezvous(true).await;
        let size = 48 * MIB + 123_456;
        let kind = OfferKind::File {
            name: "quarterly-report.pdf".into(),
            size,
        };
        self.emit(Event::Offer {
            direction: Direction::Sending,
            kind,
        })
        .await;
        self.pause(1_200).await;
        let peer: SocketAddr = "192.168.1.20:52144".parse().expect("literal address");
        self.emit(Event::TransitConnected {
            path: TransitPath::Direct { peer },
            description: format!("->tcp:{peer}"),
        })
        .await;
        self.stream(size, 9.0).await;
        self.pause(700).await;
        let sha256 = "3f2a9c1d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5e4b07a12";
        self.emit(Event::Done {
            saved_to: None,
            sha256: Some(sha256.into()),
        })
        .await;
    }

    async fn receive_directory_relay(self) {
        self.rendezvous(false).await;
        let zip_size = 31 * MIB;
        let kind = OfferKind::Directory {
            name: "holiday-photos".into(),
            zip_size,
            total_bytes: 36 * MIB,
            file_count: 37,
        };
        self.emit(Event::Offer {
            direction: Direction::Receiving,
            kind,
        })
        .await;
        self.pause(2_400).await;
        let relay = "transit.magic-wormhole.io:4001".to_string();
        self.emit(Event::TransitConnected {
            description: format!("->relay:tcp:{relay}"),
            path: TransitPath::Relay { relay },
        })
        .await;
        self.stream(zip_size, 4.5).await;
        self.pause(500).await;
        let sha256 = "9b1e44c0a7d3f2e1c0b9a8f7e6d5c4b3a2918f7e6d5c4b3a2918f7e6d5c4b3a2";
        let saved_to = Some(PathBuf::from("./holiday-photos"));
        self.emit(Event::Done {
            saved_to,
            sha256: Some(sha256.into()),
        })
        .await;
    }

    async fn receive_text(self) {
        self.rendezvous(false).await;
        let text = "The wifi password is on the fridge. 🧊";
        let kind = OfferKind::Text { length: text.len() };
        self.emit(Event::Offer {
            direction: Direction::Receiving,
            kind,
        })
        .await;
        self.pause(300).await;
        self.emit(Event::TextReceived(text.into())).await;
        self.emit(Event::Done {
            saved_to: None,
            sha256: None,
        })
        .await;
    }

    async fn wrong_code(self) {
        self.emit(Event::ConnectingMailbox {
            url: "ws://relay.magic-wormhole.io:4000/v1".into(),
        })
        .await;
        self.pause(600).await;
        self.emit(Event::Code("7-crossover-clockwerk".into())).await;
        self.pause(1_800).await;
        self.emit(Event::Failed(
            "The other side used a different code. Check it and try again; nothing was sent."
                .into(),
        ))
        .await;
    }
}
