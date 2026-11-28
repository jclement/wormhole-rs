//! The TUI event loop end to end against ratatui's `TestBackend` with an inline viewport, as the
//! real terminal uses: earlier terminal output must survive above the panel, the summary must
//! replace the panel, the cursor must end up visible directly under the summary, and every way
//! a run can end (done, failed, channel closed, Ctrl-C) must produce its summary.

use std::future::pending;

use ratatui::backend::{Backend, TestBackend};
use ratatui::{Terminal, TerminalOptions, Viewport};
use tokio::sync::mpsc;
use wormhole::ui::theme::Theme;
use wormhole::ui::tui::{Outcome, Role, TuiOptions, TuiState, drive, live_height};
use wormhole::ui::{Direction, Event, OfferKind};

const WIDTH: u16 = 60;
const SCREEN_ROWS: u16 = 24;

fn inline_terminal() -> Terminal<TestBackend> {
    let mut backend = TestBackend::with_lines(["$ wormhole-rs send report.pdf"]);
    backend.resize(WIDTH, SCREEN_ROWS);
    backend.set_cursor_position((0, 1)).expect("test backend");
    let options = TerminalOptions {
        viewport: Viewport::Inline(live_height(false)),
    };
    Terminal::with_options(backend, options).expect("test backend")
}

fn screen(terminal: &Terminal<TestBackend>) -> Vec<String> {
    let buf = terminal.backend().buffer();
    buf.content
        .chunks(usize::from(buf.area.width))
        .map(|cells| {
            cells
                .iter()
                .map(|cell| cell.symbol())
                .collect::<String>()
                .trim_end()
                .to_string()
        })
        .collect()
}

async fn run_script(
    events: Vec<Event>,
    close_channel: bool,
    interrupt: bool,
) -> (Terminal<TestBackend>, TuiState) {
    let mut terminal = inline_terminal();
    let (sender, mut receiver) = mpsc::channel(64);
    for event in events {
        sender.send(event).await.expect("receiver alive");
    }
    if close_channel {
        drop(sender);
    } else {
        // Keep the sender alive for the whole run, so only the script or the interrupt ends it.
        std::mem::forget(sender);
    }
    let opts = TuiOptions {
        role: Role::Send,
        verify: false,
        qr: false,
        color: false,
    };
    let mut state = TuiState::new(opts, std::time::Instant::now());
    let theme = Theme::new(false);
    let interrupt = async move {
        if interrupt {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        } else {
            pending::<()>().await;
        }
    };
    drive(&mut terminal, &mut receiver, &mut state, &theme, interrupt)
        .await
        .expect("drive against TestBackend");
    (terminal, state)
}

fn file_send_script() -> Vec<Event> {
    vec![
        Event::ConnectingMailbox {
            url: "ws://relay.magic-wormhole.io:4000/v1".into(),
        },
        Event::Code("7-crossover-clockwork".into()),
        Event::KeyEstablished {
            verifier: "00".into(),
        },
        Event::Offer {
            direction: Direction::Sending,
            kind: OfferKind::File {
                name: "report.pdf".into(),
                size: 2048,
            },
        },
        Event::Progress {
            done: 1024,
            total: 2048,
        },
        Event::Progress {
            done: 2048,
            total: 2048,
        },
        Event::Done {
            saved_to: None,
            sha256: Some("ab".repeat(32)),
        },
    ]
}

#[tokio::test]
async fn a_finished_run_leaves_the_summary_under_earlier_output_with_the_cursor_below() {
    let (mut terminal, state) = run_script(file_send_script(), false, false).await;
    assert!(matches!(state.outcome, Some(Outcome::Done { .. })));
    let rows = screen(&terminal);
    assert_eq!(
        rows[0], "$ wormhole-rs send report.pdf",
        "earlier output survives"
    );
    assert_eq!(rows[1], "✓ Sent report.pdf · 2.0 KiB");
    assert!(rows[2].contains("sha256 abababab…abababab ✓"), "{rows:#?}");
    assert!(
        rows[3..].iter().all(String::is_empty),
        "panel fully replaced: {rows:#?}"
    );
    let cursor = terminal
        .backend_mut()
        .get_cursor_position()
        .expect("cursor");
    assert_eq!(
        (cursor.x, cursor.y),
        (0, 3),
        "cursor parked on the row after the summary"
    );
}

#[tokio::test]
async fn a_failure_is_summarised() {
    let events = vec![
        Event::Code("7-crossover-clockwork".into()),
        Event::Failed("The other side used a different code.".into()),
    ];
    let (terminal, state) = run_script(events, false, false).await;
    assert_eq!(
        state.outcome,
        Some(Outcome::Failed(
            "The other side used a different code.".into()
        ))
    );
    let rows = screen(&terminal);
    assert_eq!(rows[1], "✗ The other side used a different code.");
    assert!(
        rows[2].starts_with("  stopped at peer after 0:0"),
        "{rows:#?}"
    );
}

#[tokio::test]
async fn a_closed_channel_ends_the_run_as_abandoned() {
    let events = vec![Event::Code("7-crossover-clockwork".into())];
    let (terminal, state) = run_script(events, true, false).await;
    assert_eq!(state.outcome, Some(Outcome::Abandoned));
    assert_eq!(
        screen(&terminal)[1],
        "✗ The transfer stopped without saying why."
    );
}

#[tokio::test]
async fn ctrl_c_ends_the_run_as_interrupted() {
    let events = vec![Event::Code("7-crossover-clockwork".into())];
    let (terminal, state) = run_script(events, false, true).await;
    assert_eq!(state.outcome, Some(Outcome::Interrupted));
    assert_eq!(screen(&terminal)[1], "✗ Interrupted.");
}

#[tokio::test]
async fn the_live_panel_is_drawn_while_waiting() {
    // Interrupt after 250 ms; the panel must have been drawn before the summary replaced it,
    // so check the state the loop saw rather than the final screen.
    let events = vec![Event::Code("7-crossover-clockwork".into())];
    let (_, state) = run_script(events, false, true).await;
    assert_eq!(state.code.as_deref(), Some("7-crossover-clockwork"));
}
