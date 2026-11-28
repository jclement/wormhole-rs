//! The TUI event loop end to end against ratatui's `TestBackend` with an inline viewport, as the
//! real terminal uses: earlier terminal output must survive above the panel, the summary must
//! replace the panel, the cursor must end up visible directly under the summary, every way a
//! run can end (done, failed, channel closed, Ctrl-C) must produce its summary, and a prompt
//! must be able to borrow the terminal and give it back.

use std::future::{Future, pending};
use std::time::{Duration, Instant};

use ratatui::backend::{Backend, TestBackend};
use ratatui::{Terminal, TerminalOptions, Viewport};
use tokio::sync::mpsc::{self, UnboundedSender};
use wormhole::ui::theme::Theme;
use wormhole::ui::tui::{
    Control, Outcome, Role, Suspender, TuiOptions, TuiState, drive, live_height,
};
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

fn opts() -> TuiOptions {
    TuiOptions {
        color: false,
        ..TuiOptions::new(Role::Send)
    }
}

/// Runs the loop to completion while `script` plays alongside it with the event sender and a
/// suspender, and returns the final terminal and state.
async fn run_with_script<S, F>(
    script: S,
    interrupt: impl Future<Output = ()>,
) -> (Terminal<TestBackend>, TuiState)
where
    S: FnOnce(UnboundedSender<Event>, Suspender) -> F,
    F: Future<Output = ()>,
{
    let mut terminal = inline_terminal();
    let (sender, mut events) = mpsc::unbounded_channel();
    let (control_sender, mut control) = mpsc::unbounded_channel::<Control>();
    let mut state = TuiState::new(opts(), Instant::now());
    let theme = Theme::new(false);
    let driving = drive(
        &mut terminal,
        &mut events,
        &mut control,
        &mut state,
        &theme,
        interrupt,
    );
    let playing = script(sender, Suspender::new(control_sender));
    let (driven, ()) = tokio::join!(driving, playing);
    driven.expect("drive against TestBackend");
    (terminal, state)
}

/// Sends `events` and then keeps the channel open forever (so only the script's own events or
/// the interrupt end the run), unless `close` asks for it to be closed.
fn send_all(
    events: Vec<Event>,
    close: bool,
) -> impl FnOnce(UnboundedSender<Event>, Suspender) -> std::pin::Pin<Box<dyn Future<Output = ()>>> {
    move |sender, _suspender| {
        Box::pin(async move {
            for event in events {
                sender.send(event).expect("loop alive");
            }
            if !close {
                std::mem::forget(sender);
            }
        })
    }
}

fn after(millis: u64) -> impl Future<Output = ()> {
    tokio::time::sleep(Duration::from_millis(millis))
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
        Event::TransitConnected {
            path: wormhole::ui::TransitPath::Direct {
                peer: "10.0.0.2:4567".parse().expect("literal"),
            },
            description: "<-10.0.0.2:4567".into(),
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

// ---- Endings ----

#[tokio::test]
async fn a_finished_run_leaves_the_summary_under_earlier_output_with_the_cursor_below() {
    let (mut terminal, state) =
        run_with_script(send_all(file_send_script(), false), pending()).await;
    assert!(matches!(state.outcome, Some(Outcome::Done { .. })));
    let rows = screen(&terminal);
    assert_eq!(
        rows[0], "$ wormhole-rs send report.pdf",
        "earlier output survives"
    );
    assert_eq!(rows[1], "✓ Sent report.pdf · 2.0 KiB");
    assert!(
        rows[2].contains("direct 10.0.0.2:4567"),
        "the summary shows the transit address: {rows:#?}"
    );
    assert_eq!(rows[3], "  sha256 abababab…abababab ✓");
    assert!(
        rows[4..].iter().all(String::is_empty),
        "panel fully replaced: {rows:#?}"
    );
    let cursor = terminal
        .backend_mut()
        .get_cursor_position()
        .expect("cursor");
    assert_eq!(
        (cursor.x, cursor.y),
        (0, 4),
        "cursor parked on the row after the summary"
    );
}

#[tokio::test]
async fn a_failure_is_summarised_without_the_error_prefix_and_rewrapped() {
    let events = vec![
        Event::Code("7-crossover-clockwork".into()),
        Event::Failed("ERROR:  Key confirmation failed. Either you\ntyped the code wrong.".into()),
    ];
    let (terminal, state) = run_with_script(send_all(events, false), pending()).await;
    assert!(matches!(state.outcome, Some(Outcome::Failed(_))));
    let rows = screen(&terminal);
    assert_eq!(
        rows[1],
        "✗ Key confirmation failed. Either you typed the code wrong."
    );
    assert!(
        rows[2].starts_with("  stopped at peer after 0:0"),
        "{rows:#?}"
    );
}

#[tokio::test]
async fn a_closed_channel_ends_the_run_as_abandoned() {
    let events = vec![Event::Code("7-crossover-clockwork".into())];
    let (terminal, state) = run_with_script(send_all(events, true), pending()).await;
    assert_eq!(state.outcome, Some(Outcome::Abandoned));
    assert_eq!(
        screen(&terminal)[1],
        "✗ The transfer stopped without saying why."
    );
}

#[tokio::test]
async fn ctrl_c_ends_the_run_as_interrupted() {
    let events = vec![Event::Code("7-crossover-clockwork".into())];
    let (terminal, state) = run_with_script(send_all(events, false), after(250)).await;
    assert_eq!(state.outcome, Some(Outcome::Interrupted));
    assert_eq!(state.code.as_deref(), Some("7-crossover-clockwork"));
    assert_eq!(screen(&terminal)[1], "✗ Interrupted.");
}

// ---- Prompts borrowing the terminal ----

#[tokio::test]
async fn a_prompt_borrows_the_terminal_and_the_panel_resumes_after_it() {
    let script = |sender: UnboundedSender<Event>, suspender: Suspender| async move {
        sender
            .send(Event::Code("7-crossover-clockwork".into()))
            .expect("loop alive");
        tokio::time::sleep(Duration::from_millis(150)).await;
        let guard = tokio::time::timeout(Duration::from_secs(5), suspender.suspend())
            .await
            .expect("the loop answers a suspend request");
        // Events arriving while the prompt is up are not lost.
        sender
            .send(Event::KeyEstablished {
                verifier: "00".into(),
            })
            .expect("loop alive");
        tokio::time::sleep(Duration::from_millis(150)).await;
        drop(guard);
        tokio::time::sleep(Duration::from_millis(150)).await;
        for event in file_send_script().into_iter().skip(3) {
            sender.send(event).expect("loop alive");
        }
    };
    let (terminal, state) = run_with_script(script, pending()).await;
    assert!(matches!(state.outcome, Some(Outcome::Done { .. })));
    assert!(
        state.key_confirmed,
        "the event sent while suspended was folded in"
    );
    let rows = screen(&terminal);
    assert_eq!(rows[0], "$ wormhole-rs send report.pdf");
    assert_eq!(rows[1], "✓ Sent report.pdf · 2.0 KiB", "{rows:#?}");
}

#[tokio::test]
async fn a_suspend_after_the_tui_ended_does_not_hang() {
    let (sender, receiver) = mpsc::unbounded_channel::<Control>();
    drop(receiver);
    let suspender = Suspender::new(sender);
    tokio::time::timeout(Duration::from_secs(1), suspender.suspend())
        .await
        .expect("an inert guard, at once");
}

#[tokio::test]
async fn ctrl_c_during_a_prompt_summarises_on_a_fresh_line() {
    let script = |sender: UnboundedSender<Event>, suspender: Suspender| async move {
        sender
            .send(Event::Code("7-crossover-clockwork".into()))
            .expect("loop alive");
        let guard = suspender.suspend().await;
        // The user presses Ctrl-C while the question is unanswered; the guard is held until
        // the loop has drawn its summary.
        tokio::time::sleep(Duration::from_millis(600)).await;
        drop(guard);
        std::mem::forget(sender);
    };
    let (terminal, state) = run_with_script(script, after(300)).await;
    assert_eq!(state.outcome, Some(Outcome::Interrupted));
    let rows = screen(&terminal);
    assert_eq!(rows[1], "", "the prompt's line is left alone: {rows:#?}");
    assert_eq!(rows[2], "✗ Interrupted.", "{rows:#?}");
}
