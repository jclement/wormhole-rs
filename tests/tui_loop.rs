//! The TUI event loop end to end against ratatui's `TestBackend` with an inline viewport, as the
//! real terminal uses: earlier terminal output must survive above the panel, the summary must
//! replace the panel, the cursor must end up visible directly under the summary, every way a
//! run can end (done, failed, channel closed, Ctrl-C) must produce its summary, and a prompt
//! must be able to borrow the terminal and give it back.

use std::future::{Future, pending};
use std::time::{Duration, Instant};

use ratatui::backend::{Backend, ClearType, TestBackend};
use ratatui::{Terminal, TerminalOptions, Viewport};
use tokio::sync::mpsc::{self, UnboundedSender};
use wormhole::ui::tui::widgets::{ColorDepth, Glyphs};
use wormhole::ui::tui::{
    Control, InlineBackend, Outcome, Role, Suspender, TuiOptions, TuiState, drive,
};
use wormhole::ui::{Direction, Event, OfferKind};

const WIDTH: u16 = 60;
const SCREEN_ROWS: u16 = 24;
/// The viewport's height before the loop's first frame resizes it to the screen's own.
const INITIAL_ROWS: u16 = 4;

fn inline_terminal() -> Terminal<TestBackend> {
    let mut backend = TestBackend::with_lines(["$ wormhole-rs send report.pdf"]);
    backend.resize(WIDTH, SCREEN_ROWS);
    backend.set_cursor_position((0, 1)).expect("test backend");
    let options = TerminalOptions {
        viewport: Viewport::Inline(INITIAL_ROWS),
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
        depth: ColorDepth::Mono,
        glyphs: Glyphs::WIDE,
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
    let driving = drive(
        &mut terminal,
        &mut events,
        &mut control,
        &mut state,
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
    assert!(rows[1].starts_with("╭─┐ ✓ sent ┌"), "{rows:#?}");
    assert_eq!(
        rows[2],
        format!("│ report.pdf · 2.0 KiB{}│", " ".repeat(37))
    );
    assert!(
        rows[3].contains("direct 10.0.0.2:4567 · sha256 abababab…abababab ✓"),
        "the card shows the transit address and the digest: {rows:#?}"
    );
    assert!(rows[4].starts_with('╰'), "{rows:#?}");
    assert!(
        rows[5..].iter().all(String::is_empty),
        "the taller screens before it left nothing behind: {rows:#?}"
    );
    let cursor = terminal
        .backend_mut()
        .get_cursor_position()
        .expect("cursor");
    assert_eq!(
        (cursor.x, cursor.y),
        (0, 5),
        "cursor parked on the row after the card"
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
    assert!(rows[1].starts_with("╭─┐ ✗ failed ┌"), "{rows:#?}");
    assert!(
        rows[2].starts_with("│ Key confirmation failed. Either you typed the code "),
        "rejoined and rewrapped for the width: {rows:#?}"
    );
    assert!(rows[3].starts_with("│ wrong. "), "{rows:#?}");
    assert!(rows[5].contains("✓ mailbox ─ ✗ peer"), "{rows:#?}");
}

#[tokio::test]
async fn a_closed_channel_ends_the_run_as_abandoned() {
    let events = vec![Event::Code("7-crossover-clockwork".into())];
    let (terminal, state) = run_with_script(send_all(events, true), pending()).await;
    assert_eq!(state.outcome, Some(Outcome::Abandoned));
    let rows = screen(&terminal);
    assert!(rows[1].starts_with("╭─┐ ✗ stopped ┌"), "{rows:#?}");
    assert!(
        rows[2].starts_with("│ The transfer stopped without saying why."),
        "{rows:#?}"
    );
}

#[tokio::test]
async fn ctrl_c_ends_the_run_as_interrupted() {
    let events = vec![Event::Code("7-crossover-clockwork".into())];
    let (terminal, state) = run_with_script(send_all(events, false), after(250)).await;
    assert_eq!(state.outcome, Some(Outcome::Interrupted));
    assert_eq!(state.code.as_deref(), Some("7-crossover-clockwork"));
    let rows = screen(&terminal);
    assert!(rows[1].starts_with("╭─┐ ✗ interrupted ┌"), "{rows:#?}");
    assert!(rows[2].starts_with("│ Interrupted."), "{rows:#?}");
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
    assert!(rows[1].starts_with("╭─┐ ✓ sent ┌"), "{rows:#?}");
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
    assert!(rows[2].starts_with("╭─┐ ✗ interrupted ┌"), "{rows:#?}");
}

// ---- The viewport follows the screen's height ----

#[tokio::test]
async fn shrinking_from_the_waiting_screen_leaves_no_stale_rows() {
    // Waiting (eleven rows), then the transfer screen (nine), then Ctrl-C mid-transfer: the
    // interrupted card (five) must be all that is left under the earlier output.
    let script = |sender: UnboundedSender<Event>, _suspender: Suspender| async move {
        let events = file_send_script();
        sender.send(events[1].clone()).expect("loop alive");
        tokio::time::sleep(Duration::from_millis(250)).await;
        for event in events.into_iter().skip(2).take(4) {
            sender.send(event).expect("loop alive");
        }
        std::mem::forget(sender);
    };
    let (terminal, state) = run_with_script(script, after(600)).await;
    assert_eq!(state.outcome, Some(Outcome::Interrupted));
    let rows = screen(&terminal);
    assert_eq!(rows[0], "$ wormhole-rs send report.pdf");
    assert!(rows[1].starts_with("╭─┐ ✗ interrupted ┌"), "{rows:#?}");
    assert!(rows[5].starts_with('╰'), "{rows:#?}");
    assert!(rows[5].contains("stopped at 50%"), "{rows:#?}");
    assert!(rows[6..].iter().all(String::is_empty), "{rows:#?}");
}

#[tokio::test]
async fn growing_at_the_bottom_of_the_screen_scrolls_without_leaving_copies() {
    // The panel starts on the last rows of the screen, so every taller screen has to scroll
    // the terminal up to fit. Nothing of an earlier screen may be left above the card.
    let mut backend = TestBackend::with_lines(["$ earlier output"]);
    backend.resize(WIDTH, SCREEN_ROWS);
    backend
        .set_cursor_position((0, SCREEN_ROWS - 2))
        .expect("test backend");
    let options = TerminalOptions {
        viewport: Viewport::Inline(INITIAL_ROWS),
    };
    let mut terminal = Terminal::with_options(backend, options).expect("test backend");
    let (sender, mut events) = mpsc::unbounded_channel();
    let (_control_sender, mut control) = mpsc::unbounded_channel::<Control>();
    let mut state = TuiState::new(opts(), Instant::now());
    let script = async move {
        for event in file_send_script() {
            sender.send(event).expect("loop alive");
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        std::mem::forget(sender);
    };
    let driving = drive(
        &mut terminal,
        &mut events,
        &mut control,
        &mut state,
        pending(),
    );
    let (driven, ()) = tokio::join!(driving, script);
    driven.expect("drive against TestBackend");
    let rows = screen(&terminal);
    let tops = rows.iter().filter(|row| row.starts_with('╭')).count();
    assert_eq!(tops, 1, "one panel top, the card's: {rows:#?}");
    assert!(
        !rows
            .iter()
            .any(|row| row.contains("other computer") || row.contains("mailbox ──")),
        "no leftovers of the waiting or status screens: {rows:#?}"
    );
    let card = rows
        .iter()
        .position(|row| row.starts_with("╭─┐ ✓ sent"))
        .expect("card");
    // The card's height depends on timing (a speed line only once the transfer took 100 ms);
    // what matters is that nothing follows its bottom border.
    let bottom = card
        + rows[card..]
            .iter()
            .position(|row| row.starts_with('╰'))
            .expect("the card's bottom border");
    assert!(rows[bottom + 1..].iter().all(String::is_empty), "{rows:#?}");
}

// ---- Terminal resizes never clear the whole screen ----

/// A test backend the test and the loop share, so the test can resize the "terminal" while the
/// loop runs, and which records every clear it is asked for.
#[derive(Clone)]
struct SharedBackend {
    screen: std::sync::Arc<std::sync::Mutex<TestBackend>>,
    clears: std::sync::Arc<std::sync::Mutex<Vec<ClearType>>>,
}

impl SharedBackend {
    fn with<T>(&self, f: impl FnOnce(&mut TestBackend) -> T) -> T {
        f(&mut self.screen.lock().expect("screen lock"))
    }
}

impl Backend for SharedBackend {
    type Error = <TestBackend as Backend>::Error;

    fn draw<'a, I>(&mut self, content: I) -> Result<(), Self::Error>
    where
        I: Iterator<Item = (u16, u16, &'a ratatui::buffer::Cell)>,
    {
        self.with(|b| b.draw(content))
    }
    fn append_lines(&mut self, n: u16) -> Result<(), Self::Error> {
        self.with(|b| b.append_lines(n))
    }
    fn hide_cursor(&mut self) -> Result<(), Self::Error> {
        self.with(TestBackend::hide_cursor)
    }
    fn show_cursor(&mut self) -> Result<(), Self::Error> {
        self.with(TestBackend::show_cursor)
    }
    fn get_cursor_position(&mut self) -> Result<ratatui::layout::Position, Self::Error> {
        self.with(TestBackend::get_cursor_position)
    }
    fn set_cursor_position<P: Into<ratatui::layout::Position>>(
        &mut self,
        position: P,
    ) -> Result<(), Self::Error> {
        let position = position.into();
        self.with(|b| b.set_cursor_position(position))
    }
    fn clear(&mut self) -> Result<(), Self::Error> {
        self.clears.lock().expect("clears").push(ClearType::All);
        self.with(Backend::clear)
    }
    fn clear_region(&mut self, clear_type: ClearType) -> Result<(), Self::Error> {
        self.clears.lock().expect("clears").push(clear_type);
        self.with(|b| b.clear_region(clear_type))
    }
    fn size(&self) -> Result<ratatui::layout::Size, Self::Error> {
        self.screen.lock().expect("screen lock").size()
    }
    fn window_size(&mut self) -> Result<ratatui::backend::WindowSize, Self::Error> {
        self.with(TestBackend::window_size)
    }
    fn flush(&mut self) -> Result<(), Self::Error> {
        self.with(Backend::flush)
    }
}

impl InlineBackend for SharedBackend {
    fn reopen(&self) -> Self {
        self.clone()
    }
}

#[tokio::test]
async fn narrowing_the_terminal_mid_transfer_never_clears_the_whole_screen() {
    // tmux (`scroll-on-clear`) copies the screen into history on a whole-screen clear, so every
    // frame before a resize would pile up in scrollback. Both transfer layouts are nine rows,
    // so only the width changes here.
    let mut screen = TestBackend::with_lines(["$ wormhole-rs send report.pdf"]);
    screen.resize(100, SCREEN_ROWS);
    screen.set_cursor_position((0, 1)).expect("test backend");
    let backend = SharedBackend {
        screen: std::sync::Arc::new(std::sync::Mutex::new(screen)),
        clears: std::sync::Arc::default(),
    };
    let options = TerminalOptions {
        viewport: Viewport::Inline(INITIAL_ROWS),
    };
    let mut terminal = Terminal::with_options(backend.clone(), options).expect("test backend");
    let (sender, mut events) = mpsc::unbounded_channel();
    let (_control_sender, mut control) = mpsc::unbounded_channel::<Control>();
    let mut state = TuiState::new(opts(), Instant::now());
    let resizer = backend.clone();
    let script = async move {
        let events = file_send_script();
        for event in events.iter().take(6).cloned() {
            sender.send(event).expect("loop alive");
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        resizer.with(|screen| screen.resize(70, SCREEN_ROWS));
        tokio::time::sleep(Duration::from_millis(300)).await;
        resizer.with(|screen| screen.resize(100, SCREEN_ROWS));
        tokio::time::sleep(Duration::from_millis(300)).await;
        for event in events.into_iter().skip(6) {
            sender.send(event).expect("loop alive");
        }
        std::mem::forget(sender);
    };
    let driving = drive(
        &mut terminal,
        &mut events,
        &mut control,
        &mut state,
        pending(),
    );
    let (driven, ()) = tokio::join!(driving, script);
    driven.expect("drive against the shared backend");
    let clears = backend.clears.lock().expect("clears").clone();
    assert!(
        clears.iter().all(|clear| *clear == ClearType::CurrentLine),
        "only line clears, never a whole-screen one: {clears:?}"
    );
    let rows = backend.with(|screen| {
        let buf = screen.buffer();
        buf.content
            .chunks(usize::from(buf.area.width))
            .map(|cells| {
                cells
                    .iter()
                    .map(|c| c.symbol())
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect::<Vec<_>>()
    });
    // `TestBackend::resize` reshapes its buffer by index (a real terminal does not), so cells
    // of the old frame can land on row 0's tail; the earlier output itself must survive.
    assert!(
        rows[0].starts_with("$ wormhole-rs send report.pdf"),
        "{rows:#?}"
    );
    assert!(rows[1].starts_with("╭─┐ ✓ sent ┌"), "{rows:#?}");
}
