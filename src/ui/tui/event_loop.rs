//! The TUI's event loop: fold events into the state and redraw, lend the terminal to a prompt
//! when asked, and draw the summary at the end. Generic over the ratatui backend so the tests
//! drive it against `TestBackend` exactly as the CLI drives it against the real terminal.
//!
//! Lending the terminal (a [`Control::Suspend`]): the panel is cleared, the cursor is shown at
//! the panel's top row, and the requester is told to go ahead. The prompt then writes and reads
//! there as ordinary line-mode terminal I/O (the existing line editor, tab completion and all).
//! When it is done the panel is re-anchored at wherever the cursor ended up (below the answered
//! question) and drawing resumes, so the question and its answer stay in scrollback above the
//! panel, as they would in the plain renderer.
//!
//! Height: each screen has its own ([`live_height`]), and before every frame the loop resizes
//! the inline viewport to it. ratatui fixes an inline viewport's height when the terminal is
//! built, so a resize clears the old viewport, puts the cursor on its top row and builds a new
//! terminal there ([`InlineBackend::reopen`] supplies the fresh backend). Clearing first is
//! what keeps a shrink from leaving stale rows behind and a grow (which scrolls the screen)
//! from pushing a half-drawn copy of the old screen into scrollback.
//!
//! Input (see `input`): after every wake-up the loop drains the console's pending keys and
//! clicks, copies what they ask for, and keeps mouse capture on exactly while the code waits
//! for the peer. Capture is turned off before a prompt borrows the terminal and on every way
//! out of the loop, errors included.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::{Duration, Instant};

use ratatui::backend::{Backend, CrosstermBackend, TestBackend};
use ratatui::layout::Rect;
use ratatui::{Terminal, TerminalOptions, Viewport};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::oneshot;

use super::control::Control;
use super::input::{Console, NoConsole, UserInput};
use super::state::{CopyTarget, Outcome, TuiState};
use super::view::{LiveView, SummaryView, live_height, live_layout, summary_height, used_rows};
use crate::ui::Event;

/// How often the panel redraws without an event, for the spinner and the elapsed clock. Also
/// bounds how long a terminal resize goes unnoticed (ratatui re-measures on every draw).
const TICK: Duration = Duration::from_millis(100);

/// A backend the loop can build a fresh terminal on, for resizing the inline viewport.
pub trait InlineBackend: Backend + Sized {
    /// A backend writing to the same place, with the same cursor position: a new handle on
    /// stdout for the real terminal, a copy of the screen for the test backend.
    fn reopen(&self) -> Self;
}

impl InlineBackend for CrosstermBackend<io::Stdout> {
    fn reopen(&self) -> Self {
        CrosstermBackend::new(io::stdout())
    }
}

impl InlineBackend for TestBackend {
    fn reopen(&self) -> Self {
        self.clone()
    }
}

/// Redraws the live screen on every event batch and every [`TICK`] until the state has an
/// outcome, then draws the card and parks the cursor under it. `control` lends the terminal to
/// prompts; `interrupt` resolving (Ctrl-C) ends the run as [`Outcome::Interrupted`]. No
/// keyboard or mouse input: see [`drive_with_console`].
pub async fn drive<B>(
    terminal: &mut Terminal<B>,
    events: &mut UnboundedReceiver<Event>,
    control: &mut UnboundedReceiver<Control>,
    state: &mut TuiState,
    interrupt: impl Future<Output = ()>,
) -> io::Result<()>
where
    B: InlineBackend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let mut console = NoConsole;
    let channels = Channels { events, control };
    drive_with_console(terminal, channels, &mut console, state, interrupt).await
}

/// The two channels into the loop: transfer events, and requests to lend the terminal.
pub struct Channels<'a> {
    /// Events from the transfer.
    pub events: &'a mut UnboundedReceiver<Event>,
    /// Prompt requests.
    pub control: &'a mut UnboundedReceiver<Control>,
}

/// [`drive`] with the copy keys and clicks read from `console`. Mouse capture is off again
/// when this returns, however it returns.
pub async fn drive_with_console<B>(
    terminal: &mut Terminal<B>,
    channels: Channels<'_>,
    console: &mut impl Console,
    state: &mut TuiState,
    interrupt: impl Future<Output = ()>,
) -> io::Result<()>
where
    B: InlineBackend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    state.keys = console.keys();
    let result = run_loop(terminal, channels, console, state, interrupt).await;
    let released = console.set_mouse(false);
    state.mouse = false;
    result?;
    released?;
    draw_summary(terminal, state, Instant::now())
}

async fn run_loop<B>(
    terminal: &mut Terminal<B>,
    channels: Channels<'_>,
    console: &mut impl Console,
    state: &mut TuiState,
    interrupt: impl Future<Output = ()>,
) -> io::Result<()>
where
    B: InlineBackend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let Channels { events, control } = channels;
    tokio::pin!(interrupt);
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while !state.is_finished() {
        sync_mouse(console, state)?;
        let now = Instant::now();
        state.tick(now);
        draw_live(terminal, state, now)?;
        tokio::select! {
            event = events.recv() => fold(event, events, state),
            Some(Control::Suspend { ready, resume }) = control.recv() => {
                console.pause()?;
                state.mouse = false;
                lend_terminal(terminal, events, state, ready, resume, interrupt.as_mut()).await?;
                console.resume()?;
            }
            _ = ticker.tick() => {}
            () = &mut interrupt => state.finish(Outcome::Interrupted, Instant::now()),
        }
        if !state.is_finished() {
            let viewport = terminal.get_frame().area();
            handle_input(console, state, viewport, Instant::now());
        }
    }
    Ok(())
}

/// Mouse capture on exactly while the panel offers copying (the code waiting for the peer).
fn sync_mouse(console: &mut impl Console, state: &mut TuiState) -> io::Result<()> {
    let want = state.offers_copy();
    if want != state.mouse {
        console.set_mouse(want)?;
        state.mouse = want;
    }
    Ok(())
}

/// Acts on pending keys and clicks: `c` copies the code, `y` the command, a click on either
/// copies it (clicks are only reported while capture is on). A failure to read input or to
/// copy is ignored: the clipboard is a convenience, not worth ending the panel over.
fn handle_input(console: &mut impl Console, state: &mut TuiState, viewport: Rect, now: Instant) {
    let Ok(inputs) = console.poll() else { return };
    for input in inputs {
        let target = match input {
            UserInput::Key('c' | 'C') => Some(CopyTarget::Code),
            UserInput::Key('y' | 'Y') => Some(CopyTarget::Command),
            UserInput::Key(_) => None,
            UserInput::Click { column, row } if state.mouse => {
                live_layout(state, viewport).hit(column, row)
            }
            UserInput::Click { .. } => None,
        };
        let Some((target, text)) = target.and_then(|t| Some((t, state.copy_text(t)?))) else {
            continue;
        };
        if console.copy(&text).is_ok() {
            state.copied = Some((target, now));
        }
    }
}

/// Applies a received event plus any backlog (one frame per batch, not per event); a closed
/// channel means the producer went away without saying how it ended.
fn fold(event: Option<Event>, events: &mut UnboundedReceiver<Event>, state: &mut TuiState) {
    let Some(event) = event else {
        state.finish(Outcome::Abandoned, Instant::now());
        return;
    };
    state.apply(event, Instant::now());
    while let Ok(event) = events.try_recv() {
        state.apply(event, Instant::now());
    }
}

/// Clears the panel, hands the terminal to the requester, keeps folding events while it is
/// away, and re-anchors the panel below wherever it left the cursor. An interrupt while lent
/// ends the run; the cursor is then moved to a fresh line first, because the half-answered
/// prompt is still on the current one.
async fn lend_terminal<B>(
    terminal: &mut Terminal<B>,
    events: &mut UnboundedReceiver<Event>,
    state: &mut TuiState,
    ready: oneshot::Sender<()>,
    mut resume: oneshot::Receiver<()>,
    mut interrupt: Pin<&mut impl Future<Output = ()>>,
) -> io::Result<()>
where
    B: InlineBackend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let area = terminal.get_frame().area();
    let top = area.y;
    clear_rows(terminal, area)?;
    terminal
        .set_cursor_position((0, top))
        .map_err(io::Error::other)?;
    terminal.show_cursor().map_err(io::Error::other)?;
    terminal.backend_mut().flush().map_err(io::Error::other)?;
    // The requester may have given up already (cancelled); then there is nobody to wait for.
    if ready.send(()).is_err() {
        return reanchor(terminal, false);
    }
    let interrupted = loop {
        tokio::select! {
            // Sent, or the guard dropped: either way the prompt is done with the terminal.
            _ = &mut resume => break false,
            event = events.recv() => {
                fold(event, events, state);
                if state.is_finished() {
                    break true;
                }
            }
            () = &mut interrupt => {
                state.finish(Outcome::Interrupted, Instant::now());
                break true;
            }
        }
    };
    reanchor(terminal, interrupted)
}

/// Starts a fresh inline viewport at the cursor's row (after `new_line`, if the cursor is
/// mid-line), clearing it, so drawing resumes below whatever the prompt printed. A new terminal
/// rather than ratatui's `resize`: that clears the whole screen when the width shrank while the
/// prompt was up (see [`clear_rows`]).
fn reanchor<B>(terminal: &mut Terminal<B>, new_line: bool) -> io::Result<()>
where
    B: InlineBackend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let backend = terminal.backend_mut();
    if new_line {
        let cursor = backend.get_cursor_position().map_err(io::Error::other)?;
        backend
            .set_cursor_position((0, cursor.y))
            .map_err(io::Error::other)?;
        backend.append_lines(1).map_err(io::Error::other)?;
    }
    backend.flush().map_err(io::Error::other)?;
    let rows = terminal.get_frame().area().height;
    rebuild(terminal, rows)?;
    let area = terminal.get_frame().area();
    clear_rows(terminal, area)
}

fn draw_live<B>(terminal: &mut Terminal<B>, state: &TuiState, now: Instant) -> io::Result<()>
where
    B: InlineBackend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let width = terminal.size().map_err(io::Error::other)?.width;
    fit_viewport(terminal, live_height(state, width))?;
    terminal
        .draw(|frame| frame.render_widget(LiveView { state, now }, frame.area()))
        .map_err(io::Error::other)?;
    Ok(())
}

/// Makes the inline viewport `rows` tall (or the whole screen, if that is less) and as wide as
/// the screen. A no-op when it already is; otherwise the old viewport is cleared and a new
/// terminal is built on its top row, which scrolls the screen first if the new height does not
/// fit below.
///
/// Width changes come through here too, before ratatui's own autoresize sees them: on a
/// horizontal shrink that clears the whole screen (and moves the viewport to the top), which
/// tmux copies into history (see [`clear_rows`]).
pub fn fit_viewport<B>(terminal: &mut Terminal<B>, rows: u16) -> io::Result<()>
where
    B: InlineBackend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let screen = terminal.size().map_err(io::Error::other)?;
    let current = terminal.get_frame().area();
    let rows = rows.min(screen.height).max(1);
    if current.height == rows && current.width == screen.width {
        return Ok(());
    }
    // From the old top to the screen's bottom, not just the old viewport: a narrower terminal
    // may have rewrapped the old frame's rows onto the rows below it.
    let top = current.y.min(screen.height.saturating_sub(1));
    clear_rows(
        terminal,
        Rect::new(0, top, screen.width, screen.height - top),
    )?;
    terminal
        .set_cursor_position((0, top))
        .map_err(io::Error::other)?;
    terminal.backend_mut().flush().map_err(io::Error::other)?;
    rebuild(terminal, rows)
}

/// Replaces `terminal` with a new one whose inline viewport, `rows` tall, starts at the
/// cursor's row.
fn rebuild<B>(terminal: &mut Terminal<B>, rows: u16) -> io::Result<()>
where
    B: InlineBackend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let backend = terminal.backend().reopen();
    let options = TerminalOptions {
        viewport: Viewport::Inline(rows),
    };
    *terminal = Terminal::with_options(backend, options).map_err(io::Error::other)?;
    Ok(())
}

/// Blanks the rows of `area` one line at a time. ratatui's own `clear` erases from the
/// viewport's top to the end of the screen, which with the viewport on the screen's first row is
/// a whole-screen clear, and tmux (`scroll-on-clear`, on by default) then copies the screen into
/// its history: every screen the TUI showed would pile up in scrollback.
fn clear_rows<B>(terminal: &mut Terminal<B>, area: Rect) -> io::Result<()>
where
    B: Backend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let backend = terminal.backend_mut();
    for row in area.top()..area.bottom() {
        backend
            .set_cursor_position((0, row))
            .map_err(io::Error::other)?;
        backend
            .clear_region(ratatui::backend::ClearType::CurrentLine)
            .map_err(io::Error::other)?;
    }
    Ok(())
}

/// Replaces the live screen with the card, then puts the cursor on the row after the card's
/// last line and shows it, so the shell prompt (or the received text) follows directly.
fn draw_summary<B>(terminal: &mut Terminal<B>, state: &TuiState, now: Instant) -> io::Result<()>
where
    B: InlineBackend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let width = terminal.size().map_err(io::Error::other)?.width;
    fit_viewport(terminal, summary_height(state, width))?;
    let mut below = 0;
    terminal
        .draw(|frame| {
            let area = frame.area();
            frame.render_widget(SummaryView { state, now }, area);
            below = area.y + used_rows(frame.buffer_mut(), area);
        })
        .map_err(io::Error::other)?;
    park_cursor(terminal, below).map_err(io::Error::other)
}

/// Moves the cursor to the start of `row` and shows it. If `row` is past the bottom of the
/// screen (the summary filled the viewport on its last rows), scroll one line instead.
pub(super) fn park_cursor<B: Backend>(
    terminal: &mut Terminal<B>,
    row: u16,
) -> Result<(), B::Error> {
    let height = terminal.size()?.height;
    if row < height {
        terminal.set_cursor_position((0, row))?;
    } else {
        terminal.set_cursor_position((0, height.saturating_sub(1)))?;
        terminal.backend_mut().append_lines(1)?;
    }
    terminal.show_cursor()?;
    terminal.backend_mut().flush()
}
