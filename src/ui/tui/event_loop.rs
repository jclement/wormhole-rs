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

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::{Duration, Instant};

use ratatui::Terminal;
use ratatui::backend::Backend;
use ratatui::layout::Rect;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::oneshot;

use super::control::Control;
use super::state::{Outcome, TuiState};
use super::view::{LiveView, SummaryView, used_rows};
use crate::ui::Event;
use crate::ui::theme::Theme;

/// How often the panel redraws without an event, for the spinner and the elapsed clock. Also
/// bounds how long a terminal resize goes unnoticed (ratatui re-measures on every draw).
const TICK: Duration = Duration::from_millis(100);

/// Redraws the live panel on every event batch and every [`TICK`] until the state has an
/// outcome, then draws the summary and parks the cursor under it. `control` lends the terminal
/// to prompts; `interrupt` resolving (Ctrl-C) ends the run as [`Outcome::Interrupted`].
pub async fn drive<B>(
    terminal: &mut Terminal<B>,
    events: &mut UnboundedReceiver<Event>,
    control: &mut UnboundedReceiver<Control>,
    state: &mut TuiState,
    theme: &Theme,
    interrupt: impl Future<Output = ()>,
) -> io::Result<()>
where
    B: Backend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    tokio::pin!(interrupt);
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while !state.is_finished() {
        draw_live(terminal, state, theme, Instant::now())?;
        tokio::select! {
            event = events.recv() => fold(event, events, state),
            Some(Control::Suspend { ready, resume }) = control.recv() => {
                lend_terminal(terminal, events, state, ready, resume, interrupt.as_mut()).await?;
            }
            _ = ticker.tick() => {}
            () = &mut interrupt => state.finish(Outcome::Interrupted, Instant::now()),
        }
    }
    draw_summary(terminal, state, theme, Instant::now())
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
    B: Backend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let top = terminal.get_frame().area().y;
    terminal.clear().map_err(io::Error::other)?;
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
/// mid-line), clearing it, so drawing resumes below whatever the prompt printed.
fn reanchor<B>(terminal: &mut Terminal<B>, new_line: bool) -> io::Result<()>
where
    B: Backend,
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
    let size = terminal.size().map_err(io::Error::other)?;
    // For an inline viewport, resize re-reads the cursor and anchors the panel there.
    terminal
        .resize(Rect::new(0, 0, size.width, size.height))
        .map_err(io::Error::other)
}

fn draw_live<B>(
    terminal: &mut Terminal<B>,
    state: &TuiState,
    theme: &Theme,
    now: Instant,
) -> io::Result<()>
where
    B: Backend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    terminal
        .draw(|frame| frame.render_widget(LiveView { state, theme, now }, frame.area()))
        .map_err(io::Error::other)?;
    Ok(())
}

/// Replaces the panel with the summary, then puts the cursor on the row after the summary's
/// last line and shows it, so the shell prompt (or the received text) follows directly.
fn draw_summary<B>(
    terminal: &mut Terminal<B>,
    state: &TuiState,
    theme: &Theme,
    now: Instant,
) -> io::Result<()>
where
    B: Backend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let mut below = 0;
    terminal
        .draw(|frame| {
            let area = frame.area();
            frame.render_widget(SummaryView { state, theme, now }, area);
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
