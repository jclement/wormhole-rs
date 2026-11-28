//! The ratatui renderer: consumes [`Event`]s from `transfer` and draws a live panel in an
//! *inline* viewport (not the alternate screen), so whatever it leaves behind stays in the
//! terminal's scrollback like ordinary output. When the run ends the panel is replaced by a
//! two- or three-line summary and the cursor is parked under it.
//!
//! The pieces, each testable without a terminal:
//!
//! - [`state`]: [`TuiState`], the model folded from events (no I/O, no clock).
//! - [`view`]: [`LiveView`] and [`SummaryView`], ratatui widgets over the state.
//! - [`meter`]: throughput smoothing, ETA, and size/duration formatting.
//! - this file: the decision whether to use the TUI at all, the event loop ([`drive`], generic
//!   over the ratatui backend so tests run it against `TestBackend`), and terminal setup and
//!   restore ([`run`]).
//!
//! Terminal hygiene: the TUI never enables raw mode or the alternate screen, so the only state
//! to restore is the hidden cursor and the cursor's row. A drop guard does that on every return
//! path (including errors), and a panic hook does it on panic, which matters because release
//! builds abort on panic and run no destructors. Ctrl-C is caught (tokio's signal handler) and
//! ends the run with [`Outcome::Interrupted`] after the summary is drawn.

mod meter;
mod state;
mod view;

use std::future::Future;
use std::io::{self, IsTerminal, Write};
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ratatui::backend::{Backend, CrosstermBackend};
use ratatui::{Terminal, TerminalOptions, Viewport};
use tokio::sync::mpsc::Receiver;

pub use meter::{
    RATE_TIME_CONSTANT, RateMeter, STALL_GRACE, eta, format_bytes, format_clock, format_duration,
    format_rate, short_digest,
};
pub use state::{Outcome, Progress, Step, TuiState};
pub use view::{LiveView, MIN_BOXED_WIDTH, SummaryView, live_height, qr_lines, used_rows};

use super::Event;
use super::theme::Theme;

/// How often the panel redraws without an event, for the spinner and the elapsed clock. Also
/// bounds how long a terminal resize goes unnoticed (ratatui re-measures on every draw).
const TICK: Duration = Duration::from_millis(100);

// ---- Options and the TUI-or-plain decision ----

/// Which side of the transfer this process is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// `wormhole send`: we show the code and the command the peer should type.
    Send,
    /// `wormhole receive`.
    Receive,
}

/// What the CLI knows before the first event that changes what the TUI draws.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiOptions {
    /// Which side we are.
    pub role: Role,
    /// `--verify`: show the verifier once the key is confirmed, and add `--verify` to the
    /// command the peer is told to run (as Python does).
    pub verify: bool,
    /// `--qr`: draw the code as a QR beside the panel when the terminal is wide enough.
    pub qr: bool,
    /// Colour on. [`TuiOptions::new`] sets it from `NO_COLOR`.
    pub color: bool,
}

impl TuiOptions {
    /// Options for `role` with `--verify` and `--qr` off and colour as `NO_COLOR` dictates.
    pub fn new(role: Role) -> Self {
        Self {
            role,
            verify: false,
            qr: false,
            color: Theme::from_env().color,
        }
    }
}

/// The facts [`decide_tui`] weighs, gathered by [`should_use_tui`] from the process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TuiEnvironment {
    /// stdout is a terminal (not a pipe or file).
    pub stdout_is_tty: bool,
    /// `--plain` was given.
    pub plain: bool,
    /// `--hide-progress` was given.
    pub hide_progress: bool,
    /// `CI` is set (to anything non-empty).
    pub ci: bool,
    /// The value of `TERM`, if set.
    pub term: Option<String>,
}

/// Whether to draw the TUI rather than plain lines, judged from the process environment:
/// stdout must be a terminal, `--plain` and `--hide-progress` must be off, `CI` unset, and
/// `TERM` not `dumb`. `NO_COLOR` does not disable the TUI; it only removes its colour.
pub fn should_use_tui(plain: bool, hide_progress: bool) -> bool {
    decide_tui(&TuiEnvironment {
        stdout_is_tty: io::stdout().is_terminal(),
        plain,
        hide_progress,
        ci: std::env::var_os("CI").is_some_and(|value| !value.is_empty()),
        term: std::env::var("TERM").ok(),
    })
}

/// The pure half of [`should_use_tui`]: the decision from already-gathered facts.
pub fn decide_tui(env: &TuiEnvironment) -> bool {
    env.stdout_is_tty
        && !env.plain
        && !env.hide_progress
        && !env.ci
        && env.term.as_deref() != Some("dumb")
}

// ---- Running against the real terminal ----

/// Draws the TUI on stdout until the transfer finishes, fails, the channel closes, or the user
/// presses Ctrl-C, then leaves the summary in scrollback and returns how the run ended.
///
/// A received text message is printed to stdout after the panel is torn down, so it is plain,
/// copyable, complete text rather than something clipped to the panel. On
/// [`Outcome::Interrupted`] the caller should abandon the transfer and exit 130.
pub async fn run(mut events: Receiver<Event>, opts: TuiOptions) -> io::Result<Outcome> {
    install_panic_hook();
    let theme = Theme::new(opts.color);
    let mut state = TuiState::new(opts.clone(), Instant::now());
    let mut session = Session::start(live_height(opts.qr))?;
    drive(
        &mut session.terminal,
        &mut events,
        &mut state,
        &theme,
        ctrl_c(),
    )
    .await?;
    session.close_cleanly();
    drop(session);

    if let Some(text) = state.received_text.as_deref() {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{}", text.strip_suffix('\n').unwrap_or(text))?;
        stdout.flush()?;
    }
    state
        .outcome
        .ok_or_else(|| io::Error::other("TUI loop ended without an outcome"))
}

/// Resolves on the first Ctrl-C. If the handler cannot be installed it never resolves: losing
/// Ctrl-C handling is better than reporting an interrupt that did not happen.
async fn ctrl_c() {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// The event loop: redraw the live panel on every event batch and every [`TICK`], until the
/// state has an outcome, then draw the summary and park the cursor under it. Generic over the
/// backend so tests drive it against `TestBackend`; `interrupt` stands in for Ctrl-C.
pub async fn drive<B>(
    terminal: &mut Terminal<B>,
    events: &mut Receiver<Event>,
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
            event = events.recv() => match event {
                Some(event) => {
                    state.apply(event, Instant::now());
                    // Fold any backlog before redrawing: one frame per batch, not per event.
                    while let Ok(event) = events.try_recv() {
                        state.apply(event, Instant::now());
                    }
                }
                None => state.finish(Outcome::Abandoned, Instant::now()),
            },
            _ = ticker.tick() => {}
            () = &mut interrupt => state.finish(Outcome::Interrupted, Instant::now()),
        }
    }
    draw_summary(terminal, state, theme, Instant::now())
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
fn park_cursor<B: Backend>(terminal: &mut Terminal<B>, row: u16) -> Result<(), B::Error> {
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

// ---- Terminal setup and restore ----

/// Set while the TUI owns the terminal, so the (process-wide, installed-once) panic hook knows
/// whether there is anything to restore.
static TUI_ACTIVE: AtomicBool = AtomicBool::new(false);

/// The inline terminal plus the guarantee that it is restored however the run ends.
struct Session {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
    clean: bool,
}

impl Session {
    fn start(height: u16) -> io::Result<Self> {
        let backend = CrosstermBackend::new(io::stdout());
        let options = TerminalOptions {
            viewport: Viewport::Inline(height),
        };
        let terminal = Terminal::with_options(backend, options)?;
        TUI_ACTIVE.store(true, Ordering::SeqCst);
        Ok(Self {
            terminal,
            clean: false,
        })
    }

    /// Records that [`drive`] finished and already parked the cursor under the summary.
    fn close_cleanly(&mut self) {
        self.clean = true;
    }
}

impl Drop for Session {
    /// On an early return (an I/O error mid-run) move below the panel and show the cursor so the
    /// shell is usable; after a clean finish the cursor is already where it belongs. Errors are
    /// ignored: there is no better terminal to report them on.
    fn drop(&mut self) {
        TUI_ACTIVE.store(false, Ordering::SeqCst);
        if self.clean {
            return;
        }
        let bottom = self.terminal.get_frame().area().bottom();
        let _ = park_cursor(&mut self.terminal, bottom);
    }
}

/// Chains a panic hook that shows the cursor and starts a fresh line before the panic message,
/// when the TUI is active. Installed once per process; earlier hooks still run.
fn install_panic_hook() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if TUI_ACTIVE.swap(false, Ordering::SeqCst) {
                let mut stdout = io::stdout();
                let _ = crossterm::execute!(stdout, crossterm::cursor::Show);
                let _ = write!(stdout, "\r\n");
                let _ = stdout.flush();
            }
            previous(info);
        }));
    });
}
