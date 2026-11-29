//! The ratatui renderer: consumes [`Event`]s from `transfer` and draws a live panel in an
//! *inline* viewport (not the alternate screen), so whatever it leaves behind stays in the
//! terminal's scrollback like ordinary output. When the run ends the panel is replaced by a
//! two- to four-line summary and the cursor is parked under it.
//!
//! The pieces, each testable without a terminal:
//!
//! - [`state`]: [`TuiState`], the model folded from events (no I/O, no clock).
//! - [`view`]: [`LiveView`] and [`SummaryView`], ratatui widgets over the state, and which
//!   [`Screen`] (with its own height) the state calls for.
//! - [`meter`]: throughput smoothing, ETA, and size/duration formatting.
//! - `event_loop`: [`drive`], generic over the ratatui backend so tests run it against
//!   `TestBackend`, including suspending the panel while a prompt owns the terminal and
//!   resizing the inline viewport as the screen changes.
//! - `control`: [`spawn`] / [`TuiSession`] / [`Suspender`], how the CLI runs the TUI beside
//!   a transfer and borrows the terminal back for a question.
//! - this file: the decision whether to use the TUI at all, and terminal setup and restore.
//!
//! - `input`: the copy keys, click-to-copy, and the clipboard (OSC 52 plus a local command).
//! - [`widgets`]: the btop-style building blocks the view is drawn with (braille graph,
//!   gradient gauge, titled panels, stage line, colour-depth palette, path glyphs).
//!
//! Terminal hygiene: the TUI never enables raw mode or the alternate screen. On the sending
//! side (and `receive --allocate`) it clears stdin's canonical and echo modes so it can read
//! the copy keys, and turns on mouse reporting while the code waits for the peer; otherwise
//! the only state to restore is the hidden cursor and the cursor's row. Drop guards undo all
//! of it on every return path (including errors), and a panic hook does it on panic, which
//! matters because release builds abort on panic and run no destructors. [`restore_terminal`]
//! does the same for a caller about to `exit()`.

mod control;
mod event_loop;
mod input;
mod meter;
mod state;
mod view;
pub mod widgets;

use std::future::Future;
use std::io::{self, IsTerminal, Write};
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};

use ratatui::backend::CrosstermBackend;
use ratatui::{Terminal, TerminalOptions, Viewport};
use tokio::sync::mpsc::{self, UnboundedReceiver};

pub use control::{Control, SuspendGuard, Suspender, TuiSession, spawn};
pub use event_loop::{Channels, InlineBackend, drive, drive_with_console};
pub use input::{
    Console, MOUSE_OFF, MOUSE_ON, NoConsole, TermWriter, TtyConsole, UserInput, clipboard_command,
    find_on_path, osc52, restore_input, user_input,
};
pub use meter::{
    RATE_TIME_CONSTANT, RateMeter, STALL_GRACE, eta, format_bytes, format_clock, format_duration,
    format_rate, short_digest,
};
pub use state::{CopyTarget, HISTORY_STEP, Outcome, Progress, Step, TuiState};
pub use view::{
    COPIED_FLASH, LiveLayout, LiveView, MAX_WIDTH, MIN_OFFER_CARD, SIDE_BY_SIDE, Screen,
    SummaryView, live_height, live_layout, offer_card, offer_text, qr_lines, screen,
    summary_height, used_rows,
};
use widgets::{ColorDepth, Glyphs, Palette};

use super::Event;
use super::plain::escape_controls;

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
    /// `--qr` (on by default; `--no-qr` turns it off): draw the code as a QR beside the panel
    /// when the terminal is wide enough (sending only, and never in no-code mode, like Python).
    pub qr: bool,
    /// `-0`: the code is `0-`; the peer is told `wormhole receive -0`.
    pub zero_mode: bool,
    /// `receive --allocate`: we allocated the code, so the peer is told to `send --code` it.
    pub allocate: bool,
    /// How many colours to draw with. [`TuiOptions::new`] reads it from `NO_COLOR`,
    /// `COLORTERM` and `TERM` ([`ColorDepth::detect`]).
    pub depth: ColorDepth,
    /// The path symbols: `⚡`, or `↯` where the wide glyph is likely to break the line
    /// ([`Glyphs::detect`]).
    pub glyphs: Glyphs,
}

impl TuiOptions {
    /// Options for `role` with every flag off and the colour depth and glyphs the environment
    /// asks for.
    pub fn new(role: Role) -> Self {
        let depth = ColorDepth::detect();
        Self {
            role,
            verify: false,
            qr: false,
            zero_mode: false,
            allocate: false,
            depth,
            glyphs: Glyphs::detect(depth),
        }
    }

    /// The palette for these options' colour depth.
    pub fn palette(&self) -> Palette {
        Palette::new(self.depth)
    }

    /// Whether a QR code is drawn: `--qr` when sending with a real code (Python shows none for
    /// `-0` or on the receiving side).
    pub fn shows_qr(&self) -> bool {
        self.qr && self.role == Role::Send && !self.zero_mode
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
/// presses Ctrl-C, then leaves the summary in scrollback and returns how the run ended. For
/// standalone use (the demo); the CLI uses [`spawn`], which owns no signal handler and can
/// lend the terminal to prompts.
pub async fn run(events: UnboundedReceiver<Event>, opts: TuiOptions) -> io::Result<Outcome> {
    let (_control_sender, control) = mpsc::unbounded_channel();
    run_with(events, control, opts, ctrl_c()).await
}

/// [`run`] with the prompt-control channel and the interrupt signal supplied by the caller.
///
/// A received text message is printed to stdout after the panel is torn down, so it is plain,
/// copyable, complete text rather than something clipped to the panel. Its control characters
/// are escaped: stdout is a terminal here (the TUI only runs on one), and a hostile sender must
/// not be able to drive it with escape sequences.
pub async fn run_with(
    mut events: UnboundedReceiver<Event>,
    mut control: UnboundedReceiver<Control>,
    opts: TuiOptions,
    interrupt: impl Future<Output = ()>,
) -> io::Result<Outcome> {
    install_panic_hook();
    let mut state = TuiState::new(opts.clone(), std::time::Instant::now());
    let width = crossterm::terminal::size().map_or(MAX_WIDTH, |(width, _)| width);
    let mut session = Session::start(live_height(&state, width))?;
    let mut console = TtyConsole::open(opts.role == Role::Send || opts.allocate);
    let channels = Channels {
        events: &mut events,
        control: &mut control,
    };
    let driven = drive_with_console(
        &mut session.terminal,
        channels,
        &mut console,
        &mut state,
        interrupt,
    )
    .await;
    drop(console);
    session.clean = driven.is_ok();
    driven?;
    drop(session);

    if let Some(text) = state.received_text.as_deref() {
        let mut stdout = io::stdout().lock();
        let text = text.strip_suffix('\n').unwrap_or(text);
        writeln!(stdout, "{}", escape_controls(text))?;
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

// ---- Terminal setup and restore ----

/// Set while the TUI owns the terminal, so the (process-wide, installed-once) panic hook and
/// [`restore_terminal`] know whether there is anything to restore.
static TUI_ACTIVE: AtomicBool = AtomicBool::new(false);

/// The inline terminal plus the guarantee that it is restored however the run ends.
struct Session {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
    /// Set when [`drive`] finished and already parked the cursor under the summary.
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
        let _ = event_loop::park_cursor(&mut self.terminal, bottom);
    }
}

/// Turns mouse reporting off, puts stdin's modes back, and shows the cursor on a fresh line if
/// the TUI currently owns the terminal. For a caller about to `std::process::exit` (the CLI's
/// second Ctrl-C), which skips destructors; also run by the panic hook.
pub fn restore_terminal() {
    restore_input();
    if TUI_ACTIVE.swap(false, Ordering::SeqCst) {
        let mut stdout = io::stdout();
        let _ = crossterm::execute!(stdout, crossterm::cursor::Show);
        let _ = write!(stdout, "\r\n");
        let _ = stdout.flush();
    }
}

/// Chains a panic hook that restores the terminal before the panic message, when the TUI is
/// active. Installed once per process; earlier hooks still run.
fn install_panic_hook() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal();
            previous(info);
        }));
    });
}
