//! The TUI's input side: the copy keys (`c` code, `y` command), a click on the code badge or
//! the command line while the code waits for the peer, and putting the text on the clipboard.
//!
//! Why "cbreak" and not raw mode: the panel must see single key presses and mouse reports as
//! they happen, which needs canonical mode and echo off. Raw mode would also turn off signal
//! keys (Ctrl-C would stop being SIGINT, and the CLI's one cancellation handler would never
//! hear it) and output processing (every `\n` ratatui and the prompts write would lose its
//! carriage return). So only `ICANON` and `ECHO` are cleared, on stdin, and only on unix;
//! elsewhere the panel simply has no keys. The original settings are kept in a process-wide
//! slot so the panic hook and [`restore_input`] can put them back from anywhere.
//!
//! Why OSC 52 plus a local command: OSC 52 (`ESC ] 52 ; c ; <base64> BEL`) asks the terminal
//! itself to set the clipboard, which is the only thing that works over SSH and is supported
//! by iTerm2, kitty, WezTerm, Ghostty, foot and tmux (`set-clipboard`). Terminal.app and many
//! Linux terminals ignore it, so when the session is local the platform's clipboard command is
//! run too. Both are harmless when the other already worked.
//!
//! The parts are split so tests can drive them: [`Console`] is what the event loop talks to,
//! [`TermWriter`] produces the bytes (mouse modes, OSC 52) into any writer, and the decisions
//! ([`clipboard_command`], [`user_input`], [`osc52`]) are pure functions.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind};

/// What the user did, as far as the panel cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserInput {
    /// A printable key, pressed without Ctrl or Alt.
    Key(char),
    /// A left-button press at an absolute terminal cell.
    Click {
        /// Zero-based column.
        column: u16,
        /// Zero-based row.
        row: u16,
    },
}

/// The terminal's input and clipboard, as the event loop uses them. The real one is
/// [`TtyConsole`]; [`NoConsole`] is for terminals without input (and most tests).
pub trait Console {
    /// Whether the copy keys work at all here (the panel advertises them only if so).
    fn keys(&self) -> bool;
    /// Input that has arrived since the last call, without blocking.
    fn poll(&mut self) -> io::Result<Vec<UserInput>>;
    /// Turns mouse reporting on or off; a no-op when it is already in that state.
    fn set_mouse(&mut self, on: bool) -> io::Result<()>;
    /// Puts `text` on the clipboard.
    fn copy(&mut self, text: &str) -> io::Result<()>;
    /// Gives the terminal back in its original modes (mouse off) for a prompt.
    fn pause(&mut self) -> io::Result<()>;
    /// Takes the terminal again after [`Console::pause`].
    fn resume(&mut self) -> io::Result<()>;
}

/// A console with no input: no keys, no mouse, nothing copied.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoConsole;

impl Console for NoConsole {
    fn keys(&self) -> bool {
        false
    }
    fn poll(&mut self) -> io::Result<Vec<UserInput>> {
        Ok(Vec::new())
    }
    fn set_mouse(&mut self, _on: bool) -> io::Result<()> {
        Ok(())
    }
    fn copy(&mut self, _text: &str) -> io::Result<()> {
        Ok(())
    }
    fn pause(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn resume(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ---- Bytes to the terminal ----

/// Turns on press/release reporting (1000) in SGR encoding (1006). Deliberately not
/// crossterm's `EnableMouseCapture`, which also asks for every mouse motion (1003): we only
/// want clicks, and motion reports would wake the loop for nothing.
pub const MOUSE_ON: &str = "\x1b[?1000h\x1b[?1006h";
/// Undoes [`MOUSE_ON`].
pub const MOUSE_OFF: &str = "\x1b[?1006l\x1b[?1000l";

/// The OSC 52 sequence that sets the system clipboard (`c`) to `text`. BEL-terminated, which
/// every terminal that implements OSC 52 accepts (and tmux passes through).
pub fn osc52(text: &str) -> String {
    format!("\x1b]52;c;{}\x07", base64(text.as_bytes()))
}

/// Standard base64 with padding (RFC 4648 §4). Small enough to keep rather than add a crate.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Writes the panel's terminal control bytes (mouse modes, OSC 52) to `out`, and runs the
/// local clipboard command when there is one. Generic so tests can capture the bytes.
#[derive(Debug)]
pub struct TermWriter<W> {
    out: W,
    local: Option<Vec<String>>,
    mouse: bool,
}

impl<W: Write> TermWriter<W> {
    /// A writer to `out`; `local` is the clipboard command to run as well (see
    /// [`clipboard_command`]), or `None` for OSC 52 alone.
    pub fn new(out: W, local: Option<Vec<String>>) -> Self {
        Self {
            out,
            local,
            mouse: false,
        }
    }

    /// Whether mouse reporting is on.
    pub fn mouse(&self) -> bool {
        self.mouse
    }

    /// Turns mouse reporting on or off, writing only on a change.
    pub fn set_mouse(&mut self, on: bool) -> io::Result<()> {
        if self.mouse == on {
            return Ok(());
        }
        self.out
            .write_all(if on { MOUSE_ON } else { MOUSE_OFF }.as_bytes())?;
        self.out.flush()?;
        self.mouse = on;
        Ok(())
    }

    /// Sets the clipboard: OSC 52 to the terminal, then the local command (in the background,
    /// so a hung clipboard tool cannot stall the panel).
    pub fn copy(&mut self, text: &str) -> io::Result<()> {
        self.out.write_all(osc52(text).as_bytes())?;
        self.out.flush()?;
        if let Some(command) = self.local.clone() {
            let text = text.to_owned();
            std::thread::spawn(move || {
                let _ = run_clipboard_command(&command, &text, CLIPBOARD_TIMEOUT);
            });
        }
        Ok(())
    }

    /// The writer, for tests to inspect what was written.
    pub fn get_ref(&self) -> &W {
        &self.out
    }
}

/// How a clipboard command run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClipboardOutcome {
    Finished,
    Killed,
}

/// A finished clipboard run: the helper's pid (for tests to check it was reaped) and how it ended.
#[derive(Debug)]
struct ClipboardRun {
    #[cfg_attr(not(test), allow(dead_code))]
    pid: u32,
    #[cfg_attr(not(test), allow(dead_code))]
    outcome: ClipboardOutcome,
}

/// How long a clipboard helper gets to take its input and exit.
const CLIPBOARD_TIMEOUT: Duration = Duration::from_secs(1);

/// Feeds `text` to `command`'s stdin (no shell), waiting at most `timeout` for it to take
/// the input and exit; one that takes longer is killed. Either way the helper is reaped before
/// this returns, so no zombie is left behind (finding r3#1). `xclip` and `wl-copy` fork a
/// server and the parent exits at once, so a second is plenty.
///
/// The input is written from its own thread: a helper that never reads would otherwise block
/// a pipe write bigger than the pipe's capacity forever, before the deadline even started.
/// That thread is not joined: once the helper is killed its pipe closes and the write fails
/// with EPIPE, and if a grandchild inherited the pipe and keeps it open, waiting on it must not
/// hold the panel's copy thread.
fn run_clipboard_command(
    command: &[String],
    text: &str,
    timeout: Duration,
) -> io::Result<ClipboardRun> {
    let (program, args) = command
        .split_first()
        .ok_or_else(|| io::Error::other("empty clipboard command"))?;
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut helper = ReapOnDrop(child);
    let pid = helper.0.id();
    if let Some(mut stdin) = helper.0.stdin.take() {
        let text = text.to_owned();
        std::thread::spawn(move || {
            let _ = stdin.write_all(text.as_bytes());
        });
    }
    let deadline = Instant::now() + timeout;
    loop {
        // an error here drops `helper`, which kills and reaps it
        if helper.0.try_wait()?.is_some() {
            return Ok(ClipboardRun {
                pid,
                outcome: ClipboardOutcome::Finished,
            });
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(helper);
    Ok(ClipboardRun {
        pid,
        outcome: ClipboardOutcome::Killed,
    })
}

/// Owns a child process and, when dropped, kills it and waits for it. Waiting matters: on
/// Unix a killed child that is never waited for stays a zombie until we exit. For a child
/// that already exited, `kill` fails harmlessly and `wait` returns its status at once.
struct ReapOnDrop(std::process::Child);

impl Drop for ReapOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The local clipboard command to run beside OSC 52, or `None`. Over SSH there is none: the
/// local machine's clipboard is not the user's (OSC 52 travels back to their terminal
/// instead). Otherwise the first available of: `pbcopy` (macOS); `wl-copy` (Wayland),
/// `xclip`, `xsel` (X11); `clip.exe` (Windows, and WSL). `env` reads a variable; `on_path`
/// says whether a program can be found.
pub fn clipboard_command(
    os: &str,
    env: impl Fn(&str) -> Option<OsString>,
    on_path: impl Fn(&str) -> bool,
) -> Option<Vec<String>> {
    let set = |name: &str| env(name).is_some_and(|value| !value.is_empty());
    if set("SSH_CONNECTION") || set("SSH_TTY") {
        return None;
    }
    let candidates: &[&[&str]] = match os {
        "macos" => &[&["pbcopy"]],
        "windows" => &[&["clip.exe"]],
        _ => &[
            &["wl-copy"],
            &["xclip", "-selection", "clipboard"],
            &["xsel", "-b"],
            &["clip.exe"],
        ],
    };
    candidates
        .iter()
        .filter(|command| match command[0] {
            "wl-copy" => set("WAYLAND_DISPLAY"),
            "xclip" | "xsel" => set("DISPLAY"),
            _ => true,
        })
        .find(|command| on_path(command[0]))
        .map(|command| command.iter().map(|part| part.to_string()).collect())
}

/// Whether `program` is an executable file in one of `path`'s directories.
pub fn find_on_path(program: &str, path: Option<OsString>) -> bool {
    let Some(path) = path else { return false };
    std::env::split_paths(&path).any(|dir| is_executable(&dir.join(program)))
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// The panel's view of a crossterm event: key presses of plain characters (Shift allowed),
/// and left-button presses. Everything else (releases, wheel, other buttons, Ctrl/Alt
/// chords, resizes) is `None`.
pub fn user_input(event: &Event) -> Option<UserInput> {
    match event {
        Event::Key(key) if key.kind != KeyEventKind::Release => match key.code {
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                Some(UserInput::Key(c))
            }
            _ => None,
        },
        Event::Mouse(mouse) => match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => Some(UserInput::Click {
                column: mouse.column,
                row: mouse.row,
            }),
            _ => None,
        },
        _ => None,
    }
}

// ---- The real terminal ----

/// Mouse reporting is on on the real terminal: the panic hook and [`restore_input`] turn it
/// off. Only [`TtyConsole`] sets it; test writers never do.
static MOUSE_ACTIVE: AtomicBool = AtomicBool::new(false);

/// stdin and stdout of a real terminal: cbreak input, clicks, and the clipboard.
pub struct TtyConsole {
    writer: TermWriter<io::Stdout>,
    cbreak: bool,
}

impl TtyConsole {
    /// Takes stdin into cbreak mode when `input` is set, stdin is a terminal and this platform
    /// supports it. Without that the console never has input to act on and [`Console::keys`]
    /// is false. The receiving side passes false: it has nothing to copy, and its terminal is
    /// best left exactly as it was.
    pub fn open(input: bool) -> Self {
        let local = clipboard_command(
            std::env::consts::OS,
            |name| std::env::var_os(name),
            |program| find_on_path(program, std::env::var_os("PATH")),
        );
        let cbreak = input && cbreak::enter().is_ok();
        Self {
            writer: TermWriter::new(io::stdout(), local),
            cbreak,
        }
    }
}

impl Console for TtyConsole {
    fn keys(&self) -> bool {
        self.cbreak
    }

    fn poll(&mut self) -> io::Result<Vec<UserInput>> {
        let mut inputs = Vec::new();
        if !self.cbreak {
            return Ok(inputs);
        }
        while crossterm::event::poll(Duration::ZERO)? {
            if let Some(input) = user_input(&crossterm::event::read()?) {
                inputs.push(input);
            }
        }
        Ok(inputs)
    }

    fn set_mouse(&mut self, on: bool) -> io::Result<()> {
        let on = on && self.cbreak;
        // Record before writing "on", so a panic in between still turns it off.
        if on {
            MOUSE_ACTIVE.store(true, Ordering::SeqCst);
        }
        self.writer.set_mouse(on)?;
        if !on {
            MOUSE_ACTIVE.store(false, Ordering::SeqCst);
        }
        Ok(())
    }

    fn copy(&mut self, text: &str) -> io::Result<()> {
        self.writer.copy(text)
    }

    fn pause(&mut self) -> io::Result<()> {
        self.set_mouse(false)?;
        if self.cbreak {
            cbreak::leave();
        }
        Ok(())
    }

    fn resume(&mut self) -> io::Result<()> {
        if self.cbreak {
            self.cbreak = cbreak::enter().is_ok();
        }
        Ok(())
    }
}

impl Drop for TtyConsole {
    fn drop(&mut self) {
        let _ = self.set_mouse(false);
        cbreak::leave();
    }
}

/// Puts the terminal's input back as it was: mouse reporting off, original stdin modes. Safe
/// to call any number of times and from the panic hook; does nothing if nothing is changed.
pub fn restore_input() {
    if MOUSE_ACTIVE.swap(false, Ordering::SeqCst) {
        let mut stdout = io::stdout();
        let _ = stdout.write_all(MOUSE_OFF.as_bytes());
        let _ = stdout.flush();
    }
    cbreak::leave();
}

#[cfg(unix)]
mod cbreak {
    //! stdin's termios: clear `ICANON` and `ECHO`, keep everything else (signals, output
    //! processing), and remember the original to restore.

    use std::io;
    use std::sync::Mutex;

    use rustix::termios::{LocalModes, OptionalActions, SpecialCodeIndex, Termios};

    /// stdin's settings from before [`enter`], while they are changed.
    static SAVED: Mutex<Option<Termios>> = Mutex::new(None);

    /// Enters cbreak mode on stdin. Fails if stdin is not a terminal.
    pub fn enter() -> io::Result<()> {
        let stdin = io::stdin();
        let original = rustix::termios::tcgetattr(&stdin)?;
        let mut cbreak = original.clone();
        cbreak
            .local_modes
            .remove(LocalModes::ICANON | LocalModes::ECHO);
        cbreak.special_codes[SpecialCodeIndex::VMIN] = 1;
        cbreak.special_codes[SpecialCodeIndex::VTIME] = 0;
        let mut saved = SAVED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        saved.get_or_insert(original);
        rustix::termios::tcsetattr(&stdin, OptionalActions::Now, &cbreak)?;
        Ok(())
    }

    /// Restores stdin's original settings, if they were changed.
    pub fn leave() {
        // try_lock: the panic hook may run while this very thread holds the lock.
        let saved = match SAVED.try_lock() {
            Ok(mut saved) => saved.take(),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner().take(),
            Err(std::sync::TryLockError::WouldBlock) => None,
        };
        if let Some(original) = saved {
            let _ = rustix::termios::tcsetattr(io::stdin(), OptionalActions::Now, &original);
        }
    }
}

#[cfg(not(unix))]
mod cbreak {
    //! No cbreak mode off unix: the panel has no keys there.

    use std::io;

    pub fn enter() -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "panel keys need a unix terminal",
        ))
    }

    pub fn leave() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- r3#1: the local clipboard helper is always reaped, within the deadline ----

    /// `ps`'s state letter for `pid`, or `None` once the process is gone (reaped). A zombie
    /// (exited but never waited for) shows as `Z`.
    #[cfg(unix)]
    fn process_state(pid: u32) -> Option<String> {
        let out = Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        let state = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        (!state.is_empty()).then_some(state)
    }

    /// Runs the helper on a thread so a regression that blocks forever fails instead of hanging
    /// the suite.
    #[cfg(unix)]
    fn run_bounded(script: &str, payload: usize) -> (ClipboardRun, Duration) {
        let command = vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()];
        let text = "x".repeat(payload);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let started = Instant::now();
            let run = run_clipboard_command(&command, &text, Duration::from_millis(200));
            let _ = tx.send((run, started.elapsed()));
        });
        let (run, elapsed) = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("run_clipboard_command did not return within 5 s");
        (run.expect("the helper should start"), elapsed)
    }

    #[cfg(unix)]
    #[test]
    fn a_hung_clipboard_helper_is_killed_and_reaped() {
        let (run, elapsed) = run_bounded("sleep 30", 4);
        assert_eq!(run.outcome, ClipboardOutcome::Killed);
        assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
        assert_eq!(process_state(run.pid), None, "helper left behind (zombie?)");
    }

    #[cfg(unix)]
    #[test]
    fn a_helper_that_closes_stdin_early_is_still_cleaned_up() {
        let (run, _) = run_bounded("exec 0<&-; sleep 30", 1 << 20);
        assert_eq!(run.outcome, ClipboardOutcome::Killed);
        assert_eq!(process_state(run.pid), None, "helper left running");
    }

    #[cfg(unix)]
    #[test]
    fn the_deadline_covers_feeding_stdin() {
        // 1 MiB is far more than a pipe holds; a helper that never reads must not block us
        let (run, elapsed) = run_bounded("sleep 30", 1 << 20);
        assert_eq!(run.outcome, ClipboardOutcome::Killed);
        assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
        assert_eq!(process_state(run.pid), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_working_helper_finishes() {
        let (run, _) = run_bounded("cat >/dev/null", 1 << 20);
        assert_eq!(run.outcome, ClipboardOutcome::Finished);
        assert_eq!(process_state(run.pid), None);
    }

    #[test]
    fn base64_matches_rfc_4648_vectors() {
        let cases = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (input, expected) in cases {
            assert_eq!(base64(input.as_bytes()), expected, "{input:?}");
        }
    }
}
