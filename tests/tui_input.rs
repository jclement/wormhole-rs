//! The TUI's copy keys, click-to-copy and clipboard plumbing: the event loop driven against
//! `TestBackend` with a scripted console (whose bytes go through the real `TermWriter`, so
//! the OSC 52 and mouse-mode sequences asserted are the ones a terminal would receive), plus
//! the pure decisions: which clipboard command to run, and which terminal events count.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::future::{Future, pending};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossterm::event::{
    Event as TermEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent,
    MouseEventKind,
};
use ratatui::backend::TestBackend;
use ratatui::{Terminal, TerminalOptions, Viewport};
use tokio::sync::mpsc::{self, UnboundedSender};
use wormhole::ui::Event;
use wormhole::ui::tui::widgets::{ColorDepth, Glyphs};
use wormhole::ui::tui::{
    Channels, Console, Control, CopyTarget, MOUSE_OFF, MOUSE_ON, Outcome, Role, Suspender,
    TermWriter, TuiOptions, TuiState, UserInput, clipboard_command, drive_with_console,
    find_on_path, live_height, osc52, user_input,
};

const CODE: &str = "7-crossover-clockwork";
/// `base64("7-crossover-clockwork")`, computed with Python's `base64.b64encode`.
const CODE_B64: &str = "Ny1jcm9zc292ZXItY2xvY2t3b3Jr";
/// `base64("wormhole receive 7-crossover-clockwork")`, likewise.
const COMMAND_B64: &str = "d29ybWhvbGUgcmVjZWl2ZSA3LWNyb3Nzb3Zlci1jbG9ja3dvcms=";

// ---- A scripted console ----

/// What the console saw and wrote, shared between the loop and the test script.
struct Shared {
    inputs: VecDeque<UserInput>,
    writer: TermWriter<Vec<u8>>,
    log: Vec<&'static str>,
}

#[derive(Clone)]
struct Scripted {
    shared: Arc<Mutex<Shared>>,
    keys: bool,
}

impl Scripted {
    fn new(keys: bool) -> Self {
        let shared = Shared {
            inputs: VecDeque::new(),
            writer: TermWriter::new(Vec::new(), None),
            log: Vec::new(),
        };
        Self {
            shared: Arc::new(Mutex::new(shared)),
            keys,
        }
    }

    fn push(&self, input: UserInput) {
        self.lock().inputs.push_back(input);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Shared> {
        self.shared.lock().expect("console lock")
    }

    fn log(&self) -> Vec<&'static str> {
        self.lock().log.clone()
    }

    fn written(&self) -> String {
        String::from_utf8(self.lock().writer.get_ref().clone()).expect("utf-8")
    }

    fn mouse(&self) -> bool {
        self.lock().writer.mouse()
    }
}

impl Console for Scripted {
    fn keys(&self) -> bool {
        self.keys
    }
    fn poll(&mut self) -> io::Result<Vec<UserInput>> {
        Ok(self.lock().inputs.drain(..).collect())
    }
    fn set_mouse(&mut self, on: bool) -> io::Result<()> {
        let mut shared = self.lock();
        if shared.writer.mouse() != on {
            shared.log.push(if on { "mouse on" } else { "mouse off" });
        }
        shared.writer.set_mouse(on)
    }
    fn copy(&mut self, text: &str) -> io::Result<()> {
        self.lock().writer.copy(text)
    }
    fn pause(&mut self) -> io::Result<()> {
        self.set_mouse(false)?;
        self.lock().log.push("pause");
        Ok(())
    }
    fn resume(&mut self) -> io::Result<()> {
        self.lock().log.push("resume");
        Ok(())
    }
}

// ---- Running the loop ----

const WIDTH: u16 = 60;
/// The inline viewport starts on this screen row (under one line of earlier output).
const TOP: u16 = 1;
/// The viewport's height before the loop's first frame resizes it to the screen's own.
const INITIAL_ROWS: u16 = 4;

fn inline_terminal() -> Terminal<TestBackend> {
    let mut backend = TestBackend::with_lines(["$ wormhole-rs send report.pdf"]);
    backend.resize(WIDTH, 24);
    ratatui::backend::Backend::set_cursor_position(&mut backend, (0, TOP)).expect("backend");
    let options = TerminalOptions {
        viewport: Viewport::Inline(INITIAL_ROWS),
    };
    Terminal::with_options(backend, options).expect("test backend")
}

fn opts(role: Role) -> TuiOptions {
    TuiOptions {
        depth: ColorDepth::Mono,
        glyphs: Glyphs::WIDE,
        ..TuiOptions::new(role)
    }
}

/// Runs the loop with `console` while `script` plays the events and pokes the console.
async fn run<S, F>(
    opts: TuiOptions,
    console: &Scripted,
    script: S,
    interrupt: impl Future<Output = ()>,
) -> TuiState
where
    S: FnOnce(UnboundedSender<Event>, Suspender) -> F,
    F: Future<Output = ()>,
{
    let mut terminal = inline_terminal();
    let (sender, mut events) = mpsc::unbounded_channel();
    let (control_sender, mut control) = mpsc::unbounded_channel::<Control>();
    let mut state = TuiState::new(opts, Instant::now());
    let mut loop_console = console.clone();
    let channels = Channels {
        events: &mut events,
        control: &mut control,
    };
    let driving = drive_with_console(
        &mut terminal,
        channels,
        &mut loop_console,
        &mut state,
        interrupt,
    );
    let playing = script(sender, Suspender::new(control_sender));
    let (driven, ()) = tokio::join!(driving, playing);
    driven.expect("drive against TestBackend");
    state
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(250)).await;
}

fn code() -> Event {
    Event::Code(CODE.into())
}

fn key() -> Event {
    Event::KeyEstablished {
        verifier: "00".into(),
    }
}

fn failed() -> Event {
    Event::Failed("ERROR: gave up".into())
}

/// Where the code badge and the command are at [`WIDTH`] columns, from the same layout the
/// renderer uses (the hit-test geometry itself is pinned in `tui_render`).
fn targets() -> (u16, u16, u16, u16) {
    let mut state = TuiState::new(opts(Role::Send), Instant::now());
    state.apply(code(), Instant::now());
    let area = ratatui::layout::Rect::new(0, TOP, WIDTH, live_height(&state, WIDTH));
    let layout = wormhole::ui::tui::live_layout(&state, area);
    let badge = layout.code.expect("badge");
    let command = layout.command.expect("command");
    (badge.x + 1, badge.y + 1, command.x + 1, command.y)
}

// ---- Keys ----

#[tokio::test]
async fn c_and_y_copy_the_code_and_the_command_as_osc_52() {
    let console = Scripted::new(true);
    let poke = console.clone();
    let state = run(
        opts(Role::Send),
        &console,
        |sender, _| async move {
            sender.send(code()).expect("loop alive");
            settle().await;
            poke.push(UserInput::Key('c'));
            settle().await;
            assert_eq!(poke.written().matches("\x1b]52;").count(), 1);
            poke.push(UserInput::Key('y'));
            settle().await;
            sender.send(failed()).expect("loop alive");
        },
        pending(),
    )
    .await;
    let written = console.written();
    let code_seq = format!("\x1b]52;c;{CODE_B64}\x07");
    let command_seq = format!("\x1b]52;c;{COMMAND_B64}\x07");
    assert!(written.contains(&code_seq), "{written:?}");
    assert!(written.contains(&command_seq), "{written:?}");
    assert!(written.find(&code_seq) < written.find(&command_seq));
    assert_eq!(osc52(CODE), code_seq);
    assert!(matches!(state.copied, Some((CopyTarget::Command, _))));
}

#[tokio::test]
async fn other_keys_copy_nothing() {
    let console = Scripted::new(true);
    let poke = console.clone();
    run(
        opts(Role::Send),
        &console,
        |sender, _| async move {
            sender.send(code()).expect("loop alive");
            settle().await;
            for c in ['x', 'q', ' ', '\n'] {
                poke.push(UserInput::Key(c));
            }
            settle().await;
            sender.send(failed()).expect("loop alive");
        },
        pending(),
    )
    .await;
    assert!(!console.written().contains("\x1b]52;"));
}

#[tokio::test]
async fn the_receiving_side_has_nothing_to_copy() {
    let console = Scripted::new(true);
    let poke = console.clone();
    let (column, row, _, _) = targets();
    run(
        opts(Role::Receive),
        &console,
        |sender, _| async move {
            sender.send(code()).expect("loop alive");
            settle().await;
            poke.push(UserInput::Key('c'));
            poke.push(UserInput::Key('y'));
            poke.push(UserInput::Click { column, row });
            settle().await;
            sender.send(failed()).expect("loop alive");
        },
        pending(),
    )
    .await;
    assert_eq!(console.written(), "", "no OSC 52, and no mouse capture");
    assert!(console.log().is_empty());
}

#[tokio::test]
async fn receive_allocate_copies_the_send_command() {
    let console = Scripted::new(true);
    let poke = console.clone();
    let allocate = TuiOptions {
        allocate: true,
        ..opts(Role::Receive)
    };
    run(
        allocate,
        &console,
        |sender, _| async move {
            sender.send(code()).expect("loop alive");
            settle().await;
            poke.push(UserInput::Key('y'));
            settle().await;
            sender.send(failed()).expect("loop alive");
        },
        pending(),
    )
    .await;
    let expected = osc52(&format!("wormhole send --code {CODE} <filename>"));
    assert!(console.written().contains(&expected));
}

// ---- Mouse capture ----

#[tokio::test]
async fn mouse_capture_is_on_only_while_the_code_waits_for_the_peer() {
    let console = Scripted::new(true);
    let poke = console.clone();
    let state = run(
        opts(Role::Send),
        &console,
        |sender, _| async move {
            sender
                .send(Event::ConnectingMailbox {
                    url: "ws://relay.example:4000/v1".into(),
                })
                .expect("loop alive");
            settle().await;
            assert!(!poke.mouse(), "no code yet, nothing to click");
            sender.send(code()).expect("loop alive");
            settle().await;
            assert!(poke.mouse(), "code on screen: capture on");
            sender.send(key()).expect("loop alive");
            settle().await;
            assert!(!poke.mouse(), "peer arrived: capture off");
            sender.send(failed()).expect("loop alive");
        },
        pending(),
    )
    .await;
    assert_eq!(console.log(), ["mouse on", "mouse off"]);
    assert_eq!(console.written(), format!("{MOUSE_ON}{MOUSE_OFF}"));
    assert!(!state.mouse);
}

#[tokio::test]
async fn mouse_capture_is_released_when_the_transfer_fails() {
    let console = Scripted::new(true);
    run(
        opts(Role::Send),
        &console,
        |sender, _| async move {
            sender.send(code()).expect("loop alive");
            settle().await;
            sender.send(failed()).expect("loop alive");
        },
        pending(),
    )
    .await;
    assert_eq!(console.log(), ["mouse on", "mouse off"]);
    assert!(!console.mouse());
}

#[tokio::test]
async fn mouse_capture_is_released_on_ctrl_c() {
    let console = Scripted::new(true);
    let state = run(
        opts(Role::Send),
        &console,
        |sender, _| async move {
            sender.send(code()).expect("loop alive");
            std::mem::forget(sender);
        },
        tokio::time::sleep(Duration::from_millis(300)),
    )
    .await;
    assert_eq!(state.outcome, Some(Outcome::Interrupted));
    assert_eq!(console.log(), ["mouse on", "mouse off"]);
}

#[tokio::test]
async fn mouse_capture_is_released_when_the_producer_goes_away() {
    let console = Scripted::new(true);
    let state = run(
        opts(Role::Send),
        &console,
        |sender, _| async move {
            sender.send(code()).expect("loop alive");
            settle().await;
            drop(sender);
        },
        pending(),
    )
    .await;
    assert_eq!(state.outcome, Some(Outcome::Abandoned));
    assert_eq!(console.log(), ["mouse on", "mouse off"]);
}

#[tokio::test]
async fn a_prompt_gets_the_terminal_without_mouse_capture() {
    let console = Scripted::new(true);
    let poke = console.clone();
    run(
        opts(Role::Send),
        &console,
        |sender, suspender| async move {
            sender.send(code()).expect("loop alive");
            settle().await;
            let guard = suspender.suspend().await;
            assert!(!poke.mouse(), "capture off while the prompt reads");
            drop(guard);
            settle().await;
            assert!(poke.mouse(), "and back on afterwards, still waiting");
            sender.send(failed()).expect("loop alive");
        },
        pending(),
    )
    .await;
    assert_eq!(
        console.log(),
        [
            "mouse on",
            "mouse off",
            "pause",
            "resume",
            "mouse on",
            "mouse off"
        ]
    );
}

#[tokio::test]
async fn without_keys_there_is_no_capture_and_no_hint() {
    let console = Scripted::new(false);
    let state = run(
        opts(Role::Send),
        &console,
        |sender, _| async move {
            sender.send(code()).expect("loop alive");
            settle().await;
            sender.send(failed()).expect("loop alive");
        },
        pending(),
    )
    .await;
    assert!(console.log().is_empty());
    assert!(!state.keys);
}

// ---- Clicks ----

#[tokio::test]
async fn clicks_on_the_badge_and_the_command_copy_them_and_elsewhere_nothing() {
    let (badge_x, badge_y, command_x, command_y) = targets();
    let console = Scripted::new(true);
    let poke = console.clone();
    run(
        opts(Role::Send),
        &console,
        |sender, _| async move {
            sender.send(code()).expect("loop alive");
            settle().await;
            poke.push(UserInput::Click { column: 0, row: 0 });
            poke.push(UserInput::Click {
                column: WIDTH - 2,
                row: badge_y,
            });
            settle().await;
            assert!(
                !poke.written().contains("\x1b]52;"),
                "missed clicks copy nothing"
            );
            poke.push(UserInput::Click {
                column: badge_x,
                row: badge_y,
            });
            settle().await;
            assert!(poke.written().contains(&format!("52;c;{CODE_B64}")));
            poke.push(UserInput::Click {
                column: command_x,
                row: command_y,
            });
            settle().await;
            assert!(poke.written().contains(&format!("52;c;{COMMAND_B64}")));
            sender.send(failed()).expect("loop alive");
        },
        pending(),
    )
    .await;
}

#[tokio::test]
async fn clicks_after_the_peer_arrived_are_ignored() {
    let (badge_x, badge_y, _, _) = targets();
    let console = Scripted::new(true);
    let poke = console.clone();
    run(
        opts(Role::Send),
        &console,
        |sender, _| async move {
            sender.send(code()).expect("loop alive");
            sender.send(key()).expect("loop alive");
            settle().await;
            // A click report that was already in flight when capture went off.
            poke.push(UserInput::Click {
                column: badge_x,
                row: badge_y,
            });
            settle().await;
            sender.send(failed()).expect("loop alive");
        },
        pending(),
    )
    .await;
    assert!(!console.written().contains("\x1b]52;"));
}

// ---- Terminal events ----

fn key_event(code: KeyCode, modifiers: KeyModifiers, kind: KeyEventKind) -> TermEvent {
    let mut key = KeyEvent::new(code, modifiers);
    key.kind = kind;
    TermEvent::Key(key)
}

fn mouse_event(kind: MouseEventKind) -> TermEvent {
    TermEvent::Mouse(MouseEvent {
        kind,
        column: 7,
        row: 3,
        modifiers: KeyModifiers::NONE,
    })
}

#[test]
fn only_plain_key_presses_and_left_clicks_count() {
    let press = KeyEventKind::Press;
    let none = KeyModifiers::NONE;
    let cases = [
        (
            key_event(KeyCode::Char('c'), none, press),
            Some(UserInput::Key('c')),
        ),
        (
            key_event(KeyCode::Char('Y'), KeyModifiers::SHIFT, press),
            Some(UserInput::Key('Y')),
        ),
        (
            key_event(KeyCode::Char('c'), none, KeyEventKind::Release),
            None,
        ),
        (
            key_event(KeyCode::Char('c'), KeyModifiers::CONTROL, press),
            None,
        ),
        (
            key_event(KeyCode::Char('y'), KeyModifiers::ALT, press),
            None,
        ),
        (key_event(KeyCode::Enter, none, press), None),
        (
            mouse_event(MouseEventKind::Down(MouseButton::Left)),
            Some(UserInput::Click { column: 7, row: 3 }),
        ),
        (mouse_event(MouseEventKind::Up(MouseButton::Left)), None),
        (mouse_event(MouseEventKind::Down(MouseButton::Right)), None),
        (mouse_event(MouseEventKind::ScrollUp), None),
        (mouse_event(MouseEventKind::ScrollDown), None),
        (mouse_event(MouseEventKind::Moved), None),
        (TermEvent::Resize(80, 24), None),
        (TermEvent::FocusGained, None),
    ];
    for (event, expected) in cases {
        assert_eq!(user_input(&event), expected, "{event:?}");
    }
}

#[test]
fn the_writer_switches_mouse_modes_once_per_change() {
    let mut writer = TermWriter::new(Vec::new(), None);
    writer.set_mouse(false).expect("vec");
    writer.set_mouse(true).expect("vec");
    writer.set_mouse(true).expect("vec");
    writer.set_mouse(false).expect("vec");
    let written = String::from_utf8(writer.get_ref().clone()).expect("utf-8");
    assert_eq!(written, format!("{MOUSE_ON}{MOUSE_OFF}"));
    assert_eq!(
        MOUSE_ON, "\x1b[?1000h\x1b[?1006h",
        "clicks only, SGR encoded"
    );
}

// ---- Choosing the clipboard command ----

fn env_of(vars: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
    move |name| {
        vars.iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| OsString::from(value))
    }
}

fn programs(available: &'static [&'static str]) -> impl Fn(&str) -> bool {
    move |program| available.contains(&program)
}

fn chosen(command: Option<Vec<String>>) -> Option<String> {
    command.map(|parts| parts.join(" "))
}

#[test]
fn macos_uses_pbcopy_and_windows_clip() {
    let cmd = clipboard_command("macos", env_of(&[]), programs(&["pbcopy"]));
    assert_eq!(chosen(cmd).as_deref(), Some("pbcopy"));
    let cmd = clipboard_command("macos", env_of(&[]), programs(&[]));
    assert_eq!(chosen(cmd), None, "absent: OSC 52 alone");
    let cmd = clipboard_command("windows", env_of(&[]), programs(&["clip.exe"]));
    assert_eq!(chosen(cmd).as_deref(), Some("clip.exe"));
}

#[test]
fn an_ssh_session_never_uses_the_local_clipboard() {
    let all = programs(&["pbcopy", "wl-copy", "xclip", "xsel", "clip.exe"]);
    const SSH_CONNECTION: &[(&str, &str)] = &[("SSH_CONNECTION", "10.0.0.1 5000 10.0.0.2 22")];
    const SSH_TTY: &[(&str, &str)] = &[("SSH_TTY", "/dev/pts/3"), ("DISPLAY", ":0")];
    for vars in [SSH_CONNECTION, SSH_TTY] {
        assert_eq!(clipboard_command("macos", env_of(vars), &all), None);
        assert_eq!(clipboard_command("linux", env_of(vars), &all), None);
    }
    let empty = clipboard_command("macos", env_of(&[("SSH_TTY", "")]), &all);
    assert_eq!(
        chosen(empty).as_deref(),
        Some("pbcopy"),
        "empty means unset"
    );
}

#[test]
fn linux_prefers_wayland_then_x11_then_wsl() {
    let all = programs(&["wl-copy", "xclip", "xsel", "clip.exe"]);
    let both = env_of(&[("WAYLAND_DISPLAY", "wayland-0"), ("DISPLAY", ":0")]);
    assert_eq!(
        chosen(clipboard_command("linux", both, &all)).as_deref(),
        Some("wl-copy")
    );

    let x11 = env_of(&[("DISPLAY", ":0")]);
    let cmd = clipboard_command("linux", x11, &all);
    assert_eq!(chosen(cmd).as_deref(), Some("xclip -selection clipboard"));

    let x11 = env_of(&[("DISPLAY", ":0")]);
    let cmd = clipboard_command("linux", x11, programs(&["xsel"]));
    assert_eq!(chosen(cmd).as_deref(), Some("xsel -b"));

    let wsl = clipboard_command("linux", env_of(&[]), &all);
    assert_eq!(
        chosen(wsl).as_deref(),
        Some("clip.exe"),
        "no display: WSL's clip.exe"
    );

    let headless = clipboard_command("linux", env_of(&[]), programs(&["xclip", "wl-copy"]));
    assert_eq!(
        chosen(headless),
        None,
        "X/Wayland tools without a display are useless"
    );
}

#[cfg(unix)]
#[test]
fn programs_are_found_only_when_executable_on_the_path() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let tool = dir.path().join("pbcopy");
    std::fs::write(&tool, "#!/bin/sh\n").expect("write");
    let path = || Some(std::env::join_paths([dir.path()]).expect("path"));
    assert!(!find_on_path("pbcopy", path()), "not executable yet");
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    assert!(find_on_path("pbcopy", path()));
    assert!(!find_on_path("xclip", path()));
    assert!(!find_on_path("pbcopy", None));
}
