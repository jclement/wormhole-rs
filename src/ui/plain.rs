//! The line renderer for pipes, CI and (until the TUI lands) terminals: prints each
//! [`Event`] as the Python client prints the same moment, to the same stream.
//!
//! The exact wording matters: scripts and the interop harness (`interop/run.sh`) grep for
//! `Sending (->relay:...)..` and friends, so every line here is copied from upstream
//! `cli/cmd_send.py` / `cmd_receive.py` / `cmd_ssh.py`, including `humanize.naturalsize`
//! sizes and `repr()`-quoted names. Status goes to stderr; received text (and the ssh
//! commands' messages, as upstream) to stdout.

use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::Mutex;

use qrcodegen::{QrCode, QrCodeEcc, QrSegment, Version};

use super::{Direction, Event, OfferKind};
use crate::transfer::EventSink;

/// Which command is rendering; decides how the code and the ending are announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlainRole {
    Send,
    Receive,
    /// `receive --allocate`: we show the code and the sender's command.
    ReceiveAllocate,
    SshInvite,
    SshAccept,
}

/// How to render.
#[derive(Debug, Clone, Copy)]
pub struct PlainOptions {
    pub role: PlainRole,
    /// `--verify`: the receiver prints `Verifier <hex>.`; the sender's prompt shows it.
    pub verify: bool,
    /// `-0`: no code to show (the peer uses `-0` too).
    pub zero_mode: bool,
    /// Show the code as a QR code (`--qr`, Python's default).
    pub qr: bool,
    /// `--hide-progress`.
    pub hide_progress: bool,
}

/// Renders events as lines. Thread-safe: the transfer emits from its task, prompts may
/// print from a blocking thread.
pub struct PlainRenderer {
    options: PlainOptions,
    out: Mutex<Box<dyn Write + Send>>,
    err: Mutex<Box<dyn Write + Send>>,
    out_is_tty: bool,
    err_is_tty: bool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    mailbox_url: String,
    direction: Option<Direction>,
    offer: Option<OfferKind>,
    progress_line_open: bool,
    finished_progress: bool,
}

impl PlainRenderer {
    /// A renderer on the process's stdout and stderr.
    pub fn new(options: PlainOptions) -> Self {
        let out_is_tty = io::stdout().is_terminal();
        let err_is_tty = io::stderr().is_terminal();
        let mut renderer =
            Self::with_writers(options, Box::new(io::stdout()), Box::new(io::stderr()));
        renderer.out_is_tty = out_is_tty;
        renderer.err_is_tty = err_is_tty;
        renderer
    }

    /// A renderer on arbitrary writers (treated as non-terminals); for tests.
    pub fn with_writers(
        options: PlainOptions,
        out: Box<dyn Write + Send>,
        err: Box<dyn Write + Send>,
    ) -> Self {
        PlainRenderer {
            options,
            out: Mutex::new(out),
            err: Mutex::new(err),
            out_is_tty: false,
            err_is_tty: false,
            state: Mutex::new(State::default()),
        }
    }

    /// Writes one line to stderr (the CLI uses this for its own messages, so they never
    /// interleave with a half-drawn progress line).
    ///
    /// This is the terminal boundary for text we did not write ourselves: the MOTD, server
    /// and peer error messages, a peer-chosen file name in "written to". On a terminal every
    /// control character except newline and tab is made visible, so none of it can move the
    /// cursor, retitle the window or write the clipboard (finding 1). Piped output stays
    /// byte-exact for scripts. Our own control sequences (progress line, QR colours) do not
    /// come through here.
    pub fn status(&self, line: &str) {
        self.end_progress_line();
        let shown = if self.err_is_tty {
            escape_controls(line)
        } else {
            line.to_owned()
        };
        self.write_err(&format!("{shown}\n"));
    }

    /// Treat stdout/stderr as terminals (or not), whatever the writers are; for tests of
    /// what reaches a terminal.
    pub fn assume_terminals(mut self, out: bool, err: bool) -> Self {
        self.out_is_tty = out;
        self.err_is_tty = err;
        self
    }

    fn write_err(&self, text: &str) {
        if let Ok(mut err) = self.err.lock() {
            let _ = err.write_all(text.as_bytes());
            let _ = err.flush();
        }
    }

    fn write_out(&self, text: &str) {
        if let Ok(mut out) = self.out.lock() {
            let _ = out.write_all(text.as_bytes());
            let _ = out.flush();
        }
    }

    fn end_progress_line(&self) {
        let open = self
            .state
            .lock()
            .map(|mut s| std::mem::take(&mut s.progress_line_open))
            .unwrap_or(false);
        if open {
            self.write_err("\n");
        }
    }

    fn render(&self, event: Event) {
        match event {
            Event::ConnectingMailbox { url } => self.lock_state().mailbox_url = url,
            Event::Motd(motd) => {
                let url = self.lock_state().mailbox_url.clone();
                let lines: Vec<&str> = motd.lines().collect();
                self.status(&format!("Server (at {url}) says:\n {}", lines.join("\n ")));
            }
            Event::Code(code) => self.render_code(&code),
            Event::KeyEstablished { verifier } => {
                let receiving = matches!(
                    self.options.role,
                    PlainRole::Receive | PlainRole::ReceiveAllocate
                );
                if self.options.verify && receiving {
                    self.status(&format!("Verifier {verifier}."));
                }
            }
            Event::Offer { direction, kind } => self.render_offer(direction, kind),
            Event::TransitConnected { description, .. } => {
                let verb = match self.lock_state().direction {
                    Some(Direction::Receiving) => "Receiving",
                    _ => "Sending",
                };
                self.status(&format!("{verb} ({description}).."));
            }
            Event::Progress { done, total } => self.render_progress(done, total),
            Event::TextReceived(text) => {
                let shown = if self.out_is_tty {
                    escape_controls(&text)
                } else {
                    text
                };
                self.write_out(&format!("{shown}\n"));
            }
            Event::Done { saved_to, .. } => self.render_done(saved_to.as_deref()),
            Event::Failed(message) => self.status(&message),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn render_code(&self, code: &str) {
        match self.options.role {
            PlainRole::Send => {
                let mut other = String::from("wormhole receive");
                if self.options.verify {
                    other.push_str(" --verify");
                }
                if self.options.zero_mode {
                    other.push_str(" -0");
                } else {
                    self.status(&format!("Wormhole code is: {code}"));
                    other.push(' ');
                    other.push_str(code);
                    if self.options.qr {
                        self.write_err(&qr_text(&format!("wormhole-transfer:{code}"), self.err_is_tty));
                    }
                }
                self.status(&format!("On the other computer, please run:\n\n{other}\n"));
            }
            PlainRole::ReceiveAllocate => self.status(&format!(
                "Allocated code: {code}\nOn the other computer, please run:\n   wormhole send --code {code} <filename>"
            )),
            PlainRole::SshInvite => self.write_out(&format!(
                "Now tell the other user to run:\n\nwormhole ssh accept {code}\n\n"
            )),
            PlainRole::Receive | PlainRole::SshAccept => {}
        }
    }

    fn render_offer(&self, direction: Direction, kind: OfferKind) {
        {
            let mut state = self.lock_state();
            state.direction = Some(direction);
            state.offer = Some(kind.clone());
        }
        let line = match (direction, &kind) {
            (Direction::Sending, OfferKind::Text { length }) => {
                format!("Sending text message ({})", naturalsize(*length as u64))
            }
            (Direction::Sending, OfferKind::File { name, size }) => {
                format!("Sending {} file named '{name}'", naturalsize(*size))
            }
            (Direction::Sending, OfferKind::Directory { name, zip_size, .. }) => format!(
                "Sending directory ({} compressed) named '{name}'",
                naturalsize(*zip_size)
            ),
            (Direction::Receiving, OfferKind::File { name, size }) => format!(
                "Receiving file ({}) into: {}",
                naturalsize(*size),
                py_repr(name)
            ),
            (
                Direction::Receiving,
                OfferKind::Directory {
                    name,
                    zip_size,
                    total_bytes,
                    file_count,
                },
            ) => format!(
                "Receiving directory ({}) into: {}/\n{file_count} files, {} (uncompressed)",
                naturalsize(*zip_size),
                py_repr(name),
                naturalsize(*total_bytes)
            ),
            _ => return,
        };
        self.status(&line);
    }

    fn render_progress(&self, done: u64, total: u64) {
        let (direction, is_dir, already) = {
            let mut state = self.lock_state();
            let already = state.finished_progress && done >= total;
            if done >= total {
                state.finished_progress = true;
            }
            let is_dir = matches!(state.offer, Some(OfferKind::Directory { .. }));
            (state.direction, is_dir, already)
        };
        if already {
            return;
        }
        if !self.options.hide_progress && self.err_is_tty {
            let percent = done.saturating_mul(100).checked_div(total).unwrap_or(100);
            self.write_err(&format!(
                "\r{percent:>3}% {} / {}\x1b[K",
                naturalsize(done),
                naturalsize(total)
            ));
            self.lock_state().progress_line_open = true;
        }
        if done >= total {
            match direction {
                Some(Direction::Sending) => self.status("File sent.. waiting for confirmation"),
                Some(Direction::Receiving) if is_dir => self.status("Unpacking zipfile.."),
                _ => self.end_progress_line(),
            }
        }
    }

    fn render_done(&self, saved_to: Option<&Path>) {
        let (direction, offer) = {
            let state = self.lock_state();
            (state.direction, state.offer.clone())
        };
        let line = match (self.options.role, direction, offer, saved_to) {
            (PlainRole::SshInvite | PlainRole::SshAccept, ..) => return,
            (_, Some(Direction::Sending), Some(OfferKind::Text { .. }), _) => {
                "text message sent".to_owned()
            }
            (_, Some(Direction::Sending), _, _) => {
                "Confirmation received. Transfer complete.".to_owned()
            }
            (_, _, Some(OfferKind::Directory { .. }), Some(path)) => {
                format!("Received files written to: {}", path.display())
            }
            (_, _, _, Some(path)) => format!("Received file written to: {}", path.display()),
            _ => return,
        };
        self.status(&line);
    }
}

impl EventSink for PlainRenderer {
    fn emit(&self, event: Event) {
        self.render(event);
    }
}

/// `humanize.naturalsize(n)` (decimal units): `1 Byte`, `5 Bytes`, `300.0 kB`, `5.2 MB`.
pub fn naturalsize(bytes: u64) -> String {
    const SUFFIXES: [&str; 8] = ["kB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB"];
    if bytes == 1 {
        return "1 Byte".into();
    }
    if bytes < 1000 {
        return format!("{bytes} Bytes");
    }
    let value = bytes as f64;
    let mut unit = 1000f64;
    for (i, suffix) in SUFFIXES.iter().enumerate() {
        unit *= 1000.0;
        if value < unit || i == SUFFIXES.len() - 1 {
            return format!("{:.1} {suffix}", value * 1000.0 / unit);
        }
    }
    unreachable!("the loop returns on its last suffix")
}

/// Python's `repr(str)`: single quotes unless the text has a `'` and no `"`; backslashes,
/// the quote and control characters escaped. It keeps a hostile file name from moving the
/// cursor or faking output (upstream issue #476).
pub fn py_repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(text.len() + 2);
    out.push(quote);
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x100 && c.is_control() => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c if c.is_control() || is_unicode_separator(c) => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

fn is_unicode_separator(c: char) -> bool {
    matches!(c, '\u{2028}' | '\u{2029}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}')
}

/// Received text shown on a terminal: newlines and tabs kept, every other control
/// character (escape sequences included) made visible, so a peer cannot drive our
/// terminal. Piped output is passed through untouched.
pub fn escape_controls(text: &str) -> String {
    text.chars()
        .flat_map(|c| -> Vec<char> {
            if c == '\n' || c == '\t' || !c.is_control() {
                vec![c]
            } else {
                format!("\\x{:02x}", c as u32 & 0xff).chars().collect()
            }
        })
        .collect()
}

/// The code as a QR code, drawn exactly like Python's `qrcode.QRCode(border=1)
/// .print_ascii(tty=...)`: two module rows per text line with half blocks; on a terminal,
/// inverted on a black background. Python's `QRCode` uses error correction M; so do we.
pub fn qr_text(data: &str, tty: bool) -> String {
    let segments = [QrSegment::make_bytes(data.as_bytes())];
    let Ok(qr) = QrCode::encode_segments_advanced(
        &segments,
        QrCodeEcc::Medium,
        Version::MIN,
        Version::MAX,
        None,
        false,
    ) else {
        return String::new();
    };
    let size = qr.size();
    let border = 1;
    let invert = tty;
    let mut codes = ['\u{a0}', '\u{2580}', '\u{2584}', '\u{2588}'];
    if invert {
        codes.reverse();
    }
    let module = |row: i32, col: i32| -> usize {
        if invert && row.max(col) >= size + border {
            return 1;
        }
        // qrcodegen's get_module is (x = column, y = row) and false outside the symbol.
        usize::from(qr.get_module(col, row))
    };
    let mut out = String::new();
    let mut row = -border;
    while row < size + border {
        if tty {
            if !invert || row < size + border - 1 {
                out.push_str("\x1b[48;5;232m");
            }
            out.push_str("\x1b[38;5;255m");
        }
        for col in -border..size + border {
            out.push(codes[module(row, col) + (module(row + 1, col) << 1)]);
        }
        if tty {
            out.push_str("\x1b[0m");
        }
        out.push('\n');
        row += 2;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::TransitPath;
    use std::sync::Arc;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Capture {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    fn renderer(role: PlainRole) -> (PlainRenderer, Capture, Capture) {
        let (out, err) = (Capture::default(), Capture::default());
        let options = PlainOptions {
            role,
            verify: false,
            zero_mode: false,
            qr: false,
            hide_progress: true,
        };
        let r = PlainRenderer::with_writers(options, Box::new(out.clone()), Box::new(err.clone()));
        (r, out, err)
    }

    /// Finding 1, at the renderer: on a terminal, server/peer text through every status
    /// path (MOTD, failure, saved-to path) arrives with no raw ESC or BEL; piped, it is
    /// passed through byte-exact.
    #[test]
    fn untrusted_status_text_is_escaped_only_on_terminals() {
        let feed = |renderer: &PlainRenderer| {
            renderer.emit(Event::Motd("hi\x1b]52;c;eA==\x07\nline two".into()));
            renderer.emit(Event::Offer {
                direction: Direction::Receiving,
                kind: OfferKind::File {
                    name: "f\x1b[31m".into(),
                    size: 1,
                },
            });
            renderer.emit(Event::Done {
                saved_to: Some("/tmp/f\x1b[31m".into()),
                sha256: None,
            });
            renderer.emit(Event::Failed("peer said \x1b[2J".into()));
        };
        let (plain, _out, err) = renderer(PlainRole::Receive);
        let tty = plain.assume_terminals(true, true);
        feed(&tty);
        let text = err.text();
        assert!(!text.contains('\x1b') && !text.contains('\x07'), "{text:?}");
        assert!(text.contains(" line two\n"), "newlines survive: {text:?}");
        assert!(
            text.contains("Received file written to: /tmp/f\\x1b[31m"),
            "{text:?}"
        );

        let (piped, _out, err) = renderer(PlainRole::Receive);
        feed(&piped);
        assert!(err.text().contains("peer said \x1b[2J"), "piped stays raw");
    }

    #[test]
    fn naturalsize_matches_humanize() {
        // Values from `python -c "import humanize; print(humanize.naturalsize(n))"`.
        assert_eq!(naturalsize(0), "0 Bytes");
        assert_eq!(naturalsize(1), "1 Byte");
        assert_eq!(naturalsize(999), "999 Bytes");
        assert_eq!(naturalsize(1000), "1.0 kB");
        assert_eq!(naturalsize(300_000), "300.0 kB");
        assert_eq!(naturalsize(5_242_880), "5.2 MB");
        assert_eq!(naturalsize(5 << 30), "5.4 GB");
        assert_eq!(naturalsize(u64::MAX), "18.4 EB");
    }

    #[test]
    fn repr_matches_python() {
        assert_eq!(py_repr("big.bin"), "'big.bin'");
        assert_eq!(py_repr("it's"), "\"it's\"");
        assert_eq!(py_repr("both ' and \""), "'both \\' and \"'");
        assert_eq!(py_repr("a\nb\x1b[2J"), "'a\\nb\\x1b[2J'");
        assert_eq!(py_repr("ünï 文件"), "'ünï 文件'");
        assert_eq!(py_repr("back\\slash"), "'back\\\\slash'");
    }

    #[test]
    fn sender_lines_match_python() {
        let (r, _out, err) = renderer(PlainRole::Send);
        r.emit(Event::Offer {
            direction: Direction::Sending,
            kind: OfferKind::File {
                name: "big.bin".into(),
                size: 5_242_880,
            },
        });
        r.emit(Event::Code("7-crossover-clockwork".into()));
        r.emit(Event::TransitConnected {
            path: TransitPath::Relay {
                relay: "tcp:relay:4001".into(),
            },
            description: "->relay:tcp:relay:4001".into(),
        });
        r.emit(Event::Progress {
            done: 5_242_880,
            total: 5_242_880,
        });
        r.emit(Event::Done {
            saved_to: None,
            sha256: Some("ab".into()),
        });
        assert_eq!(
            err.text(),
            "Sending 5.2 MB file named 'big.bin'\n\
             Wormhole code is: 7-crossover-clockwork\n\
             On the other computer, please run:\n\n\
             wormhole receive 7-crossover-clockwork\n\n\
             Sending (->relay:tcp:relay:4001)..\n\
             File sent.. waiting for confirmation\n\
             Confirmation received. Transfer complete.\n"
        );
    }

    #[test]
    fn receiver_lines_match_python() {
        let (r, out, err) = renderer(PlainRole::Receive);
        r.emit(Event::Offer {
            direction: Direction::Receiving,
            kind: OfferKind::Directory {
                name: "tree".into(),
                zip_size: 300_000,
                total_bytes: 1_000_000,
                file_count: 4,
            },
        });
        r.emit(Event::TransitConnected {
            path: TransitPath::Direct {
                peer: "10.1.2.3:4567".parse().unwrap(),
            },
            description: "<-10.1.2.3:4567".into(),
        });
        r.emit(Event::Progress {
            done: 300_000,
            total: 300_000,
        });
        r.emit(Event::Done {
            saved_to: Some("/recv/tree".into()),
            sha256: None,
        });
        r.emit(Event::TextReceived("not shown here".into()));
        assert_eq!(
            err.text(),
            "Receiving directory (300.0 kB) into: 'tree'/\n\
             4 files, 1.0 MB (uncompressed)\n\
             Receiving (<-10.1.2.3:4567)..\n\
             Unpacking zipfile..\n\
             Received files written to: /recv/tree\n"
        );
        assert_eq!(out.text(), "not shown here\n");
    }

    #[test]
    fn allocate_verify_zero_and_ssh_variants() {
        let (r, _, err) = renderer(PlainRole::ReceiveAllocate);
        r.emit(Event::Code("3-a-b".into()));
        assert_eq!(
            err.text(),
            "Allocated code: 3-a-b\nOn the other computer, please run:\n   wormhole send --code 3-a-b <filename>\n"
        );

        let (out, err) = (Capture::default(), Capture::default());
        let options = PlainOptions {
            role: PlainRole::Send,
            verify: true,
            zero_mode: true,
            qr: true,
            hide_progress: true,
        };
        let r = PlainRenderer::with_writers(options, Box::new(out), Box::new(err.clone()));
        r.emit(Event::Code("0-".into()));
        assert_eq!(
            err.text(),
            "On the other computer, please run:\n\nwormhole receive --verify -0\n\n"
        );

        let (r, out, _) = renderer(PlainRole::SshInvite);
        r.emit(Event::Code("4-x-y".into()));
        assert_eq!(
            out.text(),
            "Now tell the other user to run:\n\nwormhole ssh accept 4-x-y\n\n"
        );
    }

    #[test]
    fn qr_has_the_python_shape() {
        let text = qr_text("wormhole-transfer:7-crossover-clockwork", false);
        let lines: Vec<&str> = text.lines().collect();
        // Version 3 (29 modules) + a 1-module border = 31 columns, ceil(31 / 2) rows.
        let width = lines[0].chars().count();
        assert!(width >= 23, "width {width}");
        assert_eq!(lines.len(), width.div_ceil(2));
        assert!(lines.iter().all(|l| l.chars().count() == width));
        // The top border row is blank above, finder pattern below: '▄' runs.
        assert!(lines[0].contains('\u{2584}'));
        let tty = qr_text("wormhole-transfer:1-a-b", true);
        assert!(tty.starts_with("\x1b[48;5;232m\x1b[38;5;255m"));
    }

    #[test]
    fn controls_escaped_only_for_terminals() {
        assert_eq!(escape_controls("a\tb\nc\x1b[31m"), "a\tb\nc\\x1b[31m");
    }
}
