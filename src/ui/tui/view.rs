//! Drawing: the live panel shown while a transfer runs, and the compact summary that replaces
//! it and stays in scrollback. Both are ratatui widgets over a borrowed [`TuiState`], so the
//! same code renders into the real terminal and into `TestBackend` for the golden tests.
//!
//! Layout of the live panel (≥ 40 columns; narrower terminals get the same rows unboxed):
//!
//! ```text
//! ╭ wormhole-rs · send ─────────────────────────── 0:07 ╮
//! │                                ▄▄▄▄▄▄▄  (QR, --qr) │
//! │   7-crossover-clockwork        █ ▄▄▄ █             │
//! │                                                    │
//! │ On the other computer: wormhole receive 7-cross…   │
//! │                                                    │
//! │ ✓ mailbox ─ ✓ peer ─ ✓ transit ─ ⠹ transfer ─ ○ …  │
//! │ ⚡ direct 192.168.1.20:52144                        │
//! │ ↑ report.pdf · 12.3 MiB                            │
//! │ ████████████████░░░░░░░░░░░░░░░░░░░░░░░░░░  45%     │
//! │ 5.5 MiB / 12.3 MiB · 2.9 MiB/s · ETA 0:02          │
//! ╰────────────────────────────────────────────────────╯
//! ```

use std::time::{Duration, Instant};

use qrcodegen::{QrCode, QrCodeEcc};
use ratatui::buffer::Buffer;
use ratatui::layout::{Margin, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Paragraph, Widget, Wrap};

use super::Role;
use super::meter::{eta, format_bytes, format_clock, format_duration, format_rate, short_digest};
use super::state::{Outcome, Step, TuiState};
use crate::ui::theme::Theme;
use crate::ui::{OfferKind, TransitPath};

// ---- Geometry ----

/// Below this width the panel drops its border and padding rather than squeezing them.
pub const MIN_BOXED_WIDTH: u16 = 40;

/// Rows of the text column inside the border: code slab (3), hint, gap, stepper, status,
/// offer, gauge, stats.
const TEXT_ROWS: u16 = 10;

/// Rows budgeted for the QR code. A three-word code (`wormhole-transfer:` + ~25 characters)
/// needs version 3 (29 modules, 16 rows with border); 18 rows also fits version 4, which
/// covers codes made with `--code-length 4`. A larger QR is skipped rather than clipped:
/// a partial QR code does not scan.
const QR_ROWS: u16 = 18;

/// Spinner frames, one per [`SPINNER_FRAME`] of elapsed time.
const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const SPINNER_FRAME: Duration = Duration::from_millis(80);

/// Glyphs shared by the live view and the summary.
const DIRECT_GLYPH: &str = "⚡";
const RELAY_GLYPH: &str = "↻";

/// The inline viewport height the live panel needs for these options.
pub fn live_height(qr: bool) -> u16 {
    let inner = if qr {
        TEXT_ROWS.max(QR_ROWS)
    } else {
        TEXT_ROWS
    };
    inner + 2
}

// ---- Live panel ----

/// The live panel: code, stepper, transit, gauge and stats.
pub struct LiveView<'a> {
    /// The state to draw.
    pub state: &'a TuiState,
    /// The styles to draw it with.
    pub theme: &'a Theme,
    /// The instant to draw it at (spinner frame, elapsed time, speed decay).
    pub now: Instant,
}

impl Widget for LiveView<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let inner = if area.width < MIN_BOXED_WIDTH {
            area
        } else {
            self.render_frame(area, buf);
            area.inner(Margin::new(2, 1))
        };
        let (text_area, qr_area) = self.split_for_qr(inner);
        self.render_text_column(text_area, buf);
        if let (Some(qr_area), Some(code)) = (qr_area, self.state.code.as_deref()) {
            render_qr(code, qr_area, buf, self.theme);
        }
    }
}

impl LiveView<'_> {
    fn render_frame(&self, area: Rect, buf: &mut Buffer) {
        let role = match self.state.opts.role {
            Role::Send => "send",
            Role::Receive => "receive",
        };
        let theme = self.theme;
        let title = Line::from(vec![
            Span::styled(" wormhole-rs ", theme.strong),
            Span::styled(format!("· {role} "), theme.dim),
        ]);
        let clock = format!(" {} ", format_clock(self.state.elapsed(self.now)));
        Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(theme.border)
            .title_top(title)
            .title_top(Line::styled(clock, theme.dim).right_aligned())
            .render(area, buf);
    }

    /// Carves the QR column off the right when `--qr` is on and there is room for both it and
    /// a usable text column.
    fn split_for_qr(&self, inner: Rect) -> (Rect, Option<Rect>) {
        /// The narrowest text column worth keeping beside a QR code.
        const MIN_TEXT_WIDTH: u16 = 36;
        let wanted = self.state.opts.shows_qr();
        let Some(code) = self.state.code.as_deref().filter(|_| wanted) else {
            return (inner, None);
        };
        let Some(qr_width) = qr_lines(code).map(|lines| lines[0].chars().count() as u16) else {
            return (inner, None);
        };
        if inner.width < qr_width + 2 + MIN_TEXT_WIDTH {
            return (inner, None);
        }
        let text = Rect {
            width: inner.width - qr_width - 2,
            ..inner
        };
        let qr = Rect {
            x: inner.right() - qr_width,
            width: qr_width,
            ..inner
        };
        (text, Some(qr))
    }

    fn render_text_column(&self, area: Rect, buf: &mut Buffer) {
        let [hint, hint_more] = self.hint_lines(area.width);
        let rows = [
            Line::default(), // code slab padding, drawn by render_code_slab
            Line::default(), // code
            Line::default(), // code slab padding
            hint,
            hint_more, // usually blank: the gap above the stepper
            self.stepper_line(area.width),
            self.status_line(area.width),
            self.offer_line(),
            self.gauge_line(area.width),
            self.stats_line(area.width),
        ];
        self.render_code_slab(area, buf);
        for (row, line) in (0u16..).zip(rows.iter()).skip(3) {
            if row >= area.height {
                break;
            }
            buf.set_line(area.x, area.y + row, line, area.width);
        }
    }

    /// The code as a three-row slab of background colour (reverse video without colour). The
    /// padding is spaces, so a triple-click copy picks up the code and nothing else.
    fn render_code_slab(&self, area: Rect, buf: &mut Buffer) {
        /// Columns of slab either side of the code.
        const PAD: usize = 3;
        let theme = self.theme;
        let Some(code) = self.state.code.as_deref() else {
            let waiting = Line::styled("waiting for a code…", theme.dim);
            buf.set_line(area.x, area.y + 1, &waiting, area.width);
            return;
        };
        let style = if self.state.key_confirmed {
            theme.code_used
        } else {
            theme.code
        };
        let pad = if code.chars().count() + PAD * 2 <= usize::from(area.width) {
            PAD
        } else {
            0
        };
        let text = format!("{}{code}{}", " ".repeat(pad), " ".repeat(pad));
        let width = (text.chars().count() as u16).min(area.width);
        for row in 0..3u16.min(area.height) {
            let slab = Rect {
                x: area.x,
                y: area.y + row,
                width,
                height: 1,
            };
            buf.set_style(slab, style);
        }
        if area.height > 1 {
            buf.set_string(area.x, area.y + 1, &text, style);
        }
    }

    /// The two rows under the code: what the peer should type (sending, before they join),
    /// then the verifier (`--verify`) or a confirmation once they have. The second row is the
    /// gap above the stepper and is only used when one row is too narrow.
    fn hint_lines(&self, width: u16) -> [Line<'static>; 2] {
        let theme = self.theme;
        let state = self.state;
        let width = usize::from(width);
        if state.key_confirmed {
            return match state.verifier.as_deref().filter(|_| state.opts.verify) {
                Some(verifier) => verifier_lines(verifier, width, theme),
                None => [
                    Line::from(vec![
                        Span::styled("✓ ", theme.ok),
                        Span::styled("connected, key confirmed", theme.dim),
                    ]),
                    Line::default(),
                ],
            };
        }
        let Some(command) = state.peer_command() else {
            return [Line::default(), Line::default()];
        };
        let full = Line::from(vec![
            Span::styled("On the other computer: ", theme.dim),
            Span::styled(command.clone(), theme.strong),
        ]);
        if full.width() <= width {
            return [full, Line::default()];
        }
        let lead = Line::styled("On the other computer, run:", theme.dim);
        if command.chars().count() <= width {
            return [lead, Line::styled(command, theme.strong)];
        }
        // Too narrow even for the command: point at the code slab rather than clip the code.
        let code = state.code.as_deref().unwrap_or_default();
        let short = command
            .replace(code, "<code>")
            .replace("<filename>", "<file>");
        let mut spans = Vec::new();
        for (index, part) in short.split("<code>").enumerate() {
            if index > 0 {
                spans.push(Span::styled("<code>", theme.dim));
            }
            spans.push(Span::styled(part.to_string(), theme.strong));
        }
        let short = Line::from(spans);
        [lead, short]
    }

    /// `✓ mailbox ─ ✓ peer ─ ⠹ transit ─ ○ transfer ─ ○ verified`, or just the glyphs and the
    /// active label when that does not fit.
    fn stepper_line(&self, width: u16) -> Line<'static> {
        let theme = self.theme;
        let current = self.state.current_step();
        let failed = matches!(
            self.state.outcome,
            Some(Outcome::Failed(_) | Outcome::Interrupted | Outcome::Abandoned)
        );
        let spinner = spinner_frame(self.state.elapsed(self.now));
        let marks: Vec<(Span<'static>, Step, bool)> = self
            .state
            .steps()
            .iter()
            .map(|&step| {
                let (glyph, style, is_current) = match current {
                    Some(active) if step == active && failed => ("✗", theme.error, true),
                    Some(active) if step == active => (spinner, theme.active, true),
                    Some(active) if step > active => ("○", theme.dim, false),
                    _ => ("✓", theme.ok, false),
                };
                (Span::styled(glyph, style), step, is_current)
            })
            .collect();

        let mut full = Vec::new();
        for (index, (glyph, step, is_current)) in marks.iter().enumerate() {
            if index > 0 {
                full.push(Span::styled(" ─ ", theme.dim));
            }
            let label_style = if *is_current { glyph.style } else { theme.dim };
            full.push(glyph.clone());
            full.push(Span::styled(format!(" {}", step.label()), label_style));
        }
        let full = Line::from(full);
        if full.width() <= usize::from(width) {
            return full;
        }
        let mut compact = Vec::new();
        for (index, (glyph, _, _)) in marks.iter().enumerate() {
            if index > 0 {
                compact.push(Span::styled("─", theme.dim));
            }
            compact.push(glyph.clone());
        }
        if let Some((glyph, step, _)) = marks.iter().find(|(_, _, is_current)| *is_current) {
            compact.push(Span::styled(format!("  {}", step.label()), glyph.style));
        }
        Line::from(compact)
    }

    /// What is happening right now, in words, or the transit path once bytes are moving.
    fn status_line(&self, width: u16) -> Line<'static> {
        let theme = self.theme;
        let state = self.state;
        let sending = state.opts.role == Role::Send;
        let phrase = match state.current_step() {
            None => return transit_line(state, theme, true),
            Some(Step::Mailbox) => match state.mailbox_url.as_deref() {
                Some(url) => {
                    let long = format!("Connecting to {}", server_name(url));
                    if long.chars().count() <= usize::from(width) {
                        long
                    } else {
                        "Connecting to the mailbox".to_string()
                    }
                }
                None => "Starting".to_string(),
            },
            Some(Step::Peer) if sending => "Waiting for the receiver".to_string(),
            Some(Step::Peer) => "Waiting for the sender".to_string(),
            Some(Step::Transit) if sending && state.offer.is_some() => {
                "Waiting for the receiver to accept".to_string()
            }
            Some(Step::Transit) => "Opening a transit connection".to_string(),
            Some(Step::Transfer) if state.is_text() && sending => "Sending the message".to_string(),
            Some(Step::Transfer) if state.is_text() => "Receiving the message".to_string(),
            Some(Step::Transfer) => return transit_line(state, theme, true),
            Some(Step::Verify) => {
                let mut line = transit_line(state, theme, true);
                line.push_span(Span::styled(" · checking sha256", theme.dim));
                return line;
            }
        };
        Line::styled(phrase, theme.text)
    }

    /// What is being transferred, or the server's message of the day before that is known.
    fn offer_line(&self) -> Line<'static> {
        let theme = self.theme;
        let Some(kind) = self.state.offer.as_ref() else {
            return match self.state.motd.as_deref() {
                Some(motd) => Line::from(vec![
                    Span::styled("Server says: ", theme.dim),
                    Span::styled(printable(motd), theme.text),
                ]),
                None => Line::default(),
            };
        };
        let arrow = match self.state.opts.role {
            Role::Send => "↑ ",
            Role::Receive => "↓ ",
        };
        let mut spans = vec![Span::styled(arrow, theme.dim)];
        spans.extend(describe_offer(kind, theme));
        Line::from(spans)
    }

    /// The progress bar and percentage; empty until the transfer has a size.
    fn gauge_line(&self, width: u16) -> Line<'static> {
        let theme = self.theme;
        let progress = &self.state.progress;
        let total = progress.total.max(offer_size(self.state.offer.as_ref()));
        if self.state.is_text() || self.state.offer.is_none() || total == 0 {
            return Line::default();
        }
        let fraction = (progress.done as f64 / total as f64).clamp(0.0, 1.0);
        let percent = format!(" {:>3}%", (fraction * 100.0).floor() as u64);
        let bar_width = usize::from(width).saturating_sub(percent.chars().count());
        let filled = ((bar_width as f64) * fraction).floor() as usize;
        Line::from(vec![
            Span::styled("█".repeat(filled), theme.bar_done),
            Span::styled("░".repeat(bar_width - filled), theme.bar_todo),
            Span::styled(percent, theme.strong),
        ])
    }

    /// `5.5 MiB / 12.3 MiB · 2.9 MiB/s · ETA 0:02`, dropping the least important parts first
    /// when the line would not fit.
    fn stats_line(&self, width: u16) -> Line<'static> {
        let theme = self.theme;
        let progress = &self.state.progress;
        if progress.started.is_none() || self.state.is_text() {
            return Line::default();
        }
        let rate = progress.meter.rate(self.now);
        let mut segments = vec![vec![
            Span::styled(format_bytes(progress.done), theme.strong),
            Span::styled(format!(" / {}", format_bytes(progress.total)), theme.dim),
        ]];
        if let Some(rate) = rate {
            segments.push(vec![Span::styled(format_rate(rate), theme.text)]);
        }
        if let Some(left) = eta(progress.done, progress.total, rate) {
            segments.push(vec![
                Span::styled("ETA ", theme.dim),
                Span::styled(format_clock(left), theme.text),
            ]);
        }
        fit_segments(segments, Span::styled(" · ", theme.dim), width)
    }
}

// ---- Summary ----

/// The compact summary drawn in place of the live panel when the run ends. It is the last
/// frame drawn, so it is what stays in the terminal's scrollback.
pub struct SummaryView<'a> {
    /// The finished state.
    pub state: &'a TuiState,
    /// The styles to draw it with.
    pub theme: &'a Theme,
    /// The instant to draw it at (used only if the state has no finish time).
    pub now: Instant,
}

impl Widget for SummaryView<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let width = area.width;
        let lines = match self.state.outcome.as_ref() {
            Some(Outcome::Done { saved_to, sha256 }) => {
                self.success_lines(saved_to.as_deref(), sha256.as_deref(), width)
            }
            Some(Outcome::Failed(message)) => self.failure_lines(message, width),
            Some(Outcome::Interrupted) => self.failure_lines("Interrupted.", width),
            Some(Outcome::Abandoned) => {
                self.failure_lines("The transfer stopped without saying why.", width)
            }
            None => Vec::new(),
        };
        // Lines are already broken at phrase boundaries; this only catches a single phrase
        // wider than the terminal (a long path or file name).
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .render(area, buf);
    }
}

impl SummaryView<'_> {
    /// `✓ Sent report.pdf · 12.3 MiB`, then the details (time, average speed, transit path,
    /// verified digest) broken between phrases to fit, then where it was saved.
    fn success_lines(
        &self,
        saved_to: Option<&std::path::Path>,
        sha256: Option<&str>,
        width: u16,
    ) -> Vec<Line<'static>> {
        let theme = self.theme;
        let state = self.state;
        let verb = match state.opts.role {
            Role::Send => "Sent ",
            Role::Receive => "Received ",
        };
        let mut headline = vec![Span::styled("✓ ", theme.ok), Span::styled(verb, theme.ok)];
        if let Some(kind) = state.offer.as_ref() {
            headline.extend(describe_offer(kind, theme));
        }
        let mut lines = vec![Line::from(headline)];

        let mut details: Vec<Vec<Span<'static>>> = Vec::new();
        if let Some(duration) = state.transfer_duration(self.now) {
            details.push(vec![Span::styled(format_duration(duration), theme.text)]);
            if let Some(speed) = average_speed(state.progress.done, duration) {
                details.push(vec![Span::styled(
                    format!("{} avg", format_rate(speed)),
                    theme.text,
                )]);
            }
        }
        if state.transit.is_some() {
            // The address alone: Python's `->relay:tcp:` form is for the live view, and would
            // only make the summary wrap.
            details.push(transit_line(state, theme, false).spans);
        }
        if let Some(digest) = sha256 {
            details.push(vec![
                Span::styled("sha256 ", theme.dim),
                Span::styled(short_digest(digest), theme.text),
                Span::styled(" ✓", theme.ok),
            ]);
        }
        lines.extend(wrap_segments(
            details,
            Span::styled(" · ", theme.dim),
            width,
            "  ",
        ));
        if let Some(path) = saved_to {
            let path = Span::styled(printable(&path.display().to_string()), theme.strong);
            let label = vec![Span::styled("saved to", theme.dim)];
            lines.extend(wrap_segments(
                vec![label, vec![path]],
                Span::raw(" "),
                width,
                "  ",
            ));
        }
        lines
    }

    /// The failure in red (one line per line of the message, without the `ERROR:` prefix
    /// the plain renderer keeps for Python's sake), then where and when it stopped.
    fn failure_lines(&self, message: &str, width: u16) -> Vec<Line<'static>> {
        let theme = self.theme;
        let state = self.state;
        let message = message.trim();
        let message = message
            .strip_prefix("ERROR:")
            .map_or(message, str::trim_start);
        // Python breaks its messages for an 80-column terminal; rejoin and wrap for this one,
        // between words, with continuation lines indented under the first.
        let words: Vec<Vec<Span<'static>>> = message
            .split_whitespace()
            .map(|word| vec![Span::styled(printable(word), theme.error)])
            .collect();
        let mut lines = wrap_segments(words, Span::raw(" "), width, "  ");
        if let Some(first) = lines.first_mut() {
            first.spans[0] = Span::styled("✗ ", theme.error);
        }
        let mut context = format!("  after {}", format_clock(state.elapsed(self.now)));
        if let Some(step) = state.current_step() {
            context = format!("  stopped at {} {}", step.label(), context.trim_start());
        }
        lines.push(Line::styled(context, theme.dim));
        lines
    }
}

/// How many rows of `area` the summary actually used: its rendered lines, counted from the
/// buffer so word wrapping is accounted for exactly as ratatui did it. The caller parks the
/// cursor below this row so the shell prompt follows the summary without a gap.
pub fn used_rows(buf: &Buffer, area: Rect) -> u16 {
    (0..area.height)
        .rev()
        .find(|&row| {
            (0..area.width).any(|col| {
                buf.cell((area.x + col, area.y + row))
                    .is_some_and(|cell| !cell.symbol().trim().is_empty())
            })
        })
        .map_or(0, |row| row + 1)
}

// ---- Shared pieces ----

/// The verifier on one row if it fits, otherwise split in two halves over both rows; the label
/// goes first when there is room for it.
fn verifier_lines(verifier: &str, width: usize, theme: &Theme) -> [Line<'static>; 2] {
    const LABEL: &str = "Verifier ";
    let label = Span::styled(LABEL, theme.dim);
    if LABEL.len() + verifier.chars().count() <= width || !verifier.is_ascii() {
        return [
            Line::from(vec![
                label,
                Span::styled(verifier.to_string(), theme.strong),
            ]),
            Line::default(),
        ];
    }
    let (first, second) = verifier.split_at(verifier.len().div_ceil(2));
    let first = Span::styled(first.to_string(), theme.strong);
    let second = Span::styled(second.to_string(), theme.strong);
    if LABEL.len() + first.width() <= width {
        let indent = Span::raw(" ".repeat(LABEL.len()));
        return [
            Line::from(vec![label, first]),
            Line::from(vec![indent, second]),
        ];
    }
    [Line::from(first), Line::from(second)]
}

fn spinner_frame(elapsed: Duration) -> &'static str {
    let frame = (elapsed.as_millis() / SPINNER_FRAME.as_millis()) as usize;
    SPINNER[frame % SPINNER.len()]
}

/// `⚡ direct <-192.168.1.20:52144` or `↻ relay ->relay:tcp:transit.magic-wormhole.io:4001`:
/// the kind as a glyph and word, then Python's own description of the path (the string the
/// plain renderer prints as `Sending (...)..`), or the bare address if there is none.
fn transit_line(state: &TuiState, theme: &Theme, describe: bool) -> Line<'static> {
    let (label, style, address) = match state.transit.as_ref() {
        Some(TransitPath::Direct { peer }) => (
            format!("{DIRECT_GLYPH} direct "),
            theme.direct,
            peer.to_string(),
        ),
        Some(TransitPath::Relay { relay }) => {
            (format!("{RELAY_GLYPH} relay "), theme.relay, relay.clone())
        }
        None => return Line::default(),
    };
    let description = state.transit_description.as_deref().filter(|_| describe);
    let shown = description.unwrap_or(&address);
    Line::from(vec![
        Span::styled(label, style),
        Span::styled(printable(shown), theme.text),
    ])
}

/// `report.pdf · 12.3 MiB`, `photos/ · 4 files · 12.3 MiB`, `text message · 42 bytes`.
fn describe_offer(kind: &OfferKind, theme: &Theme) -> Vec<Span<'static>> {
    let dot = || Span::styled(" · ", theme.dim);
    match kind {
        OfferKind::Text { length } => vec![
            Span::styled("text message", theme.strong),
            dot(),
            Span::styled(plural(*length as u64, "byte"), theme.text),
        ],
        OfferKind::File { name, size } => vec![
            Span::styled(printable(name), theme.strong),
            dot(),
            Span::styled(format_bytes(*size), theme.text),
        ],
        OfferKind::Directory {
            name,
            total_bytes,
            file_count,
            ..
        } => vec![
            Span::styled(format!("{}/", printable(name)), theme.strong),
            dot(),
            Span::styled(plural(*file_count, "file"), theme.text),
            dot(),
            Span::styled(format_bytes(*total_bytes), theme.text),
        ],
        OfferKind::SshKey { key_type } => vec![
            Span::styled("ssh key ", theme.strong),
            Span::styled(format!("({})", printable(key_type)), theme.text),
        ],
    }
}

/// The offer as plain text, `report.pdf · 12.3 MiB`, for prompts written outside the panel
/// (the "accept this?" question). Peer-supplied names are made printable.
pub fn offer_text(kind: &OfferKind) -> String {
    describe_offer(kind, &Theme::new(false))
        .iter()
        .map(|span| span.content.as_ref())
        .collect()
}

/// The byte count the gauge measures against before the first progress event: the zip size for
/// a directory (that is what travels), the file size for a file.
fn offer_size(offer: Option<&OfferKind>) -> u64 {
    match offer {
        Some(OfferKind::File { size, .. }) => *size,
        Some(OfferKind::Directory { zip_size, .. }) => *zip_size,
        _ => 0,
    }
}

/// Text from the peer or the server (file names, relay hints, the MOTD) may carry control
/// characters, and an escape sequence in a cell would be written straight to the terminal;
/// replace them before display. Newlines go too: every row here is a single line.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

fn plural(count: u64, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

/// The host and port of a mailbox URL, for the status line: `relay.magic-wormhole.io:4000`.
fn server_name(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split('/').next().unwrap_or(rest)
}

/// Bytes per second over `duration`, or `None` when the transfer was too quick for the
/// figure to mean anything (a 2 KiB file "at 4 GiB/s").
fn average_speed(bytes: u64, duration: Duration) -> Option<f64> {
    const MIN_MEASURABLE: Duration = Duration::from_millis(100);
    (duration >= MIN_MEASURABLE && bytes > 0).then(|| bytes as f64 / duration.as_secs_f64())
}

/// Lays `segments` out as indented lines no wider than `width`, joining with `separator` and
/// breaking only between segments, so a phrase like `sha256 3f2a…` is never split. A segment
/// wider than a whole line gets a line of its own (and ratatui wraps it).
fn wrap_segments(
    segments: Vec<Vec<Span<'static>>>,
    separator: Span<'static>,
    width: u16,
    indent: &'static str,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let mut line = Line::default();
    for segment in segments {
        let mut candidate = line.clone();
        if candidate.spans.is_empty() {
            candidate.push_span(Span::raw(indent));
        } else {
            candidate.push_span(separator.clone());
        }
        candidate.extend(segment.iter().cloned());
        if candidate.width() <= usize::from(width) || line.spans.is_empty() {
            line = candidate;
            continue;
        }
        lines.push(line);
        line = Line::from(Span::raw(indent));
        line.extend(segment);
    }
    if !line.spans.is_empty() {
        lines.push(line);
    }
    lines
}

/// Joins `segments` with `separator`, keeping as many leading segments as fit in `width`.
fn fit_segments(
    segments: Vec<Vec<Span<'static>>>,
    separator: Span<'static>,
    width: u16,
) -> Line<'static> {
    let mut line = Line::default();
    for segment in segments {
        let mut candidate = line.clone();
        if !candidate.spans.is_empty() {
            candidate.push_span(separator.clone());
        }
        candidate.extend(segment);
        if candidate.width() > usize::from(width) {
            break;
        }
        line = candidate;
    }
    line
}

// ---- QR ----

/// The QR code for `code` as rows of half-block characters, two modules per character cell,
/// with the one-module quiet zone Python's `--qr` uses. The payload `wormhole-transfer:<code>`
/// and the error-correction level (M) match Python's output, so a phone app that scans
/// Python's QR scans ours. `None` if it would not fit the rows budgeted for it.
pub fn qr_lines(code: &str) -> Option<Vec<String>> {
    const QUIET: i32 = 1;
    let qr = QrCode::encode_text(&format!("wormhole-transfer:{code}"), QrCodeEcc::Medium).ok()?;
    let size = qr.size() + QUIET * 2;
    if (size + 1) / 2 > i32::from(QR_ROWS) {
        return None;
    }
    // Light modules (including the quiet zone) are drawn as ink: on a dark terminal that is the
    // light colour, and in colour mode the theme pins white ink on black paper.
    let light = |x: i32, y: i32| {
        let (qx, qy) = (x - QUIET, y - QUIET);
        y < size && !qr.get_module(qx, qy)
    };
    let rows = (0..size)
        .step_by(2)
        .map(|y| {
            (0..size)
                .map(|x| match (light(x, y), light(x, y + 1)) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                })
                .collect()
        })
        .collect();
    Some(rows)
}

fn render_qr(code: &str, area: Rect, buf: &mut Buffer, theme: &Theme) {
    let Some(lines) = qr_lines(code) else { return };
    for (row, line) in (0u16..).zip(lines.iter()) {
        if row >= area.height {
            break;
        }
        buf.set_string(area.x, area.y + row, line, theme.qr);
    }
}
