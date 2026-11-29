//! Drawing: the live screens shown while a transfer runs, and the card that replaces them and
//! stays in scrollback. All are ratatui widgets over a borrowed [`TuiState`], built from the
//! btop-style pieces in `widgets`, so the same code renders into the real terminal and into
//! `TestBackend` for the golden tests.
//!
//! Which screen is up follows from the state alone ([`screen`]), and each screen has its own
//! height ([`live_height`]); the event loop resizes the inline viewport to match, so a
//! transfer takes nine rows rather than the waiting screen's eighteen. Everything is drawn in
//! at most [`MAX_WIDTH`] columns; below [`SIDE_BY_SIDE`] the transfer screen stacks.
//!
//! While the code waits for the peer (sending, or `receive --allocate`), the code and the QR
//! are the hero; the copy keys live in the bottom border:
//!
//! ```text
//! ╭─┐ wormhole-rs ↑ send ┌───────────────────────────────────┐ 0:05 ┌─╮
//! │                                         █▀▀▀▀▀▀▀██▀▀█▀▀██▀▀▀▀▀█▀▀▀ │
//! │     7-crossover-clockwork     copied ✓  █ █▀▀▀█ █▀▀▀▀▀▄ ▄ ▄█▀██ █▀ │
//! │  On the other computer:                 …                          │
//! │  wormhole receive 7-crossover-clockwork                            │
//! │  ✓ mailbox ── ⠋ waiting for the receiver                           │
//! ╰─┐ c copy code · y copy command · or click either ┌─────────────────╯
//! ```
//!
//! From the confirmed key until the end, a file or directory transfer shows the stage line, the
//! throughput graph beside the link panel, and the gauge:
//!
//! ```text
//!  ✓ mailbox ── ✓ peer ── ⚡ direct ── ⠼ transfer ── ○ verify
//! ╭─┐ ↑ send · report.pdf ┌──┐ 10.0 MiB/s ┌─╮ ╭─┐ link ┌───────────┐ 0:18 ┌─╮
//! │                    ⣄ ⢠⣰⣤⣾⣿⣆⣤⣄⢀⣸⣿⣶⣿⣇⡀⣤⣤⣴⣾│ │ path     ⚡ direct            │
//! │                   ⣠⣿⣿⣿⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿│ │ peer     192.168.1.20:52144   │
//! ╰─┐ peak 10.5 MiB/s · avg 9.8 MiB/s ┌────╯ ╰───────────────────────────────╯
//!  ███████████████▊░░░░░░░░░░░░░░░░░░░   41%  5.0 MiB / 12.0 MiB · ETA 0:01
//! ```
//!
//! Everything else (connecting, the receiver waiting for the sender, a text message) is a small
//! status panel: the stage line and a sentence.

use std::time::{Duration, Instant};

use qrcodegen::{QrCode, QrCodeEcc};
use ratatui::buffer::Buffer;
use ratatui::layout::{Position, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Widget;

use super::Role;
use super::meter::{eta, format_bytes, format_clock, format_duration, format_rate, short_digest};
use super::state::{CopyTarget, Outcome, Step, TuiState};
use super::widgets::{
    BrailleGraph, ColorBy, ColorDepth, GradientGauge, Palette, Panel, Ramp, Stage, StageLine,
    StageState, Tone, buffer_to_ansi, spinner_frame,
};
use crate::ui::{OfferKind, TransitPath};

// ---- Geometry ----

/// The widest the TUI draws, whatever the terminal: a wider graph is prettier, but the eye has
/// to travel further between the code, the gauge and the numbers.
pub const MAX_WIDTH: u16 = 100;

/// Below this width the transfer screen stacks its panels instead of putting them side by side.
pub const SIDE_BY_SIDE: u16 = 80;

/// The link panel's width when it sits beside the graph.
const LINK_PANEL: u16 = 42;

/// Rows of the graph panel (border included), side by side and stacked.
const GRAPH_ROWS_WIDE: u16 = 7;
const GRAPH_ROWS_NARROW: u16 = 6;

/// The transfer screen: stage line, graph panel, gauge (and, stacked, the link line).
const TRANSFER_ROWS: u16 = 9;

/// The narrowest text column worth keeping beside a QR code on the waiting screen: the
/// command for the peer (38 cells with a three-word code) and the stage line must fit.
const WAITING_TEXT: u16 = 42;

/// Rows budgeted for the QR code. A three-word code (`wormhole-transfer:` + ~25 characters)
/// needs version 3 (29 modules, 16 rows with the quiet zone); 18 rows also fits version 4,
/// which covers codes made with `--code-length 4`. A larger QR is skipped rather than clipped:
/// a partial QR code does not scan.
const QR_ROWS: u16 = 18;

/// The label column of the link panel's key/value rows.
const LABEL: usize = 9;

/// How long "copied ✓" stays beside whatever was copied.
pub const COPIED_FLASH: Duration = Duration::from_millis(1500);

/// The area actually drawn in: the viewport's left [`MAX_WIDTH`] columns.
fn frame(area: Rect) -> Rect {
    Rect {
        width: area.width.min(MAX_WIDTH),
        ..area
    }
}

// ---- Which screen ----

/// What the TUI is showing, decided by the state alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// A small panel: connecting, the receiver waiting for the sender, a text message.
    Status,
    /// The code (and QR) waiting for the peer, when the code is ours to pass on.
    Waiting,
    /// A file or directory from the confirmed key to the end: graph, link panel, gauge.
    Transfer,
    /// The green card left in scrollback.
    Done,
    /// The red card left in scrollback (failure, Ctrl-C, or a producer that vanished).
    Failed,
}

/// The screen `state` calls for.
pub fn screen(state: &TuiState) -> Screen {
    match state.outcome {
        Some(Outcome::Done { .. }) => Screen::Done,
        Some(_) => Screen::Failed,
        None if state.waiting_for_peer() && state.copy_text(CopyTarget::Code).is_some() => {
            Screen::Waiting
        }
        None if state.key_confirmed && !state.is_text() => Screen::Transfer,
        None => Screen::Status,
    }
}

/// The rows the current screen needs in a terminal `width` columns wide: the height the event
/// loop gives the inline viewport. The terminal may be shorter; every screen copes with less.
pub fn live_height(state: &TuiState, width: u16) -> u16 {
    let width = width.min(MAX_WIDTH);
    match screen(state) {
        Screen::Status => status_lines(state, state.started, width, &mono()).len() as u16 + 2,
        Screen::Waiting => waiting_height(state, width),
        Screen::Transfer => TRANSFER_ROWS,
        Screen::Done | Screen::Failed => summary_height(state, width),
    }
}

/// The rows the end-of-run card needs at `width` columns.
pub fn summary_height(state: &TuiState, width: u16) -> u16 {
    let width = width.min(MAX_WIDTH);
    let now = state.finished.unwrap_or(state.started);
    let card = Card::for_state(state, now, width, &mono());
    card.lines.len() as u16 + u16::from(card.sparkline) + 2
}

/// A palette used only to measure (line counts do not depend on colour).
fn mono() -> Palette {
    Palette::new(ColorDepth::Mono)
}

// ---- Clickable regions ----

/// Where the copyable things sit on the waiting screen, in absolute terminal cells. Computed
/// by the renderer and again by the event loop to turn a click into a [`CopyTarget`], so what
/// is clickable is exactly what is drawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveLayout {
    /// The code badge (slab), when the code is ours to copy.
    pub code: Option<Rect>,
    /// The row(s) telling the peer what to type, when there is a command to copy.
    pub command: Option<Rect>,
    /// The QR code itself, when drawn.
    pub qr: Option<Rect>,
}

impl LiveLayout {
    /// What a click at (`column`, `row`) copies, if anything.
    pub fn hit(&self, column: u16, row: u16) -> Option<CopyTarget> {
        let inside = |rect: &Rect| rect.contains(Position::new(column, row));
        if self.code.as_ref().is_some_and(inside) {
            Some(CopyTarget::Code)
        } else if self.command.as_ref().is_some_and(inside) {
            Some(CopyTarget::Command)
        } else {
            None
        }
    }
}

/// The copyable regions for `state` drawn into `area` (the inline viewport). Empty except on
/// the waiting screen.
pub fn live_layout(state: &TuiState, area: Rect) -> LiveLayout {
    if screen(state) != Screen::Waiting {
        return LiveLayout {
            code: None,
            command: None,
            qr: None,
        };
    }
    WaitingLayout::new(state, frame(area), &mono()).clickable()
}

// ---- Live view ----

/// The live screens: whichever [`screen`] the state calls for.
pub struct LiveView<'a> {
    /// The state to draw.
    pub state: &'a TuiState,
    /// The instant to draw it at (spinner frame, elapsed time, speed decay).
    pub now: Instant,
}

impl Widget for LiveView<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let area = frame(area.intersection(buf.area));
        let palette = self.state.opts.palette();
        match screen(self.state) {
            Screen::Status => self.render_status(area, buf, &palette),
            Screen::Waiting => self.render_waiting(area, buf, &palette),
            Screen::Transfer => self.render_transfer(area, buf, &palette),
            Screen::Done | Screen::Failed => SummaryView {
                state: self.state,
                now: self.now,
            }
            .render(area, buf),
        }
    }
}

impl LiveView<'_> {
    /// `wormhole-rs ↑ send` on the left of the top border, the elapsed time on the right.
    fn titled_panel(&self, palette: &Palette) -> Panel<'static> {
        Panel::new(*palette)
            .title(brand(self.state, palette))
            .title_right(Span::styled(
                format_clock(self.state.elapsed(self.now)),
                palette.tone(Tone::Dim),
            ))
    }

    fn render_status(&self, area: Rect, buf: &mut Buffer, palette: &Palette) {
        self.titled_panel(palette).render(area, buf);
        let inner = Panel::inner(area);
        let (x, width) = (inner.x + 1, inner.width.saturating_sub(2));
        let lines = status_lines(self.state, self.now, width, palette);
        for (y, line) in (inner.y..inner.bottom()).zip(lines) {
            put(buf, x, y, width, &line);
        }
    }

    // ---- Waiting for the peer ----

    fn render_waiting(&self, area: Rect, buf: &mut Buffer, palette: &Palette) {
        let state = self.state;
        let layout = WaitingLayout::new(state, area, palette);
        let mut panel = self.titled_panel(palette);
        let flash = self.flash_spot(&layout);
        if let Some(hint) = layout.footer.clone() {
            panel = panel.footer(hint);
        }
        if flash == Some(FlashSpot::Footer) {
            panel = panel.footer(Span::styled("copied ✓", palette.tone(Tone::Ok)));
        }
        panel.render(area, buf);

        let text = layout.text;
        for &(slot, y) in &layout.rows {
            let line = match slot {
                Slot::Air | Slot::Slab(_) => continue,
                Slot::Label => Line::styled("On the other computer:", palette.tone(Tone::Dim)),
                Slot::Command(row) => layout.command[usize::from(row)].clone(),
                Slot::Stage => {
                    let waiting = match state.opts.role {
                        Role::Send => "waiting for the receiver",
                        Role::Receive => "waiting for the sender",
                    };
                    // "waiting" alone when the whole phrase would be clipped.
                    let long = "✓ mailbox ── ⠋ ".chars().count() + waiting.chars().count();
                    let waiting = if long <= usize::from(text.width) || text.width >= 36 {
                        waiting
                    } else {
                        "waiting"
                    };
                    let stages = [
                        Stage::new("mailbox", StageState::Done),
                        Stage::new(waiting, StageState::Active),
                    ];
                    let seconds = state.elapsed(self.now).as_secs_f64();
                    stage_line_owned(StageLine::new(&stages, *palette, seconds).fitted(text.width))
                }
                Slot::Motd => motd_line(state, palette),
            };
            put(buf, text.x, y, text.width, &line);
        }
        self.render_slab(&layout, buf, palette);
        if let Some(FlashSpot::At(x, y)) = flash {
            put(
                buf,
                x,
                y,
                8,
                &Line::styled("copied ✓", palette.tone(Tone::Ok)),
            );
        }
        if let (Some((qr_area, lines)), Some(code)) = (&layout.qr, state.code.as_deref()) {
            render_qr(code, lines, *qr_area, buf, palette);
        }
    }

    /// The code as a three-row slab of background colour (reverse video without colour). The
    /// padding is spaces, so a triple-click copy picks up the code and nothing else. Once the
    /// peer has joined the code no longer needs to shout, but by then this screen is gone.
    fn render_slab(&self, layout: &WaitingLayout, buf: &mut Buffer, palette: &Palette) {
        let style = palette.tone(Tone::Slab);
        let text = slab_text(self.state, layout.text.width);
        let blank = " ".repeat(text.chars().count());
        for &(slot, y) in &layout.rows {
            let Slot::Slab(index) = slot else { continue };
            let row = if index == 1 { &text } else { &blank };
            put(
                buf,
                layout.text.x,
                y,
                layout.slab_width,
                &Line::styled(row.clone(), style),
            );
        }
    }

    /// Where "copied ✓" goes, while it shows: right of the badge or after the command, or in
    /// the bottom border when neither has room.
    fn flash_spot(&self, layout: &WaitingLayout) -> Option<FlashSpot> {
        const FLASH_WIDTH: u16 = 8;
        let (target, at) = self.state.copied?;
        if self.now.saturating_duration_since(at) >= COPIED_FLASH {
            return None;
        }
        let clickable = layout.clickable();
        let fits = |x: u16| x + FLASH_WIDTH <= layout.text.right();
        let spot = match target {
            CopyTarget::Code => clickable
                .code
                .and_then(|slab| Some((slab.right() + 2, layout.row(Slot::Slab(1))?))),
            CopyTarget::Command => clickable.command.map(|rows| {
                let last = layout.command.len().saturating_sub(1);
                let width = layout.command.get(last).map_or(0, Line::width) as u16;
                (layout.text.x + width + 2, rows.bottom() - 1)
            }),
        };
        Some(match spot.filter(|&(x, _)| fits(x)) {
            Some((x, y)) => FlashSpot::At(x, y),
            None => FlashSpot::Footer,
        })
    }

    // ---- Transfer ----

    fn render_transfer(&self, area: Rect, buf: &mut Buffer, palette: &Palette) {
        let state = self.state;
        let ramp = match state.transit {
            Some(TransitPath::Relay { .. } | TransitPath::Tor { .. }) => Ramp::Relay,
            _ => Ramp::Direct,
        };
        let graph_palette = palette.with_ramp(ramp);
        let stages = progress_stages(state);
        let seconds = state.elapsed(self.now).as_secs_f64();
        let width = area.width.saturating_sub(1);
        let line = StageLine::new(&stages, *palette, seconds).fitted(width);
        put(buf, area.x + 1, area.y, width, &line);

        let (graph, below) = if area.width >= SIDE_BY_SIDE {
            let graph_width = area.width - LINK_PANEL - 1;
            let graph = Rect::new(area.x, area.y + 1, graph_width, GRAPH_ROWS_WIDE);
            let link = Rect::new(graph.right() + 1, graph.y, LINK_PANEL, GRAPH_ROWS_WIDE);
            self.render_link(link, buf, palette);
            (graph, None)
        } else {
            let graph = Rect::new(area.x, area.y + 1, area.width, GRAPH_ROWS_NARROW);
            (graph, Some(graph.bottom() + 1))
        };
        let title = GraphTitle::new(state, self.now, graph.width);
        self.render_graph(graph, &title, buf, palette, &graph_palette);
        let rate = title.rate_moved.as_deref();
        self.render_gauge(
            area.x,
            graph.bottom(),
            area.width,
            rate,
            buf,
            palette,
            &graph_palette,
        );
        if let Some(y) = below {
            put(buf, area.x + 1, y, width, &self.link_line(palette, width));
        }
    }

    /// The throughput graph, titled with what is moving and the current speed, peak and
    /// average in its bottom border. Before the first byte it says what it is waiting for.
    fn render_graph(
        &self,
        area: Rect,
        title: &GraphTitle,
        buf: &mut Buffer,
        palette: &Palette,
        graph: &Palette,
    ) {
        let state = self.state;
        let progress = &state.progress;
        let mut spans = vec![Span::styled(role_arrow(state), palette.tone(Tone::Accent))];
        if let Some(name) = title.name.clone() {
            spans.push(Span::styled(" · ", palette.tone(Tone::Dim)));
            spans.push(Span::styled(name, palette.tone(Tone::Strong)));
        }
        let mut panel = Panel::new(*palette).title(Line::from(spans));
        if let Some(rate) = title.rate.clone() {
            panel = panel.title_right(Span::styled(rate, palette.tone(Tone::Strong)));
        }
        let room = usize::from(area.width).saturating_sub(BORDER_LABEL_COST);
        if let Some(footer) = self.graph_footer(room) {
            panel = panel.footer(Span::styled(footer, palette.tone(Tone::Dim)));
        }
        panel.render(area, buf);
        let inner = Panel::inner(area);
        if progress.started.is_none() {
            let phrase = status_phrase(state, inner.width);
            let seconds = state.elapsed(self.now).as_secs_f64();
            let line = Line::from(vec![
                Span::styled(spinner_frame(seconds), palette.tone(Tone::Active)),
                Span::styled(format!(" {phrase}"), palette.tone(Tone::Dim)),
            ]);
            let y = inner.y + inner.height.saturating_sub(1) / 2;
            put(buf, inner.x + 1, y, inner.width.saturating_sub(1), &line);
            return;
        }
        let samples = progress.history.samples();
        // Headroom above the peak so the graph never pins to the border.
        let scale = progress.history.peak() * 1.15;
        BrailleGraph::new(&samples, scale, *graph).render(inner, buf);
    }

    /// `peak 10.5 MiB/s · avg 9.8 MiB/s` (or just the average) in at most `room` cells, once
    /// there is something to report.
    fn graph_footer(&self, room: usize) -> Option<String> {
        let state = self.state;
        let average = state.average_speed(self.now)?;
        let peak = peak_speed(state, Some(average));
        let both = format!("peak {} · avg {}", format_rate(peak), format_rate(average));
        let average = format!("avg {}", format_rate(average));
        [both, average]
            .into_iter()
            .skip(usize::from(peak <= 0.0))
            .find(|text| text.chars().count() <= room)
    }

    /// The link panel: path, peer (or relay), code, verifier (or key), mailbox.
    fn render_link(&self, area: Rect, buf: &mut Buffer, palette: &Palette) {
        let state = self.state;
        Panel::new(*palette)
            .title(Span::styled("link", palette.tone(Tone::Accent)))
            .title_right(Span::styled(
                format_clock(state.elapsed(self.now)),
                palette.tone(Tone::Dim),
            ))
            .render(area, buf);
        let inner = Panel::inner(area);
        // Values are shortened in the middle to fit (an IPv6 peer keeps its port).
        let room = usize::from(inner.width).saturating_sub(1 + LABEL);
        let dim = |text: String| {
            vec![Span::styled(
                ellipsize(&text, room),
                palette.tone(Tone::Dim),
            )]
        };
        let (peer_label, peer) = match &state.transit {
            Some(TransitPath::Direct { peer }) => ("peer", peer.to_string()),
            Some(TransitPath::Relay { relay }) => ("via", relay_address(relay)),
            Some(TransitPath::Tor { via_relay, address }) => (
                if *via_relay { "via" } else { "peer" },
                relay_address(address),
            ),
            None => ("peer", "—".to_string()),
        };
        let peer_tone = if state.transit.is_some() {
            Tone::Text
        } else {
            Tone::Dim
        };
        let rows = [
            key_value(palette, "path", self.path_spans(palette)),
            key_value(
                palette,
                peer_label,
                vec![Span::styled(
                    ellipsize(&peer, room),
                    palette.tone(peer_tone),
                )],
            ),
            key_value(palette, "code", dim(state.code.clone().unwrap_or_default())),
            self.key_row(palette),
            key_value(
                palette,
                "mailbox",
                dim(state
                    .mailbox_url
                    .as_deref()
                    .map(server_name)
                    .unwrap_or("—")
                    .to_string()),
            ),
        ];
        let width = inner.width.saturating_sub(1);
        for (y, line) in (inner.y..inner.bottom()).zip(rows) {
            put(buf, inner.x + 1, y, width, &line);
        }
    }

    /// `⚡ direct` / `↻ relay` / `↻ tor → relay` / `↻ tor → peer`, or a spinner while transit is still being negotiated.
    fn path_spans(&self, palette: &Palette) -> Vec<Span<'static>> {
        let glyphs = self.state.opts.glyphs;
        match self.state.transit {
            Some(TransitPath::Direct { .. }) => vec![Span::styled(
                format!("{} direct", glyphs.direct),
                palette.tone(Tone::Direct),
            )],
            Some(TransitPath::Relay { .. }) => vec![Span::styled(
                format!("{} relay", glyphs.relay),
                palette.tone(Tone::Relay),
            )],
            Some(TransitPath::Tor { via_relay, .. }) => vec![Span::styled(
                format!("{} {}", glyphs.relay, tor_label(via_relay)),
                palette.tone(Tone::Relay),
            )],
            None => {
                let seconds = self.state.elapsed(self.now).as_secs_f64();
                vec![
                    Span::styled(spinner_frame(seconds), palette.tone(Tone::Active)),
                    Span::styled(" connecting", palette.tone(Tone::Dim)),
                ]
            }
        }
    }

    /// The verifier with `--verify` (shortened to fit: the full one is in the prompt that asks
    /// about it), otherwise just that the key is confirmed.
    fn key_row(&self, palette: &Palette) -> Line<'static> {
        let state = self.state;
        match state.verifier.as_deref().filter(|_| state.opts.verify) {
            Some(verifier) => key_value(
                palette,
                "verifier",
                vec![Span::styled(
                    short_verifier(verifier),
                    palette.tone(Tone::Text),
                )],
            ),
            None => key_value(
                palette,
                "key",
                vec![Span::styled("✓ confirmed", palette.tone(Tone::Ok))],
            ),
        }
    }

    /// The link panel squeezed onto one line, for the stacked layout.
    fn link_line(&self, palette: &Palette, width: u16) -> Line<'static> {
        let state = self.state;
        let mut path = self.path_spans(palette);
        match &state.transit {
            Some(TransitPath::Direct { peer }) => {
                path.push(Span::styled(format!(" {peer}"), palette.tone(Tone::Text)));
            }
            Some(TransitPath::Relay { relay } | TransitPath::Tor { address: relay, .. }) => {
                let relay = format!(" {}", relay_address(relay));
                path.push(Span::styled(relay, palette.tone(Tone::Text)));
            }
            None => {}
        }
        let key = match state.verifier.as_deref().filter(|_| state.opts.verify) {
            Some(verifier) => vec![
                Span::styled("verifier ", palette.tone(Tone::Dim)),
                Span::styled(short_verifier(verifier), palette.tone(Tone::Text)),
            ],
            None => vec![Span::styled("key ✓", palette.tone(Tone::Ok))],
        };
        fit_segments(vec![path, key], dot(palette), width)
    }

    /// `████████▌░░░░  41%  5.0 MiB / 12.0 MiB · ETA 0:01`, the numbers dropping their least
    /// important parts first when the row is narrow.
    #[allow(clippy::too_many_arguments)]
    fn render_gauge(
        &self,
        x: u16,
        y: u16,
        width: u16,
        rate: Option<&str>,
        buf: &mut Buffer,
        palette: &Palette,
        graph: &Palette,
    ) {
        let state = self.state;
        let progress = &state.progress;
        let total = progress.total.max(offer_size(state.offer.as_ref()));
        let ratio = if total == 0 {
            0.0
        } else {
            (progress.done as f64 / total as f64).clamp(0.0, 1.0)
        };
        let percent = Span::styled(
            format!("{:>4}%", (ratio * 100.0).floor() as u64),
            palette.tone(Tone::Strong),
        );
        let amounts = (total > 0).then(|| {
            Span::styled(
                format!(
                    "  {} / {}",
                    format_bytes(progress.done),
                    format_bytes(total)
                ),
                palette.tone(Tone::Dim),
            )
        });
        let tail = if state.current_step() == Some(Step::Verify) {
            Some("checking sha256".to_string())
        } else {
            let rate = progress.meter.rate(self.now);
            eta(progress.done, progress.total, rate)
                .map(|left| format!("ETA {}", format_clock(left)))
        }
        .map(|tail| Span::styled(format!(" · {tail}"), palette.tone(Tone::Dim)));

        /// The gauge is not worth drawing narrower than this.
        const MIN_GAUGE: u16 = 10;
        // The current speed is here only when the graph's title had no room for it.
        let rate = rate.map(|rate| Span::styled(format!(" · {rate}"), palette.tone(Tone::Text)));
        // A moved speed outranks the ETA: it is shown nowhere else.
        let candidates = [
            [
                Some(percent.clone()),
                amounts.clone(),
                rate.clone(),
                tail.clone(),
            ],
            [Some(percent.clone()), amounts.clone(), rate, None],
            [Some(percent.clone()), amounts.clone(), tail, None],
            [Some(percent.clone()), amounts, None, None],
            [Some(percent), None, None, None],
        ];
        let inner = width.saturating_sub(1);
        let stats = candidates
            .into_iter()
            .map(|spans| Line::from(spans.into_iter().flatten().collect::<Vec<_>>()))
            .find(|line| line.width() as u16 + 2 + MIN_GAUGE <= inner)
            .unwrap_or_default();
        let stats_width = stats.width() as u16;
        let gauge_width = inner.saturating_sub(stats_width + 2);
        GradientGauge::new(ratio, *graph).render(Rect::new(x + 1, y, gauge_width, 1), buf);
        put(buf, x + 1 + gauge_width + 1, y, stats_width + 1, &stats);
    }
}

/// Cells a border label costs beyond its text: two of border kept at each corner, plus `┐ `
/// and ` ┌` around the text (see `Panel`).
const BORDER_LABEL_COST: usize = 8;

/// What the graph panel's top border says. The name comes first: when the name and the
/// current speed do not both fit, the speed moves down to the gauge row, and a name too long
/// even alone is shortened in the middle (keeping its extension).
struct GraphTitle {
    /// The file or folder name, possibly shortened; `None` before the offer or when there is
    /// no room for even a few characters of it.
    name: Option<String>,
    /// The current speed, when it fits in the title.
    rate: Option<String>,
    /// The current speed, when it did not fit and the gauge row shows it instead.
    rate_moved: Option<String>,
}

impl GraphTitle {
    fn new(state: &TuiState, now: Instant, width: u16) -> Self {
        /// Fewer characters than this of a name say nothing.
        const MIN_NAME: usize = 4;
        let rate = state.progress.meter.rate(now).map(format_rate);
        let width = usize::from(width);
        // Everything in display columns, as `Panel` measures it: a CJK name is twice as wide
        // as its character count.
        let left = columns(role_arrow(state)) + BORDER_LABEL_COST;
        let right = rate
            .as_ref()
            .map_or(0, |r| columns(r) + BORDER_LABEL_COST - 4);
        let Some(name) = state.offer.as_ref().map(offer_name) else {
            return Self::split(None, rate, left + right < width);
        };
        let separator = columns(" · ");
        let with_name = left + separator + columns(&name);
        if with_name + right < width {
            return Self::split(Some(name), rate, true);
        }
        // A shortened name beside the speed, while that still leaves a useful part of it;
        // otherwise the name alone (shortened if need be) and the speed on the gauge row.
        /// The least of a name worth keeping beside the speed.
        const MIN_NAME_WITH_RATE: usize = 12;
        let room_with_rate = width.saturating_sub(left + separator + right + 1);
        if rate.is_some() && room_with_rate >= MIN_NAME_WITH_RATE {
            return Self::split(Some(ellipsize(&name, room_with_rate)), rate, true);
        }
        let room = width.saturating_sub(left + separator);
        let name = (room >= MIN_NAME).then(|| ellipsize(&name, room));
        Self::split(name, rate, false)
    }

    fn split(name: Option<String>, rate: Option<String>, rate_fits: bool) -> Self {
        let (rate, rate_moved) = if rate_fits {
            (rate, None)
        } else {
            (None, rate)
        };
        Self {
            name,
            rate,
            rate_moved,
        }
    }
}

/// Where the copy flash is drawn this frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlashSpot {
    /// At this cell, beside what was copied.
    At(u16, u16),
    /// In place of the copy hint in the bottom border.
    Footer,
}

// ---- Waiting layout ----

/// What one row of the waiting screen's text column holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    /// Breathing room; the first thing dropped when the viewport is short.
    Air,
    /// One of the code slab's three rows (0 is the top).
    Slab(u16),
    /// "On the other computer:".
    Label,
    /// A row of the command the peer should type (it may need two).
    Command(u16),
    /// `✓ mailbox ── ⠋ waiting for the receiver`.
    Stage,
    /// The server's message of the day, when it sent one.
    Motd,
}

/// Where everything on the waiting screen goes, for one area.
struct WaitingLayout {
    /// The text column (left of the QR, inside the border and padding).
    text: Rect,
    /// Each row's content and its absolute row.
    rows: Vec<(Slot, u16)>,
    /// The badge's width in cells.
    slab_width: u16,
    /// The command for the peer, fitted to the column: one or two rows.
    command: Vec<Line<'static>>,
    /// The QR code and its rows, when it fits.
    qr: Option<(Rect, Vec<String>)>,
    /// The copy hint for the bottom border, when copying is on offer.
    footer: Option<Line<'static>>,
}

impl WaitingLayout {
    fn new(state: &TuiState, area: Rect, palette: &Palette) -> Self {
        let inner = Panel::inner(area);
        let pad = if inner.width >= 40 { 2 } else { 1 };
        let qr = waiting_qr(state, inner, pad);
        let text_x = inner.x + pad;
        let text_width = match &qr {
            Some((qr_area, _)) => qr_area.x.saturating_sub(text_x + 1),
            None => inner.width.saturating_sub(2 * pad),
        };
        let command = command_lines(state, text_width, palette);
        let slots = waiting_slots(state, command.len(), inner.height);
        let spare = inner.height.saturating_sub(slots.len() as u16);
        let top = inner.y + if qr.is_some() { spare / 2 } else { 0 };
        let rows = slots.into_iter().zip(top..).collect();
        let slab_width = (slab_text(state, text_width).chars().count() as u16).min(text_width);
        Self {
            text: Rect::new(text_x, inner.y, text_width, inner.height),
            rows,
            slab_width,
            command,
            qr,
            footer: copy_hint(state, area.width.saturating_sub(6), palette),
        }
    }

    fn row(&self, slot: Slot) -> Option<u16> {
        self.rows.iter().find(|(s, _)| *s == slot).map(|(_, y)| *y)
    }

    /// The badge and the command rows, as far as they are on screen and copyable.
    fn clickable(&self) -> LiveLayout {
        let slab_rows: Vec<u16> = self
            .rows
            .iter()
            .filter(|(slot, _)| matches!(slot, Slot::Slab(_)))
            .map(|(_, y)| *y)
            .collect();
        let code = slab_rows
            .first()
            .map(|&top| Rect::new(self.text.x, top, self.slab_width, slab_rows.len() as u16));
        let command_rows: Vec<u16> = self
            .rows
            .iter()
            .filter(|(slot, _)| matches!(slot, Slot::Command(_)))
            .map(|(_, y)| *y)
            .collect();
        let command = command_rows
            .first()
            .map(|&top| Rect::new(self.text.x, top, self.text.width, command_rows.len() as u16));
        LiveLayout {
            code,
            command,
            qr: self.qr.as_ref().map(|(rect, _)| *rect),
        }
    }
}

/// The waiting screen's rows top to bottom, fitted to `height`: air is dropped first (above
/// the stage line, then above the label, then under the border), and only then is content
/// clipped from the bottom.
fn waiting_slots(state: &TuiState, command_rows: usize, height: u16) -> Vec<Slot> {
    use Slot::*;
    // (slot, drop rank): rank 0 is content; higher ranks survive longer.
    let mut rows = vec![(Air, 3), (Slab(0), 0), (Slab(1), 0), (Slab(2), 0), (Air, 2)];
    if command_rows > 0 {
        rows.push((Label, 0));
        rows.extend((0..command_rows as u16).map(|row| (Command(row), 0)));
    }
    rows.extend([(Air, 1), (Stage, 0)]);
    if state.motd.is_some() {
        rows.push((Motd, 0));
    }
    for rank in 1..=3 {
        if rows.len() <= usize::from(height) {
            break;
        }
        rows.retain(|&(_, r)| r != rank);
    }
    rows.truncate(usize::from(height));
    rows.into_iter().map(|(slot, _)| slot).collect()
}

/// The waiting screen's height at `width`: its text rows, or the QR's if taller, plus border.
fn waiting_height(state: &TuiState, width: u16) -> u16 {
    let area = Rect::new(0, 0, width, u16::MAX / 2);
    let inner = Panel::inner(area);
    let pad = if inner.width >= 40 { 2 } else { 1 };
    let qr_rows = waiting_qr(state, inner, pad).map_or(0, |(rect, _)| rect.height);
    let text_width = inner.width.saturating_sub(2 * pad);
    let command = command_lines(state, text_width, &mono()).len();
    let text_rows = waiting_slots(state, command, u16::MAX).len() as u16;
    text_rows.max(qr_rows) + 2
}

/// The QR for the code against the panel's right edge (one cell of margin), when `--qr` asks
/// for it, the code has one, and both it and a usable text column fit in `inner`. A QR that
/// would be clipped is not drawn: half a QR code does not scan.
fn waiting_qr(state: &TuiState, inner: Rect, pad: u16) -> Option<(Rect, Vec<String>)> {
    let code = state.code.as_deref().filter(|_| state.opts.shows_qr())?;
    let lines = qr_lines(code)?;
    let width = lines.first().map_or(0, |line| line.chars().count()) as u16;
    let height = lines.len() as u16;
    let room = inner.width.saturating_sub(pad + 1);
    if room < WAITING_TEXT + 1 + width || inner.height < height {
        return None;
    }
    let rect = Rect::new(
        inner.right() - 1 - width,
        inner.y + (inner.height - height) / 2,
        width,
        height,
    );
    Some((rect, lines))
}

/// The code with three cells of slab either side (none when the column is too narrow for
/// them).
fn slab_text(state: &TuiState, width: u16) -> String {
    /// Columns of slab either side of the code.
    const PAD: usize = 3;
    let code = state.code.as_deref().unwrap_or_default();
    let pad = if code.chars().count() + PAD * 2 <= usize::from(width) {
        PAD
    } else {
        0
    };
    format!("{}{code}{}", " ".repeat(pad), " ".repeat(pad))
}

/// The command the peer should type, as it fits `width`: whole on one row; else broken before
/// the code onto two; else with `<code>` standing in for the code (which is on the badge right
/// above it), on one row or two. Nothing when there is nobody to instruct.
fn command_lines(state: &TuiState, width: u16, palette: &Palette) -> Vec<Line<'static>> {
    let Some(command) = state.peer_command() else {
        return Vec::new();
    };
    let code = state.code.as_deref().unwrap_or_default();
    let text = palette.tone(Tone::Text);
    let width = usize::from(width);
    // No code in the command (`wormhole receive -0`): nothing to emphasise or stand in for.
    let Some((before, after)) = command.split_once(code).filter(|_| !code.is_empty()) else {
        return wrap_words(&command, width)
            .into_iter()
            .map(|row| Line::styled(row, text))
            .collect();
    };
    let short_after = after.replace("<filename>", "<file>");
    let forms = [
        (
            Span::styled(code.to_string(), palette.tone(Tone::Strong)),
            after,
        ),
        (
            Span::styled("<code>", palette.tone(Tone::Dim)),
            short_after.as_str(),
        ),
    ];
    for (code_span, after) in &forms {
        let one = Line::from(vec![
            Span::styled(before.to_string(), text),
            code_span.clone(),
            Span::styled(after.to_string(), text),
        ]);
        if one.width() <= width {
            return vec![one];
        }
        let first = Line::styled(before.trim_end().to_string(), text);
        let second = Line::from(vec![
            code_span.clone(),
            Span::styled(after.to_string(), text),
        ]);
        if first.width() <= width && second.width() <= width {
            return vec![first, second];
        }
    }
    let first = Line::styled(before.trim_end().to_string(), text);
    let second = Line::from(vec![
        forms[1].0.clone(),
        Span::styled(short_after.clone(), text),
    ]);
    vec![first, second]
}

/// `text` broken between words into rows of at most `width` (a word longer than that gets a
/// row of its own and is clipped when drawn).
fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let mut rows: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        match rows.last_mut() {
            Some(row) if row.chars().count() + 1 + word.chars().count() <= width => {
                row.push(' ');
                row.push_str(word);
            }
            _ => rows.push(word.to_string()),
        }
    }
    rows
}

/// `c copy code · y copy command · or click either` (or as much as fits `width`), while the
/// panel offers copying.
fn copy_hint(state: &TuiState, width: u16, palette: &Palette) -> Option<Line<'static>> {
    if !state.offers_copy() {
        return None;
    }
    let key = |key: &'static str, what: &'static str| {
        vec![
            Span::styled(key, palette.tone(Tone::Strong)),
            Span::styled(what, palette.tone(Tone::Dim)),
        ]
    };
    let mut long = vec![key("c", " copy code"), key("y", " copy command")];
    if state.mouse {
        long.push(vec![Span::styled(
            "or click either",
            palette.tone(Tone::Dim),
        )]);
    }
    let short = vec![key("c", " code"), key("y", " command")];
    let separator = || Span::styled(" · ", palette.tone(Tone::Dim));
    let long = fit_segments(long, separator(), width);
    if long.width() > 0 && long.spans.len() >= 4 {
        return Some(long);
    }
    Some(fit_segments(short, separator(), width))
}

// ---- Status panel ----

/// The status panel's rows: the stage line, what is happening, and what is being sent and
/// the server's message when known.
fn status_lines(
    state: &TuiState,
    now: Instant,
    width: u16,
    palette: &Palette,
) -> Vec<Line<'static>> {
    let stages = progress_stages(state);
    let seconds = state.elapsed(now).as_secs_f64();
    let stage_line = StageLine::new(&stages, *palette, seconds).fitted(width);
    let mut lines = vec![stage_line_owned(stage_line)];
    let phrase = status_phrase(state, width);
    let mut status = vec![Span::styled(phrase, palette.tone(Tone::Text))];
    let receiver_waiting = state.opts.role == Role::Receive && state.waiting_for_peer();
    if let (true, Some(code)) = (receiver_waiting, state.code.as_deref()) {
        status = vec![
            Span::styled("code ", palette.tone(Tone::Dim)),
            Span::styled(code.to_string(), palette.tone(Tone::Strong)),
            Span::styled(" · waiting for the sender", palette.tone(Tone::Dim)),
        ];
    }
    lines.push(Line::from(status));
    if let Some(kind) = state.offer.as_ref() {
        let mut spans = vec![Span::styled(
            format!("{} ", role_arrow(state)),
            palette.tone(Tone::Dim),
        )];
        spans.extend(describe_offer(kind, palette));
        lines.push(Line::from(spans));
    }
    if state.motd.is_some() {
        lines.push(motd_line(state, palette));
    }
    lines
}

/// A stage line with its borrowed labels made owned, so it can outlive the stages.
fn stage_line_owned(line: Line<'_>) -> Line<'static> {
    Line::from(
        line.spans
            .into_iter()
            .map(|span| Span::styled(span.content.into_owned(), span.style))
            .collect::<Vec<_>>(),
    )
}

/// What is happening right now, in a few words.
fn status_phrase(state: &TuiState, width: u16) -> String {
    let sending = state.opts.role == Role::Send;
    match state.current_step() {
        None => "Done".to_string(),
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
            "waiting for the receiver to accept".to_string()
        }
        Some(Step::Transit) => "opening a transit connection".to_string(),
        Some(Step::Transfer) if state.is_text() && sending => "Sending the message".to_string(),
        Some(Step::Transfer) if state.is_text() => "Receiving the message".to_string(),
        Some(Step::Transfer) => "transferring".to_string(),
        Some(Step::Verify) => "checking sha256".to_string(),
    }
}

/// `Server says: …`.
fn motd_line(state: &TuiState, palette: &Palette) -> Line<'static> {
    let motd = state.motd.as_deref().unwrap_or_default();
    Line::from(vec![
        Span::styled("Server says: ", palette.tone(Tone::Dim)),
        Span::styled(printable(motd), palette.tone(Tone::Text)),
    ])
}

/// The steps for this transfer and how far each has got. Transit is named after the path
/// once it is up (`⚡ direct`, `↻ relay`), so the path is visible at a glance; the step where
/// a failed run stopped is marked `✗`.
fn progress_stages(state: &TuiState) -> Vec<Stage<'static>> {
    let current = state.current_step();
    let failed = matches!(
        state.outcome,
        Some(Outcome::Failed(_) | Outcome::Interrupted | Outcome::Abandoned)
    );
    let glyphs = state.opts.glyphs;
    state
        .steps()
        .iter()
        .map(|&step| {
            let progress = match current {
                Some(active) if step == active && failed => StageState::Failed,
                Some(active) if step == active => StageState::Active,
                Some(active) if step > active => StageState::Pending,
                _ => StageState::Done,
            };
            match (step, &state.transit) {
                (Step::Transit, Some(TransitPath::Direct { .. })) => {
                    Stage::new("direct", progress).with_done_glyph(glyphs.direct, Tone::Direct)
                }
                (Step::Transit, Some(TransitPath::Relay { .. })) => {
                    Stage::new("relay", progress).with_done_glyph(glyphs.relay, Tone::Relay)
                }
                (Step::Transit, Some(TransitPath::Tor { .. })) => {
                    Stage::new("tor", progress).with_done_glyph(glyphs.relay, Tone::Relay)
                }
                _ => Stage::new(step.label(), progress),
            }
        })
        .collect()
}

// ---- The card left in scrollback ----

/// The end-of-run card drawn in place of the live screen. It is the last frame drawn, so it is
/// what stays in the terminal's scrollback.
pub struct SummaryView<'a> {
    /// The finished state.
    pub state: &'a TuiState,
    /// The instant to draw it at (used only if the state has no finish time).
    pub now: Instant,
}

impl Widget for SummaryView<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let area = frame(area.intersection(buf.area));
        let palette = self.state.opts.palette();
        let card = Card::for_state(self.state, self.now, area.width, &palette);
        let mut panel = Panel::new(palette)
            .tone(card.tone)
            .title(card.title.clone())
            .title_right(Span::styled(
                format_clock(self.state.elapsed(self.now)),
                palette.tone(Tone::Dim),
            ));
        if let Some(footer) = card.footer.clone() {
            panel = panel.footer(footer);
        }
        let height = (card.lines.len() as u16 + u16::from(card.sparkline) + 2).min(area.height);
        let area = Rect { height, ..area };
        panel.render(area, buf);
        let inner = Panel::inner(area);
        let (x, width) = (inner.x + 1, inner.width.saturating_sub(2));
        for (y, line) in (inner.y..inner.bottom()).zip(&card.lines) {
            put(buf, x, y, width, line);
        }
        if card.sparkline {
            let y = inner.y + card.lines.len() as u16;
            self.render_sparkline(Rect::new(x, y, width, 1), buf, &palette);
        }
    }
}

impl SummaryView<'_> {
    /// The whole transfer's throughput squeezed into one row: what the run looked like, kept in
    /// scrollback.
    fn render_sparkline(&self, row: Rect, buf: &mut Buffer, palette: &Palette) {
        let samples = resample(
            &self.state.progress.history.samples(),
            usize::from(row.width) * 2,
        );
        let peak = samples.iter().copied().fold(0.0, f64::max);
        let ramp = match self.state.transit {
            Some(TransitPath::Relay { .. } | TransitPath::Tor { .. }) => Ramp::Relay,
            _ => Ramp::Direct,
        };
        BrailleGraph::new(&samples, peak, palette.with_ramp(ramp))
            .color_by(ColorBy::Value)
            .render(row, buf);
    }
}

/// What the end-of-run card says, laid out for one width.
struct Card {
    title: Line<'static>,
    tone: Tone,
    lines: Vec<Line<'static>>,
    footer: Option<Line<'static>>,
    /// Whether a sparkline row follows the lines.
    sparkline: bool,
}

impl Card {
    fn for_state(state: &TuiState, now: Instant, width: u16, palette: &Palette) -> Self {
        let text_width = width.saturating_sub(4);
        match state.outcome.as_ref() {
            Some(Outcome::Done { saved_to, sha256 }) => done_card(
                state,
                now,
                saved_to.as_deref(),
                sha256.as_deref(),
                text_width,
                palette,
            ),
            Some(Outcome::Failed(message)) => {
                failed_card(state, "failed", message, text_width, palette)
            }
            Some(Outcome::Interrupted) => {
                failed_card(state, "interrupted", "Interrupted.", text_width, palette)
            }
            Some(Outcome::Abandoned) | None => failed_card(
                state,
                "stopped",
                "The transfer stopped without saying why.",
                text_width,
                palette,
            ),
        }
    }
}

/// `report.pdf · 12.0 MiB  1.2 s · avg 10.0 MiB/s · peak 10.5 MiB/s`, then the path and the
/// verified digest, then where it was saved, each broken between phrases to fit `width`.
fn done_card(
    state: &TuiState,
    now: Instant,
    saved_to: Option<&std::path::Path>,
    sha256: Option<&str>,
    width: u16,
    palette: &Palette,
) -> Card {
    let verb = match state.opts.role {
        Role::Send => "✓ sent",
        Role::Receive => "✓ received",
    };
    let what = state
        .offer
        .as_ref()
        .map(|kind| describe_offer(kind, palette))
        .unwrap_or_default();
    let speed = speed_parts(state, now);
    let mut lines = Vec::new();
    let mut joined = Line::from(what.clone());
    if !speed.is_empty() {
        let text = format!("  {}", speed.join(" · "));
        joined.push_span(Span::styled(text, palette.tone(Tone::Dim)));
    }
    if joined.width() <= usize::from(width) || speed.is_empty() {
        lines.push(joined);
    } else {
        lines.push(Line::from(what));
        let segments = speed
            .into_iter()
            .map(|part| vec![Span::styled(part, palette.tone(Tone::Dim))])
            .collect();
        lines.extend(wrap_segments(segments, dot(palette), width));
    }

    let mut details: Vec<Vec<Span<'static>>> = Vec::new();
    if let Some(path) = path_segment(state, palette) {
        details.push(path);
    }
    if let Some(digest) = sha256 {
        let digest = if width >= SIDE_BY_SIDE {
            short_verifier(digest)
        } else {
            short_digest(digest)
        };
        details.push(vec![
            Span::styled("sha256 ", palette.tone(Tone::Dim)),
            Span::styled(digest, palette.tone(Tone::Text)),
            Span::styled(" ✓", palette.tone(Tone::Ok)),
        ]);
    }
    lines.extend(wrap_segments(details, dot(palette), width));
    if let Some(path) = saved_to {
        let path = Span::styled(
            printable(&path.display().to_string()),
            palette.tone(Tone::Strong),
        );
        let label = vec![Span::styled("saved to", palette.tone(Tone::Dim))];
        lines.extend(wrap_segments(
            vec![label, vec![path]],
            Span::raw(" "),
            width,
        ));
    }
    Card {
        title: Line::styled(verb, palette.tone(Tone::Ok)),
        tone: Tone::Ok,
        lines,
        footer: None,
        // An all-zero history (a transfer too short for a speed) would draw an empty row.
        sparkline: state.progress.history.peak() > 0.0,
    }
}

/// `1.2s`, `avg 10.0 MiB/s`, `peak 10.5 MiB/s`: as much as is known.
fn speed_parts(state: &TuiState, now: Instant) -> Vec<String> {
    /// Shorter than this, a duration (and any speed over it) is noise: `0.0s`.
    const MIN_MEASURABLE: Duration = Duration::from_millis(100);
    let Some(duration) = state
        .transfer_duration(now)
        .filter(|d| *d >= MIN_MEASURABLE)
    else {
        return Vec::new();
    };
    let mut parts = vec![format_duration(duration)];
    if let Some(speed) = state.average_speed(now) {
        parts.push(format!("avg {}", format_rate(speed)));
    }
    let peak = peak_speed(state, state.average_speed(now));
    if peak > 0.0 {
        parts.push(format!("peak {}", format_rate(peak)));
    }
    parts
}

/// The peak speed to report: the highest history sample, but never below the average. The
/// samples are smoothed, so early in a steady transfer they can trail the exact average; the
/// true peak is always at least the average, and a "peak" below it would read as a bug.
fn peak_speed(state: &TuiState, average: Option<f64>) -> f64 {
    state.progress.history.peak().max(average.unwrap_or(0.0))
}

/// `⚡ direct 192.168.1.20:52144` / `↻ relay transit.magic-wormhole.io:4001`.
fn path_segment(state: &TuiState, palette: &Palette) -> Option<Vec<Span<'static>>> {
    let glyphs = state.opts.glyphs;
    let (label, tone, address) = match state.transit.as_ref()? {
        TransitPath::Direct { peer } => (
            format!("{} direct ", glyphs.direct),
            Tone::Direct,
            peer.to_string(),
        ),
        TransitPath::Relay { relay } => (
            format!("{} relay ", glyphs.relay),
            Tone::Relay,
            relay_address(relay),
        ),
        TransitPath::Tor { via_relay, address } => (
            format!("{} {} ", glyphs.relay, tor_label(*via_relay)),
            Tone::Relay,
            relay_address(address),
        ),
    };
    Some(vec![
        Span::styled(label, palette.tone(tone)),
        Span::styled(address, palette.tone(Tone::Text)),
    ])
}

/// The failure in words (without the `ERROR:` prefix the plain renderer keeps for Python's
/// sake), a blank row, then the stage line stopped where it failed; the footer says what had
/// moved by then.
fn failed_card(
    state: &TuiState,
    headline: &str,
    message: &str,
    width: u16,
    palette: &Palette,
) -> Card {
    let message = message.trim();
    let message = message
        .strip_prefix("ERROR:")
        .map_or(message, str::trim_start);
    // Python breaks its messages for an 80-column terminal; rejoin and wrap for this one.
    let words: Vec<Vec<Span<'static>>> = message
        .split_whitespace()
        .map(|word| vec![Span::styled(printable(word), palette.tone(Tone::Text))])
        .collect();
    let mut lines = wrap_segments(words, Span::raw(" "), width);
    lines.push(Line::default());
    let stages = progress_stages(state);
    let stage_line = StageLine::new(&stages, *palette, 0.0).fitted(width);
    lines.push(stage_line_owned(stage_line));
    let progress = &state.progress;
    let footer = if state.is_text() {
        None
    } else if progress.started.is_some() && progress.total > 0 {
        let percent = (progress.done as f64 / progress.total as f64 * 100.0).floor();
        Some(format!(
            "stopped at {percent}% · {} of {}",
            format_bytes(progress.done),
            format_bytes(progress.total)
        ))
    } else {
        Some("nothing was transferred".to_string())
    };
    Card {
        title: Line::styled(format!("✗ {headline}"), palette.tone(Tone::Error)),
        tone: Tone::Error,
        lines,
        footer: footer.map(|text| Line::styled(text, palette.tone(Tone::Dim))),
        sparkline: false,
    }
}

/// How many rows of `area` the card actually used: its last non-blank row, counted from the
/// buffer. The caller parks the cursor below this row so the shell prompt follows the card
/// without a gap.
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

// ---- The offer card (receive prompt) ----

/// The incoming offer as a small card in ANSI, printed above the `ok? (Y/n)` line prompt
/// while the panel is suspended, so the question stays in scrollback with its answer (as
/// Python's does) but looks like the rest of the TUI. `width` is the terminal's.
///
/// The description wraps between its phrases (and inside a name too long for a row), so the
/// size and file count are always there to decide on. The card is never wider than `width`:
/// it goes straight to stderr, where nothing would clip it, and a too-wide row would wrap and
/// tear the box apart. Below [`MIN_OFFER_CARD`] columns it drops the box.
pub fn offer_card(kind: &OfferKind, palette: Palette, width: u16) -> String {
    let width = width.clamp(1, MAX_WIDTH);
    let boxed = width >= MIN_OFFER_CARD;
    let text_width = if boxed { width - 4 } else { width };
    let mut segments = offer_segments(kind, &palette);
    if let Some(first) = segments.first_mut() {
        first.insert(0, Span::styled("↓ ", palette.tone(Tone::Accent)));
    }
    let lines = wrap_segments(segments, dot(&palette), text_width);
    let (border, x) = if boxed { (2, 2) } else { (0, 0) };
    let area = Rect::new(0, 0, width, lines.len() as u16 + border);
    let mut buf = Buffer::empty(area);
    if boxed {
        Panel::new(palette)
            .title(Line::from(vec![
                Span::styled("wormhole-rs", palette.tone(Tone::Accent)),
                Span::styled(" ↓ incoming", palette.tone(Tone::Dim)),
            ]))
            .footer(Span::styled(
                "enter accepts · n declines",
                palette.tone(Tone::Dim),
            ))
            .render(area, &mut buf);
    }
    for (y, line) in (border / 2..).zip(&lines) {
        put(&mut buf, x, y, text_width, line);
    }
    buffer_to_ansi(&buf)
}

/// Below this many columns the offer card has no box: a border around a few cells of text
/// would leave almost no room for the text.
pub const MIN_OFFER_CARD: u16 = 20;

// ---- Shared pieces ----

/// Draws `line` at (`x`, `y`) clipped to `width` cells and to the buffer; a row outside the
/// buffer (a viewport shorter than the screen wants) is skipped.
fn put(buf: &mut Buffer, x: u16, y: u16, width: u16, line: &Line<'_>) {
    if !buf.area.contains(Position::new(x, y)) {
        return;
    }
    let width = width.min(buf.area.right() - x);
    buf.set_line(x, y, line, width);
}

/// `wormhole-rs ↑ send` for a panel title.
fn brand(state: &TuiState, palette: &Palette) -> Line<'static> {
    let role = match state.opts.role {
        Role::Send => "↑ send",
        Role::Receive => "↓ receive",
    };
    Line::from(vec![
        Span::styled("wormhole-rs", palette.tone(Tone::Accent)),
        Span::styled(format!(" {role}"), palette.tone(Tone::Dim)),
    ])
}

/// `↑ send` / `↓ receive`.
fn role_arrow(state: &TuiState) -> &'static str {
    match state.opts.role {
        Role::Send => "↑ send",
        Role::Receive => "↓ receive",
    }
}

/// A dim label column and a value.
fn key_value(palette: &Palette, label: &str, value: Vec<Span<'static>>) -> Line<'static> {
    let mut spans = vec![Span::styled(
        format!("{label:<LABEL$}"),
        palette.tone(Tone::Dim),
    )];
    spans.extend(value);
    Line::from(spans)
}

fn dot(palette: &Palette) -> Span<'static> {
    Span::styled(" · ", palette.tone(Tone::Dim))
}

/// A long hex string (verifier, digest) as its first and last twelve digits, which is what a
/// person compares; the full value is in the prompt or the plain output.
fn short_verifier(hex: &str) -> String {
    const KEEP: usize = 12;
    let chars: Vec<char> = hex.chars().collect();
    if chars.len() <= KEEP * 2 + 1 {
        return printable(hex);
    }
    let head: String = chars[..KEEP].iter().collect();
    let tail: String = chars[chars.len() - KEEP..].iter().collect();
    printable(&format!("{head}…{tail}"))
}

/// `text` in at most `max` display columns, the middle replaced by `…` when it is longer: the start
/// and the end (a file's extension) are what tell names apart.
fn ellipsize(text: &str, max: usize) -> String {
    if columns(text) <= max {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    // Take characters from one end while they fit in `budget` columns.
    let take = |iter: &mut dyn Iterator<Item = &char>, budget: usize| {
        let mut used = 0;
        let mut taken = Vec::new();
        for &c in iter {
            let width = columns(&c.to_string());
            if used + width > budget {
                break;
            }
            used += width;
            taken.push(c);
        }
        taken
    };
    if max < 3 {
        return take(&mut chars.iter(), max).into_iter().collect();
    }
    let tail_budget = (max - 1) / 2;
    let head_budget = max - 1 - tail_budget;
    let start: String = take(&mut chars.iter(), head_budget).into_iter().collect();
    let mut end = take(&mut chars.iter().rev(), tail_budget);
    end.reverse();
    let end: String = end.into_iter().collect();
    format!("{start}…{end}")
}

/// Display columns of `text`: two for wide glyphs (CJK, `⚡`), as the terminal draws them.
fn columns(text: &str) -> usize {
    Span::raw(text).width()
}

/// What the graph panel's title calls the transfer: the file or folder name.
fn offer_name(kind: &OfferKind) -> String {
    match kind {
        OfferKind::Text { .. } => "text message".to_string(),
        OfferKind::File { name, .. } => printable(name),
        OfferKind::Directory { name, .. } => format!("{}/", printable(name)),
        OfferKind::SshKey { .. } => "ssh key".to_string(),
    }
}

/// `report.pdf · 12.0 MiB`, `photos/ · 4 files · 12.0 MiB`, `text message · 42 bytes`.
fn describe_offer(kind: &OfferKind, palette: &Palette) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    for (index, segment) in offer_segments(kind, palette).into_iter().enumerate() {
        if index > 0 {
            spans.push(dot(palette));
        }
        spans.extend(segment);
    }
    spans
}

/// The phrases of [`describe_offer`], to join with ` · ` or to wrap between.
fn offer_segments(kind: &OfferKind, palette: &Palette) -> Vec<Vec<Span<'static>>> {
    let strong = palette.tone(Tone::Strong);
    let text = palette.tone(Tone::Text);
    match kind {
        OfferKind::Text { length } => vec![
            vec![Span::styled("text message", strong)],
            vec![Span::styled(plural(*length as u64, "byte"), text)],
        ],
        OfferKind::File { name, size } => vec![
            vec![Span::styled(printable(name), strong)],
            vec![Span::styled(format_bytes(*size), text)],
        ],
        OfferKind::Directory {
            name,
            total_bytes,
            file_count,
            ..
        } => vec![
            vec![Span::styled(format!("{}/", printable(name)), strong)],
            vec![Span::styled(plural(*file_count, "file"), text)],
            vec![Span::styled(format_bytes(*total_bytes), text)],
        ],
        OfferKind::SshKey { key_type } => vec![vec![
            Span::styled("ssh key ", strong),
            Span::styled(format!("({})", printable(key_type)), text),
        ]],
    }
}

/// The offer as plain text, `report.pdf · 12.0 MiB`, for prompts written outside the panel.
/// Peer-supplied names are made printable.
pub fn offer_text(kind: &OfferKind) -> String {
    describe_offer(kind, &mono())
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

/// What the first hop out of Tor is: never called direct, since it is not.
fn tor_label(via_relay: bool) -> &'static str {
    if via_relay {
        "tor → relay"
    } else {
        "tor → peer"
    }
}

/// A relay hint as people write it: `transit.magic-wormhole.io:4001`, without the `tcp:` that
/// the hint format puts in front.
fn relay_address(relay: &str) -> String {
    let address = relay
        .strip_prefix("tcp:")
        .or_else(|| relay.strip_prefix("tor:"));
    printable(address.unwrap_or(relay))
}

/// The host and port of a mailbox URL: `relay.magic-wormhole.io:4000`.
fn server_name(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split('/').next().unwrap_or(rest)
}

/// `samples` stretched or squeezed to exactly `count` points (nearest sample).
fn resample(samples: &[f64], count: usize) -> Vec<f64> {
    if samples.is_empty() || count == 0 {
        return Vec::new();
    }
    (0..count)
        .map(|index| samples[index * samples.len() / count])
        .collect()
}

/// Lays `segments` out as lines no wider than `width`, joining with `separator` and breaking
/// only between segments, so a phrase like `sha256 3f2a…` is never split. A segment wider than
/// a whole line gets a line of its own (and is clipped).
fn wrap_segments(
    segments: Vec<Vec<Span<'static>>>,
    separator: Span<'static>,
    width: u16,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let mut line = Line::default();
    for segment in segments
        .into_iter()
        .flat_map(|segment| hard_wrap(segment, width))
    {
        let mut candidate = line.clone();
        if !candidate.spans.is_empty() {
            candidate.push_span(separator.clone());
        }
        candidate.extend(segment.iter().cloned());
        if candidate.width() <= usize::from(width) || line.spans.is_empty() {
            line = candidate;
            continue;
        }
        lines.push(line);
        line = Line::from(segment);
    }
    if !line.spans.is_empty() {
        lines.push(line);
    }
    lines
}

/// A segment wider than `width` (a long path, a relay address on a narrow terminal, a URL in
/// an error message) cut into pieces that fit, each character keeping its style, so the card
/// shows all of it rather than clipping: a saved-to path is something people copy. Anything
/// that fits passes through.
fn hard_wrap(segment: Vec<Span<'static>>, width: u16) -> Vec<Vec<Span<'static>>> {
    let width = usize::from(width.max(1));
    if Line::from(segment.clone()).width() <= width {
        return vec![segment];
    }
    let cells: Vec<(char, Style)> = segment
        .iter()
        .flat_map(|span| span.content.chars().map(move |c| (c, span.style)))
        .collect();
    // Cut by display columns, not characters: `⚡` takes two.
    let mut pieces: Vec<Vec<Span<'static>>> = vec![Vec::new()];
    let mut used = 0;
    for (c, style) in cells {
        let columns = Span::raw(c.to_string()).width();
        if used + columns > width && used > 0 {
            pieces.push(Vec::new());
            used = 0;
        }
        used += columns;
        let piece = pieces.last_mut().expect("never empty");
        match piece.last_mut() {
            Some(last) if last.style == style => last.content.to_mut().push(c),
            _ => piece.push(Span::styled(c.to_string(), style)),
        }
    }
    pieces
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
    // light colour, and in colour mode the QR pins white ink on black paper.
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

/// Draws the QR white on black in colour, so it scans on light terminals too. With an odd
/// number of module rows the last character row is `▀`, only its top half QR: its bottom half
/// must be the terminal's own background, or a black bar shows under the quiet zone.
fn render_qr(code: &str, lines: &[String], area: Rect, buf: &mut Buffer, palette: &Palette) {
    let half_last_row = qr_has_half_row(code);
    for (row, line) in (0u16..).zip(lines) {
        if row >= area.height {
            break;
        }
        let last = usize::from(row) + 1 == lines.len();
        let style = match (palette.has_color(), last && half_last_row) {
            (false, _) => Style::new(),
            (true, true) => Style::new().fg(Color::White).bg(Color::Reset),
            (true, false) => Style::new().fg(Color::White).bg(Color::Black),
        };
        put(
            buf,
            area.x,
            area.y + row,
            area.width,
            &Line::styled(line.clone(), style),
        );
    }
}

/// Whether the QR for `code` (quiet zone included) has an odd number of module rows, so its
/// last character row is half QR, half terminal.
fn qr_has_half_row(code: &str) -> bool {
    QrCode::encode_text(&format!("wormhole-transfer:{code}"), QrCodeEcc::Medium)
        .is_ok_and(|qr| (qr.size() + 2) % 2 == 1)
}
