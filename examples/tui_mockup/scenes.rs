//! The proposed screens, drawn with fake data. Each scene is a pure function of the area, the
//! palette and the seconds since it started, so the interactive mockup and `--dump` render
//! exactly the same frame for the same time.
//!
//! The layouts here are the design under review; the widgets they use live in the library
//! (`wormhole::ui::tui::widgets`) so the real TUI can adopt them.

use std::time::Duration;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Widget;
use wormhole::ui::tui::widgets::{
    BrailleGraph, ColorBy, GradientGauge, Palette, Panel, Ramp, Stage, StageLine, StageState, Tone,
    spinner_frame,
};
use wormhole::ui::tui::{format_bytes, format_clock, format_duration, format_rate, qr_lines};

use crate::fake::{self, FakeTransfer};

const CODE: &str = "7-crossover-clockwork";
const PEER: &str = "192.168.1.20:52144";
const PEER_V6: &str = "[fd00::1c2]:52144";
const RELAY: &str = "transit.magic-wormhole.io:4001";
const MAILBOX: &str = "relay.magic-wormhole.io";
const VERIFIER: &str = "3f2a9c1d…e4b07a12";
const SHORT_DIGEST: &str = "3f2a…7a12";

/// Below this width the transfer screens stack instead of putting panels side by side.
const SIDE_BY_SIDE: u16 = 80;
/// Width of the connection-details panel when it sits beside the graph.
const LINK_PANEL: u16 = 42;
/// Rows of the graph panel (border included) in the wide and narrow layouts.
const GRAPH_PANEL_WIDE: u16 = 7;
const GRAPH_PANEL_NARROW: u16 = 6;
/// The waiting screen's text column needs this many cells before a QR fits beside it.
const WAITING_TEXT: u16 = 46;
/// Label column in key/value rows.
const LABEL: usize = 9;

/// What a scene draws with: the palette and the seconds since the scene started.
#[derive(Debug, Clone, Copy)]
pub struct Ctx {
    /// Colours for this frame.
    pub palette: Palette,
    /// Seconds into the scene's loop.
    pub t: f64,
}

impl Ctx {
    fn tone(&self, tone: Tone) -> Style {
        self.palette.tone(tone)
    }
}

/// Every screen the mockup can show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scene {
    SendWaiting,
    Connecting,
    SendTransfer,
    ReceiveOffer,
    ReceiveTransfer,
    Done,
    Failed,
    Narrow,
    NoColor,
}

impl Scene {
    /// In the order the keys 1–9 select them.
    pub const ALL: [Scene; 9] = [
        Scene::SendWaiting,
        Scene::Connecting,
        Scene::SendTransfer,
        Scene::ReceiveOffer,
        Scene::ReceiveTransfer,
        Scene::Done,
        Scene::Failed,
        Scene::Narrow,
        Scene::NoColor,
    ];

    /// The name `--dump` takes and the dump files use.
    pub fn slug(self) -> &'static str {
        match self {
            Scene::SendWaiting => "send-waiting",
            Scene::Connecting => "connecting",
            Scene::SendTransfer => "send-transfer",
            Scene::ReceiveOffer => "receive-offer",
            Scene::ReceiveTransfer => "receive-transfer",
            Scene::Done => "done",
            Scene::Failed => "error",
            Scene::Narrow => "narrow",
            Scene::NoColor => "no-color",
        }
    }

    /// The scene named `slug`.
    pub fn from_slug(slug: &str) -> Option<Scene> {
        Scene::ALL.into_iter().find(|scene| scene.slug() == slug)
    }

    /// Seconds before the animation loops.
    pub fn period(self) -> f64 {
        match self {
            Scene::SendWaiting => 8.0,
            Scene::Connecting => 7.0,
            Scene::SendTransfer | Scene::Narrow | Scene::NoColor | Scene::Done => {
                fake::SEND.duration() + 2.0
            }
            Scene::ReceiveTransfer => fake::RECEIVE.duration() + 2.0,
            Scene::ReceiveOffer | Scene::Failed => 10.0,
        }
    }

    /// The moment `--dump` shows: mid-way, where the scene says the most.
    pub fn snapshot(self) -> f64 {
        match self {
            Scene::SendWaiting => 3.4,
            Scene::Connecting => 3.3,
            Scene::SendTransfer | Scene::Narrow | Scene::NoColor => 12.0,
            Scene::ReceiveTransfer => 17.0,
            Scene::ReceiveOffer | Scene::Failed => 2.0,
            Scene::Done => fake::SEND.duration(),
        }
    }

    /// A width the scene insists on (the 60-column fallback), whatever the terminal has.
    pub fn forced_width(self) -> Option<u16> {
        (self == Scene::Narrow).then_some(60)
    }

    /// Whether the scene insists on no colour (the `NO_COLOR` fallback).
    pub fn forces_mono(self) -> bool {
        self == Scene::NoColor
    }

    /// One line on what the scene shows, for the mockup's footer and `--list`.
    pub fn blurb(self) -> &'static str {
        match self {
            Scene::SendWaiting => "send: the code and QR wait for the receiver",
            Scene::Connecting => "receiver joined; racing direct hints against the relay",
            Scene::SendTransfer => "send: throughput graph, gauge, connection panel",
            Scene::ReceiveOffer => "receive: the offer, accept with y / n",
            Scene::ReceiveTransfer => "receive: a folder through the relay",
            Scene::Done => "the card left in scrollback",
            Scene::Failed => "key confirmation failed (wrong code)",
            Scene::Narrow => "send-transfer at 60 columns",
            Scene::NoColor => "send-transfer with NO_COLOR",
        }
    }

    /// Rows the scene needs at `width` columns: the inline viewport's height.
    pub fn height(self, width: u16) -> u16 {
        match self {
            Scene::SendWaiting => waiting_height(width),
            Scene::Connecting => 9,
            Scene::SendTransfer | Scene::ReceiveTransfer | Scene::Narrow | Scene::NoColor => 9,
            Scene::ReceiveOffer => 8,
            Scene::Done => done_lines(width).len() as u16 + 3,
            Scene::Failed => wrap(FAILED_MESSAGE, width.saturating_sub(4)).len() as u16 + 4,
        }
    }

    /// Draws the scene into `area`.
    pub fn render(self, area: Rect, buf: &mut Buffer, ctx: &Ctx) {
        match self {
            Scene::SendWaiting => render_waiting(area, buf, ctx),
            Scene::Connecting => render_connecting(area, buf, ctx),
            Scene::SendTransfer | Scene::Narrow | Scene::NoColor => {
                render_transfer(area, buf, ctx, &SEND_VIEW);
            }
            Scene::ReceiveTransfer => render_transfer(area, buf, ctx, &RECEIVE_VIEW),
            Scene::ReceiveOffer => render_offer(area, buf, ctx),
            Scene::Done => render_done(area, buf, ctx),
            Scene::Failed => render_failed(area, buf, ctx),
        }
    }
}

// ---- Shared pieces ----

/// Draws `line` at (`x`, `y`) clipped to `width` cells.
fn put(buf: &mut Buffer, x: u16, y: u16, width: u16, line: Line) {
    line.render(Rect::new(x, y, width, 1), buf);
}

/// The run's clock as the panel title shows it.
fn clock(seconds: f64) -> String {
    format_clock(Duration::from_secs_f64(seconds.max(0.0)))
}

/// A dim label column and a value.
fn key_value<'a>(ctx: &Ctx, label: &str, value: Vec<Span<'a>>) -> Line<'a> {
    let mut spans = vec![Span::styled(
        format!("{label:<LABEL$}"),
        ctx.tone(Tone::Dim),
    )];
    spans.extend(value);
    Line::from(spans)
}

/// `wormhole-rs ↑ send` for a panel title.
fn brand<'a>(ctx: &Ctx, role: &'a str) -> Line<'a> {
    Line::from(vec![
        Span::styled("wormhole-rs", ctx.tone(Tone::Accent)),
        Span::styled(format!(" {role}"), ctx.tone(Tone::Dim)),
    ])
}

/// Greedy word wrap to `width` columns (at least one word per line).
fn wrap(text: &str, width: u16) -> Vec<String> {
    let width = usize::from(width.max(1));
    let mut lines: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        match lines.last_mut() {
            Some(line) if line.chars().count() + 1 + word.chars().count() <= width => {
                line.push(' ');
                line.push_str(word);
            }
            _ => lines.push(word.to_string()),
        }
    }
    lines
}

// ---- Send: waiting for the receiver ----

/// Rows of the waiting screen's text column: air, code slab (3), air, label, command, air,
/// stage line.
const WAITING_ROWS: u16 = 9;

fn waiting_qr(width: u16) -> Option<Vec<String>> {
    let lines = qr_lines(CODE)?;
    let qr_width = lines.first().map_or(0, |line| line.chars().count()) as u16;
    (width.saturating_sub(2) >= WAITING_TEXT + qr_width + 2).then_some(lines)
}

fn waiting_height(width: u16) -> u16 {
    let qr_rows = waiting_qr(width).map_or(0, |lines| lines.len() as u16);
    WAITING_ROWS.max(qr_rows) + 2
}

fn render_waiting(area: Rect, buf: &mut Buffer, ctx: &Ctx) {
    let inner = Panel::inner(area);
    let hint = if inner.width >= 60 {
        "c copy code · y copy command · or click either"
    } else {
        "c code · y command · click"
    };
    Panel::new(ctx.palette)
        .title(brand(ctx, "↑ send"))
        .title_right(Span::styled(clock(2.0 + ctx.t), ctx.tone(Tone::Dim)))
        .footer(Span::styled(hint, ctx.tone(Tone::Dim)))
        .render(area, buf);

    let qr = waiting_qr(area.width);
    let qr_rows = qr.as_ref().map_or(0, |lines| lines.len() as u16);
    let top = inner.y + qr_rows.saturating_sub(WAITING_ROWS) / 2;
    let x = inner.x + 2;
    let width = inner.width.saturating_sub(2);

    let slab = format!("   {CODE}   ");
    let blank = " ".repeat(slab.chars().count());
    for (row, text) in [&blank, &slab, &blank].into_iter().enumerate() {
        put(
            buf,
            x,
            top + 1 + row as u16,
            width,
            Line::styled(text.clone(), ctx.tone(Tone::Slab)),
        );
    }
    let copied = (3.0..4.5).contains(&(ctx.t % Scene::SendWaiting.period()));
    if copied {
        let after = x + slab.chars().count() as u16 + 2;
        put(
            buf,
            after,
            top + 2,
            width,
            Line::styled("copied ✓", ctx.tone(Tone::Ok)),
        );
    }
    put(
        buf,
        x,
        top + 5,
        width,
        Line::styled("On the other computer:", ctx.tone(Tone::Dim)),
    );
    let command = Line::from(vec![
        Span::styled("wormhole receive ", ctx.tone(Tone::Text)),
        Span::styled(CODE, ctx.tone(Tone::Strong)),
    ]);
    put(buf, x, top + 6, width, command);
    let stages = [
        Stage::new("mailbox", StageState::Done),
        Stage::new("waiting for the receiver", StageState::Active),
    ];
    put(
        buf,
        x,
        top + 8,
        width,
        StageLine::new(&stages, ctx.palette, ctx.t).fitted(width),
    );

    if let Some(lines) = qr {
        render_qr(&lines, inner, buf, ctx);
    }
}

/// The QR against the panel's right edge, white on black in colour so it scans on light
/// terminals too; the last half-filled row keeps the terminal's background (as today).
fn render_qr(lines: &[String], inner: Rect, buf: &mut Buffer, ctx: &Ctx) {
    let qr_width = lines.first().map_or(0, |line| line.chars().count()) as u16;
    let x = inner.right().saturating_sub(qr_width + 1);
    let half_last = qr_width % 2 == 1;
    for (row, line) in (0u16..).zip(lines) {
        let last = usize::from(row) + 1 == lines.len();
        let style = match (ctx.palette.has_color(), last && half_last) {
            (false, _) => Style::new(),
            (true, true) => Style::new().fg(Color::White).bg(Color::Reset),
            (true, false) => Style::new().fg(Color::White).bg(Color::Black),
        };
        put(
            buf,
            x,
            inner.y + row,
            qr_width,
            Line::styled(line.clone(), style),
        );
    }
}

// ---- Connecting: peer joined, transit racing ----

/// When, in the connecting loop, the keys are confirmed, the relay joins the race (Python's
/// relay delay), and the direct hint wins.
const KEY_CONFIRMED: f64 = 1.2;
const RELAY_JOINS: f64 = 2.2;
const DIRECT_WINS: f64 = 4.0;

fn render_connecting(area: Rect, buf: &mut Buffer, ctx: &Ctx) {
    let t = ctx.t % Scene::Connecting.period();
    Panel::new(ctx.palette)
        .title(brand(ctx, "↑ send"))
        .title_right(Span::styled(clock(9.0 + t), ctx.tone(Tone::Dim)))
        .render(area, buf);
    let inner = Panel::inner(area);
    let (x, width) = (inner.x + 2, inner.width.saturating_sub(2));

    let joined = if t < KEY_CONFIRMED {
        Span::styled("receiver joined · exchanging keys", ctx.tone(Tone::Active))
    } else {
        Span::styled("receiver joined · key confirmed ✓", ctx.tone(Tone::Ok))
    };
    let header = Line::from(vec![
        Span::styled(CODE, ctx.tone(Tone::Dim)),
        Span::styled("  ", ctx.tone(Tone::Dim)),
        joined,
    ]);
    put(buf, x, inner.y, width, header);

    let stages = connecting_stages(t);
    put(
        buf,
        x,
        inner.y + 2,
        width,
        StageLine::new(&stages, ctx.palette, t).fitted(width),
    );

    let candidates = [
        ("direct", PEER, "lan", 0.0),
        ("direct", PEER_V6, "lan · ipv6", 0.0),
        ("relay", RELAY, "public relay", RELAY_JOINS),
    ];
    for (row, (kind, address, note, starts)) in (0u16..).zip(candidates) {
        let line = candidate_line(ctx, t, row == 0, kind, address, note, starts);
        put(buf, x, inner.y + 4 + row, width, line);
    }
}

fn connecting_stages(t: f64) -> [Stage<'static>; 5] {
    let (peer, transit, transfer) = match t {
        t if t < KEY_CONFIRMED => (StageState::Active, StageState::Pending, StageState::Pending),
        t if t < DIRECT_WINS => (StageState::Done, StageState::Active, StageState::Pending),
        _ => (StageState::Done, StageState::Done, StageState::Active),
    };
    let transit_label = if transit == StageState::Done {
        "direct"
    } else {
        "transit"
    };
    [
        Stage::new("mailbox", StageState::Done),
        Stage::new("peer", peer),
        Stage::new(transit_label, transit).with_done_glyph("⚡", Tone::Direct),
        Stage::new("transfer", transfer),
        Stage::new("verify", StageState::Pending),
    ]
}

/// One transit candidate: pending, trying (spinner), the winner, or standing down.
fn candidate_line<'a>(
    ctx: &Ctx,
    t: f64,
    winner: bool,
    kind: &'a str,
    address: &'a str,
    note: &'a str,
    starts: f64,
) -> Line<'a> {
    let racing = t >= KEY_CONFIRMED + starts;
    let (glyph, glyph_tone, status) = match (t >= DIRECT_WINS, winner, racing) {
        (true, true, _) => (
            "⚡",
            Tone::Direct,
            format!("connected in {:.1}s", DIRECT_WINS - KEY_CONFIRMED),
        ),
        (true, false, _) => ("·", Tone::Dim, "standing down".to_string()),
        (false, _, true) => (spinner_frame(t), Tone::Active, "trying".to_string()),
        (false, _, false) => ("○", Tone::Dim, "waits 1s for a direct route".to_string()),
    };
    let address_tone = if t >= DIRECT_WINS && winner {
        Tone::Strong
    } else {
        Tone::Text
    };
    Line::from(vec![
        Span::styled(glyph, ctx.tone(glyph_tone)),
        Span::styled(format!(" {kind:<7}"), ctx.tone(Tone::Dim)),
        Span::styled(format!("{address:<32}"), ctx.tone(address_tone)),
        Span::styled(format!("{note:<14}"), ctx.tone(Tone::Dim)),
        Span::styled(status, ctx.tone(Tone::Dim)),
    ])
}

// ---- Transfer (both directions) ----

/// How bytes are travelling.
#[derive(Debug, Clone, Copy)]
enum Path {
    Direct,
    Relay,
}

/// What differs between the send and receive transfer screens.
struct TransferView {
    fake: FakeTransfer,
    role: &'static str,
    path: Path,
    /// Seconds already on the clock when bytes start moving.
    setup: f64,
}

const SEND_VIEW: TransferView = TransferView {
    fake: fake::SEND,
    role: "↑ send",
    path: Path::Direct,
    setup: 6.0,
};

const RECEIVE_VIEW: TransferView = TransferView {
    fake: fake::RECEIVE,
    role: "↓ receive",
    path: Path::Relay,
    setup: 9.0,
};

fn transfer_stages(view: &TransferView, finished: bool) -> [Stage<'static>; 5] {
    let transit = match view.path {
        Path::Direct => Stage::new("direct", StageState::Done).with_done_glyph("⚡", Tone::Direct),
        Path::Relay => Stage::new("relay", StageState::Done).with_done_glyph("↻", Tone::Relay),
    };
    let (transfer, verify) = if finished {
        (StageState::Done, StageState::Active)
    } else {
        (StageState::Active, StageState::Pending)
    };
    [
        Stage::new("mailbox", StageState::Done),
        Stage::new("peer", StageState::Done),
        transit,
        Stage::new("transfer", transfer),
        Stage::new("verify", verify),
    ]
}

fn render_transfer(area: Rect, buf: &mut Buffer, ctx: &Ctx, view: &TransferView) {
    let t = ctx.t % (view.fake.duration() + 2.0);
    let finished = view.fake.done_at(t) >= view.fake.total;
    let stages = transfer_stages(view, finished);
    let line = StageLine::new(&stages, ctx.palette, t).fitted(area.width.saturating_sub(1));
    put(buf, area.x + 1, area.y, area.width.saturating_sub(1), line);

    if area.width >= SIDE_BY_SIDE {
        let graph_width = area.width - LINK_PANEL - 1;
        let graph = Rect::new(area.x, area.y + 1, graph_width, GRAPH_PANEL_WIDE);
        let link = Rect::new(
            area.x + graph_width + 1,
            area.y + 1,
            LINK_PANEL,
            GRAPH_PANEL_WIDE,
        );
        render_graph_panel(graph, buf, ctx, view, t);
        render_link_panel(link, buf, ctx, view, t);
        render_gauge_row(
            area.x,
            area.y + 1 + GRAPH_PANEL_WIDE,
            area.width,
            buf,
            ctx,
            view,
            t,
        );
    } else {
        let graph = Rect::new(area.x, area.y + 1, area.width, GRAPH_PANEL_NARROW);
        render_graph_panel(graph, buf, ctx, view, t);
        let below = area.y + 1 + GRAPH_PANEL_NARROW;
        render_gauge_row(area.x, below, area.width, buf, ctx, view, t);
        put(
            buf,
            area.x + 1,
            below + 1,
            area.width - 1,
            link_summary(ctx, view),
        );
    }
}

fn render_graph_panel(area: Rect, buf: &mut Buffer, ctx: &Ctx, view: &TransferView, t: f64) {
    let history = view.fake.history(t);
    let now = view.fake.rate_at(t);
    let title = Line::from(vec![
        Span::styled(view.role, ctx.tone(Tone::Accent)),
        Span::styled(" · ", ctx.tone(Tone::Dim)),
        Span::styled(view.fake.name, ctx.tone(Tone::Strong)),
    ]);
    let stats = format!(
        "peak {} · avg {}",
        format_rate(history.peak()),
        format_rate(view.fake.average(t))
    );
    Panel::new(ctx.palette)
        .title(title)
        .title_right(Span::styled(format_rate(now), ctx.tone(Tone::Strong)))
        .footer(Span::styled(stats, ctx.tone(Tone::Dim)))
        .render(area, buf);
    // Headroom above the peak so the graph never pins to the border.
    let scale = history.peak() * 1.15;
    let samples = history.samples();
    BrailleGraph::new(&samples, scale, ramp(ctx, view)).render(Panel::inner(area), buf);
}

/// The palette for graphs and gauges: amber through the relay, as the real TUI draws it.
fn ramp(ctx: &Ctx, view: &TransferView) -> Palette {
    match view.path {
        Path::Direct => ctx.palette,
        Path::Relay => ctx.palette.with_ramp(Ramp::Relay),
    }
}

fn path_spans(ctx: &Ctx, path: Path) -> Vec<Span<'static>> {
    match path {
        Path::Direct => vec![
            Span::styled("⚡ direct", ctx.tone(Tone::Direct)),
            Span::styled("  lan · 3 ms", ctx.tone(Tone::Dim)),
        ],
        Path::Relay => vec![
            Span::styled("↻ relay", ctx.tone(Tone::Relay)),
            Span::styled("  no direct route", ctx.tone(Tone::Dim)),
        ],
    }
}

fn render_link_panel(area: Rect, buf: &mut Buffer, ctx: &Ctx, view: &TransferView, t: f64) {
    Panel::new(ctx.palette)
        .title(Span::styled("link", ctx.tone(Tone::Accent)))
        .title_right(Span::styled(clock(view.setup + t), ctx.tone(Tone::Dim)))
        .render(area, buf);
    let inner = Panel::inner(area);
    let (peer_label, peer) = match view.path {
        Path::Direct => ("peer", PEER),
        Path::Relay => ("via", RELAY),
    };
    let text = |s: &'static str| vec![Span::styled(s, ctx.tone(Tone::Text))];
    let rows = [
        key_value(ctx, "path", path_spans(ctx, view.path)),
        key_value(ctx, peer_label, text(peer)),
        key_value(ctx, "code", vec![Span::styled(CODE, ctx.tone(Tone::Dim))]),
        key_value(ctx, "verifier", text(VERIFIER)),
        key_value(
            ctx,
            "mailbox",
            vec![Span::styled(MAILBOX, ctx.tone(Tone::Dim))],
        ),
    ];
    for (row, line) in (0u16..).zip(rows) {
        put(
            buf,
            inner.x + 1,
            inner.y + row,
            inner.width.saturating_sub(1),
            line,
        );
    }
}

/// The connection panel squeezed onto one line, for the narrow layout.
fn link_summary(ctx: &Ctx, view: &TransferView) -> Line<'static> {
    let (glyph, label, tone, address) = match view.path {
        Path::Direct => ("⚡", "direct", Tone::Direct, PEER),
        Path::Relay => ("↻", "relay", Tone::Relay, RELAY),
    };
    Line::from(vec![
        Span::styled(format!("{glyph} {label} "), ctx.tone(tone)),
        Span::styled(address, ctx.tone(Tone::Text)),
        Span::styled(" · verifier ", ctx.tone(Tone::Dim)),
        Span::styled(VERIFIER, ctx.tone(Tone::Text)),
    ])
}

/// `████████▌░░░░  41%  740.2 MiB / 1.8 GiB · ETA 0:12`
fn render_gauge_row(
    x: u16,
    y: u16,
    width: u16,
    buf: &mut Buffer,
    ctx: &Ctx,
    view: &TransferView,
    t: f64,
) {
    let done = view.fake.done_at(t);
    let total = view.fake.total;
    let ratio = done as f64 / total as f64;
    let remaining = (total - done) as f64 / view.fake.rate_at(t).max(1.0);
    let eta = if done >= total {
        "verifying".to_string()
    } else {
        format!("ETA {}", clock(remaining))
    };
    let stats = Line::from(vec![
        Span::styled(format!("{:>4.0}%  ", ratio * 100.0), ctx.tone(Tone::Strong)),
        Span::styled(
            format!("{} / {} · {eta}", format_bytes(done), format_bytes(total)),
            ctx.tone(Tone::Dim),
        ),
    ]);
    let stats_width = stats.width() as u16;
    let gauge_width = width.saturating_sub(stats_width + 3);
    GradientGauge::new(ratio, ramp(ctx, view)).render(Rect::new(x + 1, y, gauge_width, 1), buf);
    put(buf, x + 2 + gauge_width, y, stats_width, stats);
}

// ---- Receive: the offer ----

fn render_offer(area: Rect, buf: &mut Buffer, ctx: &Ctx) {
    Panel::new(ctx.palette)
        .title(brand(ctx, "↓ receive"))
        .title_right(Span::styled(clock(4.0 + ctx.t), ctx.tone(Tone::Dim)))
        .footer(Span::styled(
            "enter accepts · ctrl-c aborts",
            ctx.tone(Tone::Dim),
        ))
        .render(area, buf);
    let inner = Panel::inner(area);
    let (x, width) = (inner.x + 2, inner.width.saturating_sub(2));
    let offer = fake::RECEIVE;
    let name = Line::from(vec![
        Span::styled("↓ ", ctx.tone(Tone::Accent)),
        Span::styled(offer.name, ctx.tone(Tone::Strong)),
        Span::styled(format!("  folder · {}", offer.detail), ctx.tone(Tone::Dim)),
    ]);
    put(buf, x, inner.y + 1, width, name);
    let size = Line::from(vec![
        Span::styled(
            format!("  {}", format_bytes(offer.total)),
            ctx.tone(Tone::Strong),
        ),
        Span::styled(
            "  fits · 182.3 GiB free in ~/Downloads",
            ctx.tone(Tone::Dim),
        ),
    ]);
    put(buf, x, inner.y + 2, width, size);
    let key = Line::from(vec![
        Span::styled("  key confirmed ✓", ctx.tone(Tone::Ok)),
        Span::styled(format!("  verifier {VERIFIER}"), ctx.tone(Tone::Dim)),
    ]);
    put(buf, x, inner.y + 3, width, key);
    let prompt = Line::from(vec![
        Span::styled("Accept?  ", ctx.tone(Tone::Strong)),
        Span::styled(" y ", ctx.tone(Tone::Slab)),
        Span::styled(" yes    ", ctx.tone(Tone::Text)),
        Span::styled(" n ", ctx.tone(Tone::Slab)),
        Span::styled(" no", ctx.tone(Tone::Text)),
    ]);
    put(buf, x, inner.y + 5, width, prompt);
}

// ---- Done: what stays in scrollback ----

/// The summary's text lines at `width`: one line each for what/how fast and path/hash when
/// they fit, the first split in two when they do not.
fn done_lines(width: u16) -> Vec<Vec<(String, Tone)>> {
    let fake = fake::SEND;
    let duration = fake.duration();
    let what = vec![
        (fake.name.to_string(), Tone::Strong),
        (format!(" · {}", format_bytes(fake.total)), Tone::Text),
    ];
    let speed = vec![(
        format!(
            "{} · avg {} · peak {}",
            format_duration(Duration::from_secs_f64(duration)),
            format_rate(fake.average(duration)),
            format_rate(fake.history(duration).peak()),
        ),
        Tone::Dim,
    )];
    // Narrow terminals get a shorter digest rather than a clipped one.
    let digest = if width >= SIDE_BY_SIDE {
        VERIFIER
    } else {
        SHORT_DIGEST
    };
    let path = vec![
        ("⚡ direct ".to_string(), Tone::Direct),
        (PEER.to_string(), Tone::Text),
        (format!(" · sha256 {digest} "), Tone::Dim),
        ("✓".to_string(), Tone::Ok),
    ];
    let width_of =
        |parts: &[(String, Tone)]| parts.iter().map(|(s, _)| s.chars().count()).sum::<usize>();
    let mut joined = what.clone();
    joined.push(("  ".to_string(), Tone::Dim));
    joined.extend(speed.clone());
    if width_of(&joined) + 4 <= usize::from(width) {
        vec![joined, path]
    } else {
        vec![what, speed, path]
    }
}

fn render_done(area: Rect, buf: &mut Buffer, ctx: &Ctx) {
    let fake = fake::SEND;
    Panel::new(ctx.palette)
        .tone(Tone::Ok)
        .title(Span::styled("✓ sent", ctx.tone(Tone::Ok)))
        .title_right(Span::styled(
            clock(6.0 + fake.duration()),
            ctx.tone(Tone::Dim),
        ))
        .render(area, buf);
    let inner = Panel::inner(area);
    let (x, width) = (inner.x + 1, inner.width.saturating_sub(2));
    let lines = done_lines(area.width);
    for (row, parts) in (0u16..).zip(&lines) {
        let spans: Vec<Span> = parts
            .iter()
            .map(|(text, tone)| Span::styled(text.clone(), ctx.tone(*tone)))
            .collect();
        put(buf, x, inner.y + row, width, Line::from(spans));
    }
    // The whole transfer's throughput, squeezed into one row: what the run looked like, kept
    // in scrollback.
    let samples = resample(
        &fake.history(fake.duration()).samples(),
        usize::from(width) * 2,
    );
    let peak = samples.iter().copied().fold(0.0, f64::max);
    let row = Rect::new(x, inner.y + lines.len() as u16, width, 1);
    BrailleGraph::new(&samples, peak, ctx.palette)
        .color_by(ColorBy::Value)
        .render(row, buf);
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

// ---- Failure ----

/// Python's wording for a key-confirmation failure.
const FAILED_MESSAGE: &str = "Either you or your correspondent typed the code wrong, or a \
would-be man-in-the-middle attacker guessed incorrectly. Try sending the file again.";

fn render_failed(area: Rect, buf: &mut Buffer, ctx: &Ctx) {
    Panel::new(ctx.palette)
        .tone(Tone::Error)
        .title(Span::styled(
            "✗ key confirmation failed",
            ctx.tone(Tone::Error),
        ))
        .title_right(Span::styled("0:02", ctx.tone(Tone::Dim)))
        .footer(Span::styled("nothing was transferred", ctx.tone(Tone::Dim)))
        .render(area, buf);
    let inner = Panel::inner(area);
    let (x, width) = (inner.x + 1, inner.width.saturating_sub(2));
    let lines = wrap(FAILED_MESSAGE, area.width.saturating_sub(4));
    for (row, text) in (0u16..).zip(&lines) {
        put(
            buf,
            x,
            inner.y + row,
            width,
            Line::styled(text.clone(), ctx.tone(Tone::Text)),
        );
    }
    let stages = [
        Stage::new("mailbox", StageState::Done),
        Stage::new("peer", StageState::Failed),
        Stage::new("transit", StageState::Pending),
        Stage::new("transfer", StageState::Pending),
    ];
    let line = StageLine::new(&stages, ctx.palette, ctx.t).fitted(width);
    put(buf, x, inner.y + lines.len() as u16 + 1, width, line);
}
