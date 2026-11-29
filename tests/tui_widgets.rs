//! The btop-style widgets (`ui::tui::widgets`) rendered into ratatui buffers: braille dot
//! maths, gauge fill, panel labels, stage-line fallbacks, colour-depth detection and mapping,
//! the relay ramp, the `⚡`/`↯` heuristic, clipping to a short buffer, and the text/ANSI frame
//! dumps.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::Widget;
use wormhole::ui::tui::widgets::{
    BrailleGraph, ColorBy, ColorDepth, Glyphs, GradientGauge, Palette, Panel, Ramp, RateHistory,
    Stage, StageLine, StageState, Tone, buffer_to_ansi, buffer_to_text,
};

fn mono() -> Palette {
    Palette::new(ColorDepth::Mono)
}

fn render(widget: impl Widget, width: u16, height: u16) -> Buffer {
    let mut buf = Buffer::empty(Rect::new(0, 0, width, height));
    widget.render(buf.area, &mut buf);
    buf
}

fn row(buf: &Buffer, y: u16) -> String {
    buffer_to_text(buf)
        .lines()
        .nth(usize::from(y))
        .unwrap_or("")
        .to_string()
}

// ---- Braille graph ----

#[test]
fn braille_full_sample_fills_every_dot_of_its_column() {
    // Two rows high = 8 levels; one sample at max fills the right dot column of the last cell.
    let buf = render(BrailleGraph::new(&[10.0], 10.0, mono()), 1, 2);
    // Right column, all four dots: 0x08|0x10|0x20|0x80 = 0xB8 → U+28B8.
    assert_eq!(buf[(0, 0)].symbol(), "⢸");
    assert_eq!(buf[(0, 1)].symbol(), "⢸");
}

#[test]
fn braille_fills_from_the_bottom_and_newest_is_rightmost() {
    // One row = 4 levels. Samples 2/4 and 4/4 of max: left column half, right column full.
    let buf = render(BrailleGraph::new(&[0.0, 5.0, 10.0], 10.0, mono()), 1, 1);
    // Only the newest two fit: left = 2 bottom dots (0x40|0x04), right = full (0xB8).
    assert_eq!(buf[(0, 0)].symbol(), "⣼");
}

#[test]
fn braille_shows_a_trickle_and_leaves_empty_cells_blank() {
    let buf = render(
        BrailleGraph::new(&[0.0, 0.0, 0.0, 0.01], 10.0, mono()),
        2,
        1,
    );
    assert_eq!(buf[(0, 0)].symbol(), " ", "no U+2800 in empty cells");
    assert_eq!(
        buf[(1, 0)].symbol(),
        "⢀",
        "a positive sample shows at least one dot"
    );
}

#[test]
fn braille_ignores_nonsense_scales_and_samples() {
    for max in [0.0, -1.0, f64::NAN] {
        let buf = render(BrailleGraph::new(&[5.0], max, mono()), 2, 2);
        assert_eq!(buffer_to_text(&buf).trim(), "", "max {max}");
    }
    let buf = render(BrailleGraph::new(&[f64::NAN, -3.0], 1.0, mono()), 1, 1);
    assert_eq!(buf[(0, 0)].symbol(), " ");
}

#[test]
fn braille_colours_by_height_or_by_value() {
    let palette = Palette::new(ColorDepth::Ansi16);
    let tall = render(BrailleGraph::new(&[9.0, 9.0], 9.0, palette), 1, 3);
    // Bottom row is the gradient's start (violet → magenta), top row its end (green).
    assert_eq!(tall[(0, 2)].fg, Color::Magenta);
    assert_eq!(tall[(0, 0)].fg, Color::Green);
    let flat = BrailleGraph::new(&[1.0, 1.0, 9.0, 9.0], 9.0, palette).color_by(ColorBy::Value);
    let flat = render(flat, 2, 1);
    assert_eq!(flat[(0, 0)].fg, Color::Magenta);
    assert_eq!(flat[(1, 0)].fg, Color::Green);
}

// ---- History ----

#[test]
fn history_keeps_the_newest_and_remembers_the_peak() {
    let mut history = RateHistory::new(3);
    for value in [5.0, 50.0, 1.0, 2.0, 3.0] {
        history.push(value);
    }
    assert_eq!(history.samples(), vec![1.0, 2.0, 3.0]);
    assert_eq!(history.latest(), 3.0);
    assert_eq!(history.peak(), 50.0, "the peak outlives the sample");
    history.push(f64::NAN);
    history.push(-4.0);
    assert_eq!(history.samples(), vec![3.0, 0.0, 0.0]);
}

// ---- Gauge ----

#[test]
fn gauge_fills_in_eighths() {
    let cases = [
        (0.0, "░░░░"),
        (0.5, "██░░"),
        (1.0, "████"),
        (0.25 + 1.0 / 32.0, "█▏░░"),
        (0.6, "██▍░"),
        (7.0, "████"),
        (f64::NAN, "░░░░"),
    ];
    for (ratio, want) in cases {
        let buf = render(GradientGauge::new(ratio, mono()), 4, 1);
        assert_eq!(row(&buf, 0), want, "ratio {ratio}");
    }
}

#[test]
fn gauge_warms_along_the_bar_and_dims_the_rest() {
    let buf = render(
        GradientGauge::new(0.5, Palette::new(ColorDepth::Ansi16)),
        6,
        1,
    );
    assert_eq!(buf[(0, 0)].fg, Color::Magenta);
    assert_eq!(buf[(2, 0)].fg, Color::Cyan);
    assert!(buf[(5, 0)].modifier.contains(Modifier::DIM));
}

// ---- Panel ----

#[test]
fn panel_cuts_labels_into_the_border() {
    let panel = Panel::new(mono())
        .title("send")
        .title_right("0:05")
        .footer("peak 9");
    let buf = render(panel, 30, 3);
    assert_eq!(row(&buf, 0), "╭─┐ send ┌──────────┐ 0:05 ┌─╮");
    assert_eq!(row(&buf, 1), "│                            │");
    assert_eq!(row(&buf, 2), "╰─┐ peak 9 ┌─────────────────╯");
}

#[test]
fn panel_drops_the_right_label_before_squeezing_the_left() {
    let panel = Panel::new(mono()).title("a long title").title_right("0:05");
    let buf = render(panel, 22, 2);
    assert_eq!(row(&buf, 0), "╭─┐ a long title ┌───╮");
}

#[test]
fn panel_label_text_does_not_inherit_the_border_colour() {
    let palette = Palette::new(ColorDepth::TrueColor);
    let panel = Panel::new(palette).title(Line::styled("name", Style::new().bold()));
    let buf = render(panel, 20, 2);
    assert_eq!(
        buf[(0, 0)].fg,
        palette.tone(Tone::Border).fg.unwrap_or_default()
    );
    assert_eq!(buf[(4, 0)].symbol(), "n");
    assert_eq!(
        buf[(4, 0)].fg,
        Color::Reset,
        "label text keeps its own (default) colour"
    );
}

#[test]
fn panel_inner_is_inside_the_border() {
    assert_eq!(Panel::inner(Rect::new(2, 3, 10, 5)), Rect::new(3, 4, 8, 3));
}

// ---- Stage line ----

fn stages() -> Vec<Stage<'static>> {
    vec![
        Stage::new("mailbox", StageState::Done),
        Stage::new("direct", StageState::Done).with_done_glyph("⚡", Tone::Direct),
        Stage::new("transfer", StageState::Active),
        Stage::new("verify", StageState::Pending),
    ]
}

#[test]
fn stage_line_tightens_then_compacts() {
    let stages = stages();
    let line = StageLine::new(&stages, mono(), 0.0);
    let text = |line: Line| line.to_string();
    assert_eq!(
        text(line.fitted(80)),
        "✓ mailbox ── ⚡ direct ── ⠋ transfer ── ○ verify"
    );
    assert_eq!(
        text(line.fitted(45)),
        "✓ mailbox ─ ⚡ direct ─ ⠋ transfer ─ ○ verify"
    );
    assert_eq!(text(line.fitted(20)), "✓ ⚡ ⠋ ○  transfer");
}

#[test]
fn stage_line_compact_names_the_failed_step() {
    let stages = [
        Stage::new("mailbox", StageState::Done),
        Stage::new("peer", StageState::Failed),
        Stage::new("transit", StageState::Pending),
    ];
    let line = StageLine::new(&stages, mono(), 0.0).compact();
    assert_eq!(line.to_string(), "✓ ✗ ○  peer");
}

// ---- Palette ----

#[test]
fn colour_depth_from_the_environment() {
    let cases = [
        (
            Some("1"),
            Some("truecolor"),
            Some("xterm-256color"),
            ColorDepth::Mono,
        ),
        (Some(""), Some("truecolor"), None, ColorDepth::TrueColor),
        (None, Some("24bit"), None, ColorDepth::TrueColor),
        (None, None, Some("screen-256color"), ColorDepth::Ansi256),
        (None, None, Some("xterm"), ColorDepth::Ansi16),
        (None, None, Some("linux"), ColorDepth::Ansi16),
        (None, None, None, ColorDepth::Ansi16),
    ];
    for (no_color, colorterm, term, want) in cases {
        assert_eq!(
            ColorDepth::from_vars(no_color, colorterm, term),
            want,
            "{no_color:?} {colorterm:?} {term:?}"
        );
    }
}

#[test]
fn every_depth_maps_the_palette_deliberately() {
    let ok = |depth| Palette::new(depth).tone(Tone::Ok).fg;
    assert_eq!(
        ok(ColorDepth::TrueColor),
        Some(Color::Rgb(0x04, 0xb5, 0x75))
    );
    assert!(matches!(ok(ColorDepth::Ansi256), Some(Color::Indexed(_))));
    assert_eq!(ok(ColorDepth::Ansi16), Some(Color::Green));
    assert_eq!(ok(ColorDepth::Mono), None);
    // 16 colours: grey is DIM, never bright black.
    let dim = Palette::new(ColorDepth::Ansi16).tone(Tone::Dim);
    assert_eq!(dim.fg, None);
    assert!(dim.add_modifier.contains(Modifier::DIM));
    // Mono: the code slab is still a slab.
    let slab = Palette::new(ColorDepth::Mono).tone(Tone::Slab);
    assert!(slab.add_modifier.contains(Modifier::REVERSED));
}

#[test]
fn gradient_runs_violet_to_green_and_clamps() {
    let palette = Palette::new(ColorDepth::TrueColor);
    assert_eq!(palette.gradient(0.0).fg, Some(Color::Rgb(0x7d, 0x56, 0xf4)));
    assert_eq!(palette.gradient(0.5).fg, Some(Color::Rgb(0x3e, 0xc1, 0xd3)));
    assert_eq!(palette.gradient(1.0).fg, Some(Color::Rgb(0x04, 0xb5, 0x75)));
    assert_eq!(palette.gradient(9.0), palette.gradient(1.0));
    assert_eq!(palette.gradient(f64::NAN), palette.gradient(0.0));
    // 256 colours: the cube index nearest violet (#875fff, index 99).
    let indexed = Palette::new(ColorDepth::Ansi256).gradient(0.0).fg;
    assert_eq!(indexed, Some(Color::Indexed(99)));
    assert_eq!(Palette::new(ColorDepth::Mono).gradient(0.5), Style::new());
}

// ---- Dumps ----

#[test]
fn text_dump_trims_and_counts_wide_glyphs_once() {
    let mut buf = Buffer::empty(Rect::new(0, 0, 8, 2));
    Line::from("⚡ ok").render(Rect::new(0, 0, 8, 1), &mut buf);
    assert_eq!(buffer_to_text(&buf), "⚡ ok\n\n");
}

#[test]
fn ansi_dump_resets_each_row_and_skips_wide_glyph_tails() {
    let mut buf = Buffer::empty(Rect::new(0, 0, 6, 1));
    let style = Style::new().fg(Color::Rgb(1, 2, 3)).bold();
    Line::styled("⚡x", style).render(buf.area, &mut buf);
    assert_eq!(buffer_to_ansi(&buf), "\x1b[0;1;38;2;1;2;3m⚡x\x1b[0m\n");
    // A background counts as visible, so only the one painted cell is emitted.
    let mut buf = Buffer::empty(Rect::new(0, 0, 3, 1));
    Line::styled("a", Style::new().fg(Color::Indexed(99)).bg(Color::Magenta))
        .render(Rect::new(0, 0, 1, 1), &mut buf);
    assert_eq!(buffer_to_ansi(&buf), "\x1b[0;38;5;99;45ma\x1b[0m\n");
}

// ---- The relay ramp ----

#[test]
fn the_relay_ramp_is_amber_at_every_depth_that_has_colour() {
    let relay = Palette::new(ColorDepth::TrueColor).with_ramp(Ramp::Relay);
    for t in [0.0, 0.5, 1.0] {
        let Some(Color::Rgb(r, g, b)) = relay.gradient(t).fg else {
            panic!("truecolor relay gradient at {t}");
        };
        assert!(r > g && g > b, "warm at {t}: {r} {g} {b}");
    }
    let direct = Palette::new(ColorDepth::TrueColor);
    assert_ne!(relay.gradient(0.5), direct.gradient(0.5));
    assert_eq!(direct.ramp, Ramp::Direct, "direct is the default");
    let sixteen = Palette::new(ColorDepth::Ansi16).with_ramp(Ramp::Relay);
    for t in [0.0, 0.5, 1.0] {
        assert_eq!(
            sixteen.gradient(t).fg,
            Some(Color::Yellow),
            "one band at {t}"
        );
    }
    let mono = mono().with_ramp(Ramp::Relay);
    assert_eq!(mono.gradient(0.5), Style::new());
    let ansi256 = Palette::new(ColorDepth::Ansi256).with_ramp(Ramp::Relay);
    assert!(matches!(ansi256.gradient(0.5).fg, Some(Color::Indexed(_))));
}

// ---- The ⚡ / ↯ heuristic ----

#[test]
fn the_narrow_glyph_is_used_where_the_wide_one_is_likely_to_break() {
    let truecolor = ColorDepth::TrueColor;
    let wide = |tmux, sty, term| Glyphs::from_vars(tmux, sty, term, truecolor) == Glyphs::WIDE;
    assert!(
        wide(None, None, Some("xterm-256color")),
        "an ordinary terminal"
    );
    assert!(
        wide(Some(""), Some(""), Some("xterm-ghostty")),
        "empty values do not count"
    );
    assert!(
        !wide(Some("/tmp/tmux-501/default,1,0"), None, Some("xterm")),
        "inside tmux"
    );
    assert!(
        !wide(None, Some("1234.pts-0"), Some("xterm")),
        "inside screen"
    );
    assert!(
        !wide(None, None, Some("screen-256color")),
        "TERM says screen"
    );
    assert!(!wide(None, None, Some("tmux-256color")), "TERM says tmux");
    assert!(!wide(None, None, Some("linux")), "the Linux console");
    for depth in [ColorDepth::Ansi16, ColorDepth::Mono] {
        assert_eq!(
            Glyphs::from_vars(None, None, Some("xterm"), depth),
            Glyphs::NARROW,
            "{depth:?}"
        );
    }
    assert_eq!(Glyphs::NARROW.direct, "↯");
    assert_eq!(ratatui::text::Span::raw(Glyphs::NARROW.direct).width(), 1);
    assert_eq!(ratatui::text::Span::raw(Glyphs::WIDE.direct).width(), 2);
}

// ---- Short buffers ----

#[test]
fn widgets_clip_to_the_buffer_instead_of_writing_outside_it() {
    // A panel, a graph and a gauge laid out for more rows than the viewport has (a short
    // terminal): drawing must clip, not panic on an out-of-bounds cell.
    let mut buf = Buffer::empty(Rect::new(0, 0, 20, 3));
    Panel::new(mono())
        .title("tall")
        .footer("lost")
        .render(Rect::new(0, 1, 20, 7), &mut buf);
    BrailleGraph::new(&[1.0, 2.0, 3.0], 3.0, mono()).render(Rect::new(1, 2, 18, 5), &mut buf);
    GradientGauge::new(0.5, mono()).render(Rect::new(0, 5, 20, 1), &mut buf);
    assert!(
        row(&buf, 1).starts_with("╭─┐ tall ┌"),
        "{}",
        buffer_to_text(&buf)
    );
}
