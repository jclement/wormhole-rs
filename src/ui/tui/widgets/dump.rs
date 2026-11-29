//! Turns a rendered buffer into text: plain (for committed review dumps and diffs) or with ANSI
//! SGR escapes (to `cat` in a terminal and see the colours). Lets a frame be reviewed without
//! a TTY, in a pull request or a chat.

use std::fmt::Write as _;

use ratatui::buffer::Buffer;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;

/// The buffer's characters, one line per row, trailing spaces trimmed, no styling.
pub fn buffer_to_text(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in buf.area.top()..buf.area.bottom() {
        let mut line = String::new();
        let mut covered = 0;
        for x in buf.area.left()..buf.area.right() {
            let symbol = buf[(x, y)].symbol();
            if covered == 0 {
                line.push_str(symbol);
            }
            covered = covered.max(symbol_width(symbol)).saturating_sub(1);
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// The buffer with SGR escapes for colours and modifiers, one line per row. Each row ends
/// with a reset, so a row never bleeds style into the next or into the shell afterwards.
pub fn buffer_to_ansi(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in buf.area.top()..buf.area.bottom() {
        let last = last_visible_column(buf, y);
        let mut current = Style::reset();
        let mut covered = 0;
        for x in buf.area.left()..last {
            let cell = &buf[(x, y)];
            // A wide glyph (⚡) covers the next cell too; ratatui leaves a blank there that
            // the terminal must not see, or everything after it shifts right.
            let skip = covered > 0;
            covered = covered.max(symbol_width(cell.symbol())).saturating_sub(1);
            if skip {
                continue;
            }
            let style = cell.style();
            if style != current {
                out.push_str(&sgr(style));
                current = style;
            }
            out.push_str(cell.symbol());
        }
        out.push_str("\x1b[0m\n");
    }
    out
}

/// Columns a cell's symbol takes on a terminal (2 for wide glyphs like `⚡`).
fn symbol_width(symbol: &str) -> usize {
    Span::raw(symbol).width()
}

/// One past the last column on row `y` that shows anything (a glyph or a background).
fn last_visible_column(buf: &Buffer, y: u16) -> u16 {
    (buf.area.left()..buf.area.right())
        .rev()
        .find(|&x| {
            let cell = &buf[(x, y)];
            cell.symbol() != " " || cell.bg != Color::Reset
        })
        .map_or(buf.area.left(), |x| x + 1)
}

/// A full SGR sequence for `style`, starting from a reset so styles never accumulate.
fn sgr(style: Style) -> String {
    let mut codes = vec!["0".to_string()];
    let modifiers = [
        (Modifier::BOLD, "1"),
        (Modifier::DIM, "2"),
        (Modifier::ITALIC, "3"),
        (Modifier::UNDERLINED, "4"),
        (Modifier::REVERSED, "7"),
    ];
    let on = style.add_modifier - style.sub_modifier;
    for (modifier, code) in modifiers {
        if on.contains(modifier) {
            codes.push(code.to_string());
        }
    }
    if let Some(code) = style.fg.and_then(|c| color_code(c, false)) {
        codes.push(code);
    }
    if let Some(code) = style.bg.and_then(|c| color_code(c, true)) {
        codes.push(code);
    }
    let mut out = String::from("\x1b[");
    let _ = write!(out, "{}m", codes.join(";"));
    out
}

/// The SGR parameters for a colour, foreground or background; `None` for the default.
fn color_code(color: Color, background: bool) -> Option<String> {
    let (base, bright, extended) = if background {
        (40, 100, 48)
    } else {
        (30, 90, 38)
    };
    let named = |offset: u8, is_bright: bool| {
        let start = if is_bright { bright } else { base };
        Some((start + offset).to_string())
    };
    match color {
        Color::Reset => None,
        Color::Black => named(0, false),
        Color::Red => named(1, false),
        Color::Green => named(2, false),
        Color::Yellow => named(3, false),
        Color::Blue => named(4, false),
        Color::Magenta => named(5, false),
        Color::Cyan => named(6, false),
        Color::Gray => named(7, false),
        Color::DarkGray => named(0, true),
        Color::LightRed => named(1, true),
        Color::LightGreen => named(2, true),
        Color::LightYellow => named(3, true),
        Color::LightBlue => named(4, true),
        Color::LightMagenta => named(5, true),
        Color::LightCyan => named(6, true),
        Color::White => named(7, true),
        Color::Indexed(index) => Some(format!("{extended};5;{index}")),
        Color::Rgb(r, g, b) => Some(format!("{extended};2;{r};{g};{b}")),
    }
}
