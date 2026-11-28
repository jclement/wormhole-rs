//! Every colour and text style the TUI uses, in one place, so the renderer never builds a
//! style inline and `NO_COLOR` is honoured by swapping one value rather than by `if`s scattered
//! through the drawing code.
//!
//! The palette is hand-picked mid-tones that read on both dark and light terminals. With
//! colour off (the `NO_COLOR` convention, <https://no-color.org>) every style keeps only its
//! modifiers (bold, dim, reversed), which are not colour and still give the code its slab.

use ratatui::style::{Color, Modifier, Style};

// ---- Palette ----

// Crate-visible so the btop-style widgets (`ui::tui::widgets`) share the same hues.

pub(crate) const VIOLET: Color = Color::Rgb(0x7d, 0x56, 0xf4);
pub(crate) const WHITE: Color = Color::Rgb(0xfa, 0xfa, 0xfa);
pub(crate) const GREEN: Color = Color::Rgb(0x04, 0xb5, 0x75);
pub(crate) const AMBER: Color = Color::Rgb(0xf5, 0xa6, 0x23);
pub(crate) const RED: Color = Color::Rgb(0xff, 0x5f, 0x87);
pub(crate) const CYAN: Color = Color::Rgb(0x3e, 0xc1, 0xd3);
pub(crate) const GREY: Color = Color::Rgb(0x80, 0x80, 0x80);
const QR_INK: Color = Color::White;
const QR_PAPER: Color = Color::Black;

/// The resolved set of styles for one run. Build it with [`Theme::new`]; renderers read the
/// fields and never construct a [`Style`] of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    /// Whether colour is on. Renderers use it only where a glyph choice depends on colour.
    pub color: bool,
    /// The panel border and title.
    pub border: Style,
    /// The wormhole code slab (the whole block, padding rows included).
    pub code: Style,
    /// The code slab once the peer has joined: the code no longer needs to shout.
    pub code_used: Style,
    /// Ordinary text.
    pub text: Style,
    /// Secondary text: hints, units, separators, pending steps.
    pub dim: Style,
    /// Emphasised words inside ordinary text (the peer command, file names).
    pub strong: Style,
    /// Completed steps and success.
    pub ok: Style,
    /// The step in progress and its spinner.
    pub active: Style,
    /// A direct transit connection.
    pub direct: Style,
    /// A relayed transit connection.
    pub relay: Style,
    /// Failure.
    pub error: Style,
    /// The filled part of the progress bar.
    pub bar_done: Style,
    /// The empty part of the progress bar.
    pub bar_todo: Style,
    /// QR modules. In colour the QR draws white-on-black so it scans on light terminals too.
    pub qr: Style,
    /// The QR's last character row when only its top half is QR: the ink of [`Theme::qr`]
    /// over the terminal's own background, so no strip of QR paper shows below the code.
    pub qr_edge: Style,
}

impl Theme {
    /// The theme for this run: the colour palette, or modifiers only when `color` is false.
    pub fn new(color: bool) -> Self {
        if color {
            Self::colored()
        } else {
            Self::plain()
        }
    }

    /// The theme the environment asks for: colour unless `NO_COLOR` is set to anything
    /// non-empty (the convention says an empty value does not count).
    pub fn from_env() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
        Self::new(!no_color)
    }

    fn colored() -> Self {
        let bold = Modifier::BOLD;
        Self {
            color: true,
            border: Style::new().fg(VIOLET),
            code: Style::new().fg(WHITE).bg(VIOLET).add_modifier(bold),
            code_used: Style::new().fg(GREY).add_modifier(bold),
            text: Style::new(),
            dim: Style::new().fg(GREY),
            strong: Style::new().add_modifier(bold),
            ok: Style::new().fg(GREEN).add_modifier(bold),
            active: Style::new().fg(AMBER).add_modifier(bold),
            direct: Style::new().fg(CYAN).add_modifier(bold),
            relay: Style::new().fg(AMBER).add_modifier(bold),
            error: Style::new().fg(RED).add_modifier(bold),
            bar_done: Style::new().fg(VIOLET),
            bar_todo: Style::new().fg(GREY),
            qr: Style::new().fg(QR_INK).bg(QR_PAPER),
            qr_edge: Style::new().fg(QR_INK).bg(Color::Reset),
        }
    }

    fn plain() -> Self {
        let bold = Style::new().add_modifier(Modifier::BOLD);
        let dim = Style::new().add_modifier(Modifier::DIM);
        Self {
            color: false,
            border: Style::new(),
            code: bold.add_modifier(Modifier::REVERSED),
            code_used: bold,
            text: Style::new(),
            dim,
            strong: bold,
            ok: bold,
            active: bold,
            direct: bold,
            relay: bold,
            error: bold,
            bar_done: Style::new(),
            bar_todo: dim,
            qr: Style::new(),
            qr_edge: Style::new(),
        }
    }
}
