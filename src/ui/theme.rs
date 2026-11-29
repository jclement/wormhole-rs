//! The TUI's hues, in one place: hand-picked mid-tones that read on both dark and light
//! terminals. The palette in `ui::tui::widgets` maps them to whatever the terminal can show
//! (truecolor, the nearest of 256, one of the 16 named colours, or none under `NO_COLOR`),
//! so no drawing code names a colour of its own.

use ratatui::style::Color;

/// Borders, titles, the code slab, the cool end of the direct gradient.
pub(crate) const VIOLET: Color = Color::Rgb(0x7d, 0x56, 0xf4);
/// Text on the code slab.
pub(crate) const WHITE: Color = Color::Rgb(0xfa, 0xfa, 0xfa);
/// Success, done steps, the warm end of the direct gradient.
pub(crate) const GREEN: Color = Color::Rgb(0x04, 0xb5, 0x75);
/// The step in progress, the relay path, the middle of the relay gradient.
pub(crate) const AMBER: Color = Color::Rgb(0xf5, 0xa6, 0x23);
/// Failure.
pub(crate) const RED: Color = Color::Rgb(0xff, 0x5f, 0x87);
/// A direct path, the middle of the direct gradient.
pub(crate) const CYAN: Color = Color::Rgb(0x3e, 0xc1, 0xd3);
/// Secondary text in 256 colours and truecolor.
pub(crate) const GREY: Color = Color::Rgb(0x80, 0x80, 0x80);
