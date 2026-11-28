//! A rounded panel with btop's tab-like titles cut into its border:
//!
//! ```text
//! ╭─┐ ↑ send ┌───────────────────────────┐ 0:05 ┌─╮
//! │                                               │
//! ╰─┐ peak 92 MiB/s ┌─────────────────────────────╯
//! ```
//!
//! Up to four labels: top-left, top-right, bottom-left, bottom-right. When the two on one edge
//! do not both fit, the right one is dropped (it is always the less important: a clock, a
//! figure that also appears inside); a left one that does not fit is truncated.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::Line;
use ratatui::widgets::{Block, BorderType, Widget};

use super::palette::{Palette, Tone};

/// Border cells kept between a corner and a label (`╭─┐`), so the corner still reads as one.
const CORNER_RUN: u16 = 2;

/// The bracket and padding a label adds around its text: `┐ ` and ` ┌`.
const LABEL_CHROME: u16 = 4;

/// A rounded, titled box. Render it, then draw the content into [`Panel::inner`].
#[derive(Debug, Clone)]
pub struct Panel<'a> {
    palette: Palette,
    border: Style,
    top_left: Option<Line<'a>>,
    top_right: Option<Line<'a>>,
    bottom_left: Option<Line<'a>>,
    bottom_right: Option<Line<'a>>,
}

impl<'a> Panel<'a> {
    /// A panel with the palette's border colour and no labels.
    pub fn new(palette: Palette) -> Self {
        Self {
            palette,
            border: palette.tone(Tone::Border),
            top_left: None,
            top_right: None,
            bottom_left: None,
            bottom_right: None,
        }
    }

    /// Draws the border in `tone` instead (an error card is red, a finished one green).
    pub fn tone(mut self, tone: Tone) -> Self {
        self.border = self.palette.tone(tone);
        self
    }

    /// The label at the top left: what the panel is.
    pub fn title(mut self, line: impl Into<Line<'a>>) -> Self {
        self.top_left = Some(line.into());
        self
    }

    /// The label at the top right, dropped first when space runs out.
    pub fn title_right(mut self, line: impl Into<Line<'a>>) -> Self {
        self.top_right = Some(line.into());
        self
    }

    /// The label at the bottom left.
    pub fn footer(mut self, line: impl Into<Line<'a>>) -> Self {
        self.bottom_left = Some(line.into());
        self
    }

    /// The label at the bottom right, dropped first when space runs out.
    pub fn footer_right(mut self, line: impl Into<Line<'a>>) -> Self {
        self.bottom_right = Some(line.into());
        self
    }

    /// The area inside the border.
    pub fn inner(area: Rect) -> Rect {
        Block::bordered().inner(area)
    }

    /// Cuts the labels for one edge into row `y`.
    fn edge(&self, buf: &mut Buffer, area: Rect, y: u16, labels: (&Option<Line>, &Option<Line>)) {
        let room = area.width.saturating_sub(2 * CORNER_RUN);
        let width_of = |line: &Line| line.width() as u16 + LABEL_CHROME;
        let left_width = labels.0.as_ref().map_or(0, width_of);
        let right_width = labels.1.as_ref().map_or(0, width_of);
        if let Some(line) = labels.0 {
            self.label(buf, area.x + CORNER_RUN, y, left_width.min(room), line);
        }
        if let Some(line) = labels.1
            && left_width + right_width < room
        {
            let x = area.right() - CORNER_RUN - right_width;
            self.label(buf, x, y, right_width, line);
        }
    }

    /// Writes `┐ text ┌` at (`x`, `y`) in at most `width` cells.
    fn label(&self, buf: &mut Buffer, x: u16, y: u16, width: u16, line: &Line) {
        if width < LABEL_CHROME + 1 {
            return;
        }
        // Cell styles patch rather than replace, so the border colour under the label must be
        // cleared first or text without its own colour would come out in the border's.
        let inside = Rect::new(x + 1, y, width - 2, 1);
        for column in inside.left()..inside.right() {
            buf[(column, y)].set_char(' ').set_style(Style::reset());
        }
        buf[(x, y)].set_char('┐').set_style(self.border);
        let text = Rect::new(x + 2, y, width - LABEL_CHROME, 1);
        line.clone().render(text, buf);
        buf[(x + width - 1, y)].set_char('┌').set_style(self.border);
    }
}

impl Widget for Panel<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        // A panel taller than the viewport (a short terminal) loses its bottom rows rather
        // than indexing outside the buffer.
        let area = area.intersection(buf.area);
        if area.width < 2 || area.height < 2 {
            return;
        }
        Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(self.border)
            .render(area, buf);
        self.edge(buf, area, area.y, (&self.top_left, &self.top_right));
        self.edge(
            buf,
            area,
            area.bottom() - 1,
            (&self.bottom_left, &self.bottom_right),
        );
    }
}
