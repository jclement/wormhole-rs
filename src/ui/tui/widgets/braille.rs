//! The btop-style area graph: each terminal cell is one braille character, a 2×4 grid of dots,
//! so a graph `w` cells wide and `h` tall plots `2w` samples at `4h` levels. Filled from the
//! bottom (an area chart, not a line), newest sample at the right edge so it scrolls left as
//! time passes.
//!
//! Cells with no dots are left as spaces rather than U+2800 (the blank braille pattern), so a
//! mouse selection across the graph copies whitespace, not invisible characters.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::widgets::Widget;

use super::palette::Palette;

/// Dots per braille cell, vertically.
const DOTS_HIGH: usize = 4;

/// Braille dot bits for the left and right dot columns, bottom dot first (Unicode numbers the
/// dots 1-2-3-7 down the left and 4-5-6-8 down the right).
const LEFT_BOTTOM_UP: [u8; DOTS_HIGH] = [0x40, 0x04, 0x02, 0x01];
const RIGHT_BOTTOM_UP: [u8; DOTS_HIGH] = [0x80, 0x20, 0x10, 0x08];

/// The first braille pattern; a cell's character is this plus its dot bits.
const BRAILLE_BASE: u32 = 0x2800;

/// How cells are coloured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorBy {
    /// By the cell row's height in the graph, like btop: the top of a tall graph is "hot".
    Height,
    /// By the cell's own value relative to the maximum: for one-row sparklines, where every
    /// cell is on the same row and height colouring would be one flat colour.
    Value,
}

/// An area graph of evenly spaced samples, drawn in braille.
#[derive(Debug, Clone)]
pub struct BrailleGraph<'a> {
    samples: &'a [f64],
    max: f64,
    palette: Palette,
    color_by: ColorBy,
}

impl<'a> BrailleGraph<'a> {
    /// A graph of `samples` (oldest first; only the newest that fit are drawn) scaled so
    /// `max` reaches the top. A non-positive `max` draws nothing.
    pub fn new(samples: &'a [f64], max: f64, palette: Palette) -> Self {
        Self {
            samples,
            max,
            palette,
            color_by: ColorBy::Height,
        }
    }

    /// Chooses how cells are coloured (default [`ColorBy::Height`]).
    pub fn color_by(mut self, color_by: ColorBy) -> Self {
        self.color_by = color_by;
        self
    }

    /// The level (0..=`levels`) a sample reaches. Any positive sample shows at least one dot,
    /// so a slow trickle is visibly not zero.
    fn level(&self, sample: f64, levels: usize) -> usize {
        // Written to also reject NaN, which fails every comparison.
        let positive = |value: f64| value.is_finite() && value > 0.0;
        if !positive(self.max) || !positive(sample) {
            return 0;
        }
        let scaled = (sample / self.max * levels as f64).round() as usize;
        scaled.clamp(1, levels)
    }

    /// The samples drawn into a graph `width` cells wide, right-aligned: `None` for dot
    /// columns before the history starts.
    fn visible(&self, width: usize) -> Vec<Option<f64>> {
        let columns = width * 2;
        let shown = self.samples.len().min(columns);
        let start = self.samples.len() - shown;
        let mut out = vec![None; columns - shown];
        out.extend(self.samples[start..].iter().copied().map(Some));
        out
    }
}

/// The dot bits for one dot column holding `level` levels, of which `row_from_bottom`'s four
/// are this cell's.
fn column_bits(level: usize, row_from_bottom: usize, bottom_up: &[u8; DOTS_HIGH]) -> u8 {
    let filled = level
        .saturating_sub(row_from_bottom * DOTS_HIGH)
        .min(DOTS_HIGH);
    bottom_up[..filled].iter().fold(0, |bits, bit| bits | bit)
}

impl Widget for BrailleGraph<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let area = area.intersection(buf.area);
        let (width, height) = (usize::from(area.width), usize::from(area.height));
        if width == 0 || height == 0 {
            return;
        }
        let levels = height * DOTS_HIGH;
        let columns = self.visible(width);
        for cell_x in 0..width {
            let left = columns[cell_x * 2].map_or(0, |s| self.level(s, levels));
            let right = columns[cell_x * 2 + 1].map_or(0, |s| self.level(s, levels));
            let value = columns[cell_x * 2]
                .unwrap_or(0.0)
                .max(columns[cell_x * 2 + 1].unwrap_or(0.0));
            for row_from_bottom in 0..height {
                let bits = column_bits(left, row_from_bottom, &LEFT_BOTTOM_UP)
                    | column_bits(right, row_from_bottom, &RIGHT_BOTTOM_UP);
                if bits == 0 {
                    continue;
                }
                let t = match self.color_by {
                    ColorBy::Height => (row_from_bottom as f64 + 0.5) / height as f64,
                    ColorBy::Value if self.max > 0.0 => value / self.max,
                    ColorBy::Value => 0.0,
                };
                let glyph = char::from_u32(BRAILLE_BASE + u32::from(bits)).unwrap_or(' ');
                let x = area.x + cell_x as u16;
                let y = area.bottom() - 1 - row_from_bottom as u16;
                buf[(x, y)]
                    .set_char(glyph)
                    .set_style(self.palette.gradient(t));
            }
        }
    }
}
