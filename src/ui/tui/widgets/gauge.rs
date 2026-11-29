//! A progress gauge whose filled part runs along the palette's gradient, with eighth-block
//! partial cells so it creeps smoothly instead of jumping a whole cell at a time. The empty
//! part is a light shade in the dim tone, so without colour the shape alone still reads.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::widgets::Widget;

use super::palette::{Palette, Tone};

/// Partial cells, one to seven eighths full.
const EIGHTHS: [char; 7] = ['▏', '▎', '▍', '▌', '▋', '▊', '▉'];
const FULL: char = '█';
const EMPTY: char = '░';

/// A one-row gradient progress bar.
#[derive(Debug, Clone, Copy)]
pub struct GradientGauge {
    ratio: f64,
    palette: Palette,
}

impl GradientGauge {
    /// A gauge `ratio` full (clamped to 0..=1; not-a-number counts as empty).
    pub fn new(ratio: f64, palette: Palette) -> Self {
        let ratio = if ratio.is_finite() {
            ratio.clamp(0.0, 1.0)
        } else {
            0.0
        };
        Self { ratio, palette }
    }
}

impl Widget for GradientGauge {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let area = area.intersection(buf.area);
        if area.width == 0 || area.height == 0 {
            return;
        }
        let width = usize::from(area.width);
        let eighths = (self.ratio * (width * 8) as f64).round() as usize;
        let (full, partial) = (eighths / 8, eighths % 8);
        let y = area.y;
        for cell in 0..width {
            let x = area.x + cell as u16;
            // The colour is the cell's position along the whole bar, not along the filled part,
            // so the bar warms as it fills rather than always ending green.
            let t = (cell as f64 + 0.5) / width as f64;
            let (glyph, style) = if cell < full {
                (FULL, self.palette.gradient(t))
            } else if cell == full && partial > 0 {
                (EIGHTHS[partial - 1], self.palette.gradient(t))
            } else {
                (EMPTY, self.palette.tone(Tone::Dim))
            };
            buf[(x, y)].set_char(glyph).set_style(style);
        }
    }
}
