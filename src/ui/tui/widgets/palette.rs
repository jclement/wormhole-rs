//! Colour for the btop-style widgets, resolved once per run for what the terminal can show.
//!
//! The hues are the TUI's own (`ui::theme`), so the redesign keeps today's look. What is new is
//! *depth*: a gradient needs truecolor to be smooth, but ssh sessions, tmux without `Tc`, the
//! macOS Terminal and the Linux console often have 256 or 16 colours, where a 24-bit escape is
//! either approximated badly or shown as garbage. Each depth gets a deliberate mapping instead:
//! nearest xterm-256 index, a few named ANSI colours in bands, or modifiers only (`NO_COLOR`).
//!
//! Everything is mid-tone on purpose so it reads on dark *and* light backgrounds; grey text in
//! 16-colour mode is the DIM modifier rather than "bright black", which some dark schemes make
//! nearly invisible.

use ratatui::style::{Color, Modifier, Style};

use crate::ui::theme::{AMBER, CYAN, GREEN, GREY, RED, VIOLET, WHITE};

/// How many colours the terminal can show, from best to none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorDepth {
    /// 24-bit colour (`COLORTERM=truecolor` or `24bit`).
    TrueColor,
    /// The xterm 256-colour palette (`TERM=*-256color`).
    Ansi256,
    /// The 16 named ANSI colours: the safe floor for any colour terminal.
    Ansi16,
    /// No colour at all (`NO_COLOR`): modifiers only, the shapes carry the meaning.
    Mono,
}

impl ColorDepth {
    /// The depth the environment asks for. See [`ColorDepth::from_vars`].
    pub fn detect() -> Self {
        let var = |name| std::env::var(name).ok();
        Self::from_vars(
            var("NO_COLOR").as_deref(),
            var("COLORTERM").as_deref(),
            var("TERM").as_deref(),
        )
    }

    /// The depth for these values of `NO_COLOR`, `COLORTERM` and `TERM`. A non-empty
    /// `NO_COLOR` wins (the convention ignores an empty one); then `COLORTERM` advertising
    /// truecolor; then a `TERM` naming 256 colours; anything else gets the 16-colour floor,
    /// which every colour terminal (and tmux, and the Linux console) renders correctly.
    pub fn from_vars(no_color: Option<&str>, colorterm: Option<&str>, term: Option<&str>) -> Self {
        if no_color.is_some_and(|value| !value.is_empty()) {
            return Self::Mono;
        }
        if matches!(colorterm, Some("truecolor" | "24bit")) {
            return Self::TrueColor;
        }
        if term.is_some_and(|term| term.contains("256color")) {
            return Self::Ansi256;
        }
        Self::Ansi16
    }
}

/// What a piece of text means, which the palette turns into a style.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Ordinary text: the terminal's own colour.
    Text,
    /// Secondary text: labels, units, separators, pending stages.
    Dim,
    /// Emphasis inside ordinary text (file names, the peer command).
    Strong,
    /// Panel borders.
    Border,
    /// Panel titles and the brand accent.
    Accent,
    /// Completed stages, success.
    Ok,
    /// The stage in progress, waiting.
    Active,
    /// Failure.
    Error,
    /// A direct transit connection.
    Direct,
    /// A relayed transit connection.
    Relay,
    /// The wormhole code while it waits for the peer: the one thing on screen that shouts.
    Slab,
}

/// Which gradient graphs and gauges use: the path the bytes take, visible at a glance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ramp {
    /// Violet → cyan → green: a direct connection (and the default).
    Direct,
    /// Burnt orange → amber → gold: bytes going through the transit relay.
    Relay,
}

impl Ramp {
    /// The gradient's stops, coolest (empty, slow) to warmest (full, fast).
    fn stops(self) -> [Color; 3] {
        match self {
            Ramp::Direct => [VIOLET, CYAN, GREEN],
            Ramp::Relay => [RELAY_LOW, AMBER, RELAY_HIGH],
        }
    }

    /// The 16-colour bands. The relay ramp is one band: yellow is the only amber there is,
    /// and red would read as an error.
    fn bands(self) -> [Color; 3] {
        match self {
            Ramp::Direct => [Color::Magenta, Color::Cyan, Color::Green],
            Ramp::Relay => [Color::Yellow; 3],
        }
    }
}

/// The relay ramp's ends: darker and lighter than the theme's amber, both still mid-tones so
/// the graph reads on a light background.
const RELAY_LOW: Color = Color::Rgb(0xc8, 0x5a, 0x10);
const RELAY_HIGH: Color = Color::Rgb(0xe8, 0xb8, 0x2a);

/// Resolved colours for one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    /// The depth everything is mapped to.
    pub depth: ColorDepth,
    /// The gradient [`Palette::gradient`] walks.
    pub ramp: Ramp,
}

impl Palette {
    /// A palette for `depth`, with the direct ramp.
    pub fn new(depth: ColorDepth) -> Self {
        Self {
            depth,
            ramp: Ramp::Direct,
        }
    }

    /// The same palette with gradients along `ramp`.
    pub fn with_ramp(self, ramp: Ramp) -> Self {
        Self { ramp, ..self }
    }

    /// Whether any colour is drawn. Callers use it only where a glyph choice depends on it.
    pub fn has_color(&self) -> bool {
        self.depth != ColorDepth::Mono
    }

    /// The style for text of this tone.
    pub fn tone(&self, tone: Tone) -> Style {
        let bold = Modifier::BOLD;
        if self.depth == ColorDepth::Mono {
            return mono_tone(tone);
        }
        let fg = |color| self.fg(color);
        match tone {
            Tone::Text => Style::new(),
            Tone::Dim => self.dim(),
            Tone::Strong => Style::new().add_modifier(bold),
            Tone::Border => fg(VIOLET),
            Tone::Accent => fg(VIOLET).add_modifier(bold),
            Tone::Ok => fg(GREEN).add_modifier(bold),
            Tone::Active | Tone::Relay => fg(AMBER).add_modifier(bold),
            Tone::Error => fg(RED).add_modifier(bold),
            Tone::Direct => fg(CYAN).add_modifier(bold),
            Tone::Slab => fg(WHITE).bg(self.map(VIOLET)).add_modifier(bold),
        }
    }

    /// The foreground style at `t` (clamped to 0..=1) along the palette's [`Ramp`].
    /// Truecolor interpolates; 256 colours take the nearest index; 16 colours use three
    /// bands; mono has no colour.
    pub fn gradient(&self, t: f64) -> Style {
        let t = if t.is_finite() {
            t.clamp(0.0, 1.0)
        } else {
            0.0
        };
        match self.depth {
            ColorDepth::Mono => Style::new(),
            ColorDepth::Ansi16 => {
                let bands = self.ramp.bands();
                let band = ((t * 3.0) as usize).min(bands.len() - 1);
                Style::new().fg(bands[band])
            }
            ColorDepth::TrueColor | ColorDepth::Ansi256 => {
                self.fg(lerp_stops(&self.ramp.stops(), t))
            }
        }
    }

    /// Text in the theme's grey: the colour itself in 256/truecolor, the DIM modifier in 16
    /// colours (where "bright black" vanishes on some dark schemes).
    fn dim(&self) -> Style {
        match self.depth {
            ColorDepth::Ansi16 | ColorDepth::Mono => Style::new().add_modifier(Modifier::DIM),
            _ => self.fg(GREY),
        }
    }

    fn fg(&self, color: Color) -> Style {
        Style::new().fg(self.map(color))
    }

    /// One of the theme's RGB colours as this depth shows it.
    fn map(&self, color: Color) -> Color {
        let Color::Rgb(r, g, b) = color else {
            return color;
        };
        match self.depth {
            ColorDepth::TrueColor => color,
            ColorDepth::Ansi256 => Color::Indexed(nearest_xterm256(r, g, b)),
            ColorDepth::Ansi16 => nearest_named(color),
            ColorDepth::Mono => Color::Reset,
        }
    }
}

/// Mono styles: bold where colour would have carried emphasis, reverse
/// video for the code slab so it is still a slab.
fn mono_tone(tone: Tone) -> Style {
    let bold = Style::new().add_modifier(Modifier::BOLD);
    match tone {
        Tone::Text | Tone::Border => Style::new(),
        Tone::Dim => Style::new().add_modifier(Modifier::DIM),
        Tone::Slab => bold.add_modifier(Modifier::REVERSED),
        _ => bold,
    }
}

/// The 16-colour stand-in for each theme colour.
fn nearest_named(color: Color) -> Color {
    match color {
        c if c == VIOLET => Color::Magenta,
        c if c == GREEN => Color::Green,
        c if c == AMBER => Color::Yellow,
        c if c == RED => Color::Red,
        c if c == CYAN => Color::Cyan,
        c if c == WHITE => Color::White,
        _ => Color::Reset,
    }
}

/// Linear interpolation along `stops` at `t` in 0..=1.
fn lerp_stops(stops: &[Color; 3], t: f64) -> Color {
    let segments = (stops.len() - 1) as f64;
    let position = t * segments;
    let index = (position.floor() as usize).min(stops.len() - 2);
    let local = position - index as f64;
    let (Color::Rgb(r0, g0, b0), Color::Rgb(r1, g1, b1)) = (stops[index], stops[index + 1]) else {
        return stops[0];
    };
    let mix = |a: u8, b: u8| (f64::from(a) + (f64::from(b) - f64::from(a)) * local).round() as u8;
    Color::Rgb(mix(r0, r1), mix(g0, g1), mix(b0, b1))
}

/// The xterm-256 index closest to an RGB colour: the better of the 6×6×6 cube (16–231) and
/// the 24-step grey ramp (232–255), by squared distance.
pub(crate) fn nearest_xterm256(r: u8, g: u8, b: u8) -> u8 {
    const CUBE: [u8; 6] = [0, 95, 135, 175, 215, 255];
    let level = |v: u8| {
        (0..CUBE.len())
            .min_by_key(|&i| (i32::from(CUBE[i]) - i32::from(v)).abs())
            .unwrap_or(0)
    };
    let (ri, gi, bi) = (level(r), level(g), level(b));
    let cube_index = 16 + 36 * ri + 6 * gi + bi;
    let cube_rgb = (CUBE[ri], CUBE[gi], CUBE[bi]);

    let average = (u32::from(r) + u32::from(g) + u32::from(b)) / 3;
    let grey_step = (average.saturating_sub(8) / 10).min(23) as u8;
    let grey_value = 8 + 10 * grey_step;
    let grey_rgb = (grey_value, grey_value, grey_value);

    let distance = |(cr, cg, cb): (u8, u8, u8)| {
        let d = |a: u8, b: u8| (i32::from(a) - i32::from(b)).pow(2);
        d(cr, r) + d(cg, g) + d(cb, b)
    };
    if distance(grey_rgb) < distance(cube_rgb) {
        232 + grey_step
    } else {
        cube_index as u8
    }
}
