//! btop-style building blocks the TUI is drawn with: a braille throughput graph, a gradient
//! gauge, rounded panels with tab-like titles, a stage line, a palette that degrades from
//! truecolor to 256 colours, 16 colours and no colour, the path glyphs (with a narrow fallback
//! for terminals that mis-measure `⚡`), and a frame dumper that turns a rendered buffer into
//! plain text or ANSI for review without a terminal.
//!
//! `view` composes them into the send and receive screens; `examples/tui_mockup` uses them
//! with fake data as a demo of the whole design.
//!
//! Every widget is a pure function of its inputs (no clock, no environment), so the same
//! frame renders identically in a test, in a dump and on screen. The two `detect`
//! constructors are the only parts that read the environment.

mod braille;
mod dump;
mod gauge;
mod glyphs;
mod history;
mod palette;
mod panel;
mod stages;

pub use braille::{BrailleGraph, ColorBy};
pub use dump::{buffer_to_ansi, buffer_to_text};
pub use gauge::GradientGauge;
pub use glyphs::Glyphs;
pub use history::RateHistory;
pub use palette::{ColorDepth, Palette, Ramp, Tone};
pub use panel::Panel;
pub use stages::{Stage, StageLine, StageState, spinner_frame};
