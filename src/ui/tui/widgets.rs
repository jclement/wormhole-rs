//! btop-style building blocks for the proposed TUI redesign: a braille throughput graph, a
//! gradient gauge, rounded panels with tab-like titles, a stage line, a palette that degrades
//! from truecolor to 256 colours, 16 colours and no colour, and a frame dumper that turns a
//! rendered buffer into plain text or ANSI for review without a terminal.
//!
//! Nothing in the shipping send/receive TUI uses these yet: `examples/tui_mockup` composes
//! them into the proposed screens so the look can be judged first. They are in the library,
//! not the example, so the real renderer can adopt them without a rewrite.
//!
//! Every widget is a pure function of its inputs (no clock, no environment), so the same
//! frame renders identically in a test, in a dump and on screen.

mod braille;
mod dump;
mod gauge;
mod history;
mod palette;
mod panel;
mod stages;

pub use braille::{BrailleGraph, ColorBy};
pub use dump::{buffer_to_ansi, buffer_to_text};
pub use gauge::GradientGauge;
pub use history::RateHistory;
pub use palette::{ColorDepth, Palette, Tone};
pub use panel::Panel;
pub use stages::{Stage, StageLine, StageState, spinner_frame};
