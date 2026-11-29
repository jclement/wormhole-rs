//! The stage line: where the transfer is, as a row of labelled steps joined by rules.
//!
//! ```text
//! ✓ mailbox ── ✓ peer ── ⚡ direct ── ⠼ transfer ── ○ verify
//! ```
//!
//! Done steps and the rules between them are green, the active step amber with a spinner,
//! pending steps dim. When the full form does not fit it tightens the rules, then falls back
//! to glyphs only with the active step's label (`✓ ✓ ⚡ ⠼ ○  transfer`), so it never clips
//! mid-word.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::Widget;

use super::palette::{Palette, Tone};

/// Spinner frames for the active step (braille, like btop's).
const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// Spinner frames per second: fast enough to read as alive, slow enough to stay calm.
const SPINNER_HZ: f64 = 12.0;

/// The spinner glyph `seconds` into a run.
pub fn spinner_frame(seconds: f64) -> &'static str {
    let frame = if seconds.is_finite() && seconds > 0.0 {
        (seconds * SPINNER_HZ) as usize % SPINNER.len()
    } else {
        0
    };
    SPINNER[frame]
}

/// How far one step has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageState {
    /// Not started.
    Pending,
    /// In progress: drawn with the spinner.
    Active,
    /// Finished.
    Done,
    /// Where the run stopped.
    Failed,
}

/// One step: its label and state, plus an optional glyph that replaces the state's own when
/// done (transit shows `⚡` or `↻` rather than `✓`, so the path is visible at a glance).
#[derive(Debug, Clone, PartialEq)]
pub struct Stage<'a> {
    /// The step's name: `mailbox`, `peer`, `direct`, `transfer`…
    pub label: &'a str,
    /// Its state.
    pub state: StageState,
    /// Replaces `✓` when done, in this tone.
    pub done_glyph: Option<(&'a str, Tone)>,
}

impl<'a> Stage<'a> {
    /// A step with the usual glyphs.
    pub fn new(label: &'a str, state: StageState) -> Self {
        Self {
            label,
            state,
            done_glyph: None,
        }
    }

    /// The same step with `glyph` (in `tone`) shown instead of `✓` once done.
    pub fn with_done_glyph(mut self, glyph: &'a str, tone: Tone) -> Self {
        self.done_glyph = Some((glyph, tone));
        self
    }
}

/// A row of [`Stage`]s.
#[derive(Debug, Clone)]
pub struct StageLine<'a> {
    stages: &'a [Stage<'a>],
    palette: Palette,
    spinner: &'static str,
}

impl<'a> StageLine<'a> {
    /// A stage line; `seconds` drives the spinner.
    pub fn new(stages: &'a [Stage<'a>], palette: Palette, seconds: f64) -> Self {
        Self {
            stages,
            palette,
            spinner: spinner_frame(seconds),
        }
    }

    fn glyph(&self, stage: &Stage<'a>) -> Span<'a> {
        let tone = |tone| self.palette.tone(tone);
        match (stage.state, stage.done_glyph) {
            (StageState::Done, Some((glyph, glyph_tone))) => Span::styled(glyph, tone(glyph_tone)),
            (StageState::Done, None) => Span::styled("✓", tone(Tone::Ok)),
            (StageState::Active, _) => Span::styled(self.spinner, tone(Tone::Active)),
            (StageState::Failed, _) => Span::styled("✗", tone(Tone::Error)),
            (StageState::Pending, _) => Span::styled("○", tone(Tone::Dim)),
        }
    }

    fn label_tone(state: StageState) -> Tone {
        match state {
            StageState::Done => Tone::Text,
            StageState::Active => Tone::Active,
            StageState::Failed => Tone::Error,
            StageState::Pending => Tone::Dim,
        }
    }

    /// The full form, with rules `rule` wide between steps.
    pub fn full(&self, rule: &'static str) -> Line<'a> {
        let mut spans = Vec::new();
        for (index, stage) in self.stages.iter().enumerate() {
            if index > 0 {
                let joined = self.stages[index - 1].state == StageState::Done;
                let tone = if joined { Tone::Ok } else { Tone::Dim };
                spans.push(Span::styled(format!(" {rule} "), self.palette.tone(tone)));
            }
            spans.push(self.glyph(stage));
            let tone = self.palette.tone(Self::label_tone(stage.state));
            spans.push(Span::styled(format!(" {}", stage.label), tone));
        }
        Line::from(spans)
    }

    /// The compact form: every glyph, then the label of the step that matters now (the
    /// failed one, else the active one, else the last done).
    pub fn compact(&self) -> Line<'a> {
        let mut spans = Vec::new();
        for stage in self.stages {
            spans.push(self.glyph(stage));
            spans.push(Span::raw(" "));
        }
        let current = self
            .stages
            .iter()
            .find(|s| s.state == StageState::Failed)
            .or_else(|| self.stages.iter().find(|s| s.state == StageState::Active))
            .or_else(|| self.stages.iter().rfind(|s| s.state == StageState::Done));
        if let Some(stage) = current {
            let tone = self.palette.tone(Self::label_tone(stage.state));
            spans.push(Span::styled(format!(" {}", stage.label), tone));
        }
        Line::from(spans)
    }

    /// The widest form that fits in `width` columns.
    pub fn fitted(&self, width: u16) -> Line<'a> {
        for rule in ["──", "─"] {
            let line = self.full(rule);
            if line.width() <= usize::from(width) {
                return line;
            }
        }
        self.compact()
    }
}

impl Widget for StageLine<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        self.fitted(area.width).render(area, buf);
    }
}
