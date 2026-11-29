//! The symbols for the transit path, chosen once per run for what the terminal will draw at
//! the width ratatui assumes.
//!
//! `⚡` (U+26A1) has emoji presentation, so Unicode calls it two columns wide and ratatui leaves
//! a blank cell after it. A terminal that draws it one column wide (tmux and screen with some
//! fonts or settings, the Linux console, which cannot draw it at all) shifts the rest of that row
//! one cell left and leaves a stray character at the end. `↯` (U+21AF) means the same and is
//! one column everywhere, so it stands in wherever the wide glyph is likely to break the line.
//!
//! The choice is a documented heuristic over environment variables rather than a startup probe
//! (writing the glyph and asking the terminal where the cursor went): a probe costs a round trip
//! on every start, misbehaves over slow ssh links, and reads stdin, which the receiving side
//! otherwise never touches.

use super::palette::ColorDepth;

/// The path symbols for one run. Every place that shows the path uses these, so one rule
/// decides them everywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Glyphs {
    /// A direct connection.
    pub direct: &'static str,
    /// The transit relay. `↻` is one column everywhere, so it has no fallback.
    pub relay: &'static str,
}

impl Glyphs {
    /// `⚡`, for terminals that draw it two columns wide.
    pub const WIDE: Glyphs = Glyphs {
        direct: "⚡",
        relay: "↻",
    };

    /// `↯`, where `⚡` is likely to come out one column wide (or not at all).
    pub const NARROW: Glyphs = Glyphs {
        direct: "↯",
        relay: "↻",
    };

    /// The glyphs for this process's terminal. See [`Glyphs::from_vars`].
    pub fn detect(depth: ColorDepth) -> Self {
        let var = |name| std::env::var(name).ok();
        Self::from_vars(
            var("TMUX").as_deref(),
            var("STY").as_deref(),
            var("TERM").as_deref(),
            depth,
        )
    }

    /// The narrow glyphs when any of these hold, the wide ones otherwise:
    ///
    /// - inside tmux (`TMUX` set) or GNU screen (`STY` set, or `TERM` starting with `screen`
    ///   or `tmux`), whose width tables for emoji often disagree with the outer terminal's;
    /// - on the Linux console (`TERM=linux`), whose font has no emoji;
    /// - at 16 colours or none: a terminal that old (or deliberately plain) is the kind
    ///   most likely to have an old width table too.
    pub fn from_vars(
        tmux: Option<&str>,
        sty: Option<&str>,
        term: Option<&str>,
        depth: ColorDepth,
    ) -> Self {
        let set = |value: Option<&str>| value.is_some_and(|v| !v.is_empty());
        let multiplexed = set(tmux)
            || set(sty)
            || term.is_some_and(|t| t.starts_with("screen") || t.starts_with("tmux"));
        let console = term == Some("linux");
        let low_depth = matches!(depth, ColorDepth::Ansi16 | ColorDepth::Mono);
        if multiplexed || console || low_depth {
            Self::NARROW
        } else {
            Self::WIDE
        }
    }
}
