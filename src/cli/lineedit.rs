//! A one-line editor with tab completion for the receive-code prompt, built on crossterm
//! (already a dependency for the TUI) instead of pulling in rustyline: the prompt needs
//! typing, backspace, Ctrl-U/Ctrl-W, Enter, Ctrl-C/Ctrl-D and Tab, nothing more.
//!
//! Completion behaves like readline under Python's completer: one candidate is inserted;
//! several are extended to their longest common prefix, and listed when that adds nothing.

use std::io::{self, Write};

use crossterm::cursor::MoveToColumn;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::style::Print;
use crossterm::terminal::{self, Clear, ClearType};
use crossterm::{QueueableCommand, execute};

/// What a Tab press does to the line.
#[derive(Debug, PartialEq, Eq)]
pub enum TabAction {
    /// Replace the line with this text.
    Replace(String),
    /// Show these candidates; the line is unchanged.
    Show(Vec<String>),
    /// Nothing matches.
    Nothing,
}

/// Decides what Tab does for `line` given the completer's `candidates`.
pub fn tab_action(line: &str, candidates: &[String]) -> TabAction {
    match candidates {
        [] => TabAction::Nothing,
        [only] => TabAction::Replace(only.clone()),
        many => {
            let prefix = common_prefix(many);
            if prefix.len() > line.len() {
                TabAction::Replace(prefix)
            } else {
                TabAction::Show(many.to_vec())
            }
        }
    }
}

fn common_prefix(words: &[String]) -> String {
    let first = &words[0];
    let mut end = first.len();
    for word in &words[1..] {
        end = first
            .char_indices()
            .zip(word.chars())
            .take_while(|((_, a), b)| a == b)
            .last()
            .map(|((i, a), _)| i + a.len_utf8())
            .unwrap_or(0)
            .min(end);
    }
    first[..end].to_owned()
}

/// Restores cooked mode however the editor exits.
struct RawMode;

impl RawMode {
    fn enable() -> io::Result<RawMode> {
        terminal::enable_raw_mode()?;
        Ok(RawMode)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

/// How a [`read_line`] ended.
#[derive(Debug, PartialEq, Eq)]
pub enum LineOutcome {
    /// Enter: the line, and whether Tab was used.
    Line(String, bool),
    /// Ctrl-C. In raw mode that is a key press, not SIGINT, so the caller must treat it as
    /// the user's cancellation itself (finding 17).
    Interrupted,
    /// Ctrl-D on an empty line: no input.
    Eof,
}

/// Reads a line on the terminal (prompt and echo on stderr).
pub fn read_line(
    prompt: &str,
    mut complete: impl FnMut(&str) -> Vec<String>,
) -> io::Result<LineOutcome> {
    let mut err = io::stderr();
    let _raw = RawMode::enable()?;
    let mut line = String::new();
    let mut used_tab = false;
    redraw(&mut err, prompt, &line)?;
    loop {
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        match key_action(key, &line) {
            Key::Submit => {
                execute!(err, Print("\r\n"))?;
                return Ok(LineOutcome::Line(line, used_tab));
            }
            Key::Interrupt => {
                execute!(err, Print("^C\r\n"))?;
                return Ok(LineOutcome::Interrupted);
            }
            Key::Eof => {
                execute!(err, Print("\r\n"))?;
                return Ok(LineOutcome::Eof);
            }
            Key::Edit(new_line) => line = new_line,
            Key::Tab => {
                used_tab = true;
                match tab_action(&line, &complete(&line)) {
                    TabAction::Replace(new_line) => line = new_line,
                    TabAction::Show(candidates) => show(&mut err, &candidates)?,
                    TabAction::Nothing => execute!(err, Print("\x07"))?,
                }
            }
            Key::Ignore => continue,
        }
        redraw(&mut err, prompt, &line)?;
    }
}

enum Key {
    Submit,
    Interrupt,
    Eof,
    Tab,
    Edit(String),
    Ignore,
}

/// Maps a key press to an editing action on `line`.
fn key_action(key: KeyEvent, line: &str) -> Key {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match key.code {
        KeyCode::Enter => Key::Submit,
        KeyCode::Char('c') if ctrl => Key::Interrupt,
        KeyCode::Char('d') if ctrl && line.is_empty() => Key::Eof,
        KeyCode::Char('u') if ctrl => Key::Edit(String::new()),
        KeyCode::Char('w') if ctrl => {
            let trimmed = line.trim_end_matches('-');
            let cut = trimmed.rfind('-').map(|i| i + 1).unwrap_or(0);
            Key::Edit(line[..cut].to_owned())
        }
        KeyCode::Tab => Key::Tab,
        KeyCode::Backspace => {
            let mut new_line = line.to_owned();
            new_line.pop();
            Key::Edit(new_line)
        }
        KeyCode::Char(c) if !ctrl && !c.is_control() => Key::Edit(format!("{line}{c}")),
        _ => Key::Ignore,
    }
}

fn redraw(err: &mut io::Stderr, prompt: &str, line: &str) -> io::Result<()> {
    err.queue(MoveToColumn(0))?
        .queue(Print(prompt))?
        .queue(Print(line))?
        .queue(Clear(ClearType::UntilNewLine))?;
    err.flush()
}

fn show(err: &mut io::Stderr, candidates: &[String]) -> io::Result<()> {
    const MAX_SHOWN: usize = 40;
    let mut listing = candidates
        .iter()
        .take(MAX_SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join("  ");
    if candidates.len() > MAX_SHOWN {
        listing.push_str(&format!("  ... ({} more)", candidates.len() - MAX_SHOWN));
    }
    execute!(err, Print("\r\n"), Print(listing), Print("\r\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn tab_inserts_extends_or_lists() {
        assert_eq!(tab_action("4", &s(&[])), TabAction::Nothing);
        assert_eq!(
            tab_action("4", &s(&["42-"])),
            TabAction::Replace("42-".into())
        );
        assert_eq!(
            tab_action("4-ab", &s(&["4-absurd-", "4-abacus-"])),
            TabAction::Show(s(&["4-absurd-", "4-abacus-"]))
        );
        assert_eq!(
            tab_action("4-ad", &s(&["4-adroitness-", "4-adrift-"])),
            TabAction::Replace("4-adr".into())
        );
    }

    #[test]
    fn editing_keys() {
        let press = |code, modifiers| KeyEvent::new(code, modifiers);
        let none = KeyModifiers::NONE;
        let ctrl = KeyModifiers::CONTROL;
        assert!(
            matches!(key_action(press(KeyCode::Char('x'), none), "4-"), Key::Edit(l) if l == "4-x")
        );
        assert!(
            matches!(key_action(press(KeyCode::Backspace, none), "4-x"), Key::Edit(l) if l == "4-")
        );
        assert!(
            matches!(key_action(press(KeyCode::Char('w'), ctrl), "4-foo-ba"), Key::Edit(l) if l == "4-foo-")
        );
        assert!(
            matches!(key_action(press(KeyCode::Char('w'), ctrl), "4-foo-"), Key::Edit(l) if l == "4-")
        );
        assert!(
            matches!(key_action(press(KeyCode::Char('u'), ctrl), "4-foo"), Key::Edit(l) if l.is_empty())
        );
        assert!(matches!(
            key_action(press(KeyCode::Char('c'), ctrl), "4"),
            Key::Interrupt
        ));
        assert!(matches!(
            key_action(press(KeyCode::Char('d'), ctrl), ""),
            Key::Eof
        ));
        assert!(matches!(
            key_action(press(KeyCode::Char('d'), ctrl), "4"),
            Key::Ignore
        ));
        assert!(matches!(
            key_action(press(KeyCode::Enter, none), "4"),
            Key::Submit
        ));
    }
}
