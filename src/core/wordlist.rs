//! Wormhole codes: the PGP wordlist, generating `nameplate-word-word` codes, validating codes a
//! user typed, and tab completion — all behaving like upstream `_wordlist.py`, `_code.py` and
//! `_rlcompleter.py`, so a code from either client means the same thing to both.
//!
//! Words alternate between the PGP "odd" list (three syllables, upstream's second column) and
//! the "even" list (two syllables, first column), starting with odd. The alternation lets a
//! human notice a dropped or swapped word. Generated words are lowercase; upstream's table
//! keeps a few capitalised entries (e.g. "Algol") which it lowercases on use, and so do we.

use rand::RngCore;

#[path = "wordlist_data.rs"]
mod data;

/// Upstream's default number of words after the nameplate (`--code-length`).
pub const DEFAULT_CODE_LENGTH: usize = 2;

/// The two PGP word columns. Upstream names them by the parity of the byte position they were
/// designed for; a code's first word is always [`WordList::Odd`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordList {
    /// Two-syllable words (upstream `byte_to_even_word`, first column).
    Even,
    /// Three-syllable words (upstream `byte_to_odd_word`, second column).
    Odd,
}

impl WordList {
    /// The list used for the word at zero-based `position` after the nameplate.
    pub fn for_position(position: usize) -> WordList {
        if position.is_multiple_of(2) {
            WordList::Odd
        } else {
            WordList::Even
        }
    }

    /// The lowercase word this list assigns to `byte`.
    pub fn word(self, byte: u8) -> String {
        let (even, odd) = data::RAW_WORDS[usize::from(byte)];
        match self {
            WordList::Even => even.to_lowercase(),
            WordList::Odd => odd.to_lowercase(),
        }
    }

    /// Every word in this list, lowercase, in byte order.
    pub fn words(self) -> impl Iterator<Item = String> {
        (0..=u8::MAX).map(move |byte| self.word(byte))
    }

    /// The byte a lowercase `word` encodes in this list, if it is in the list.
    pub fn byte_of(self, word: &str) -> Option<u8> {
        (0..=u8::MAX).find(|&byte| self.word(byte) == word)
    }
}

/// `length` random words joined by `-`, alternating odd/even like upstream `choose_words`.
pub fn choose_words(length: usize) -> String {
    let mut rng = rand::rngs::OsRng;
    let mut random = vec![0u8; length];
    rng.fill_bytes(&mut random);
    random
        .iter()
        .enumerate()
        .map(|(position, &byte)| WordList::for_position(position).word(byte))
        .collect::<Vec<_>>()
        .join("-")
}

/// A complete code for an allocated `nameplate`: `"<nameplate>-<word>-<word>..."`.
pub fn make_code(nameplate: &str, length: usize) -> String {
    format!("{nameplate}-{}", choose_words(length))
}

/// Why a typed code was rejected before contacting the server.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodeError {
    /// Upstream refuses codes containing whitespace (`KeyFormatError`).
    #[error("code {0:?} contains spaces")]
    ContainsSpaces(String),
    /// The part before the first `-` must be a non-empty run of ASCII digits.
    #[error("code {0:?} must start with a numeric nameplate, like 7-crossover-clockwork")]
    BadNameplate(String),
}

/// Checks a user-supplied code the way upstream `validate_code` does and returns its
/// nameplate. Only the shape is checked: any words are accepted, because a sender may have
/// chosen a custom code, and a wrong one surfaces later as a key-confirmation failure.
pub fn parse_nameplate(code: &str) -> Result<&str, CodeError> {
    if code.chars().any(char::is_whitespace) {
        return Err(CodeError::ContainsSpaces(code.to_owned()));
    }
    let nameplate = code.split('-').next().unwrap_or("");
    if nameplate.is_empty() || !nameplate.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CodeError::BadNameplate(code.to_owned()));
    }
    Ok(nameplate)
}

/// Candidates for completing the *words* part of a code (everything after `nameplate-`), as
/// upstream `PGPWordList.get_completions(prefix, num_words)`: the last partial word is
/// completed from the list its position calls for, and a trailing `-` is appended while more
/// words are expected. Matching is case-sensitive against lowercase words, as upstream's is.
pub fn word_completions(prefix: &str, num_words: usize) -> Vec<String> {
    let count = prefix.matches('-').count();
    let list = WordList::for_position(count);
    let last_partial = prefix.rsplit('-').next().unwrap_or("");
    let stem = &prefix[..prefix.len() - last_partial.len()];
    let mut completions: Vec<String> = list
        .words()
        .filter(|word| word.starts_with(last_partial))
        .map(|word| {
            let mut candidate = format!("{stem}{word}");
            if count + 1 < num_words {
                candidate.push('-');
            }
            candidate
        })
        .collect();
    completions.sort();
    completions.dedup();
    completions
}

/// Tab-completion candidates for a partially typed code, as the Python CLI's readline
/// completer offers them. Before the first `-`, candidates are the server's `nameplates`
/// matching the typed prefix, each followed by `-`; after it, they are word completions
/// prefixed by the typed nameplate. Results are sorted, as readline shows them.
pub fn complete_code(partial: &str, nameplates: &[String], num_words: usize) -> Vec<String> {
    let Some((nameplate, words)) = partial.split_once('-') else {
        let mut candidates: Vec<String> = nameplates
            .iter()
            .filter(|n| n.starts_with(partial))
            .map(|n| format!("{n}-"))
            .collect();
        candidates.sort();
        candidates.dedup();
        return candidates;
    };
    word_completions(words, num_words)
        .into_iter()
        .map(|completion| format!("{nameplate}-{completion}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn table_matches_known_upstream_entries() {
        assert_eq!(WordList::Even.word(0x00), "aardvark");
        assert_eq!(WordList::Odd.word(0x00), "adroitness");
        assert_eq!(WordList::Even.word(0x09), "algol"); // "Algol" upstream
        assert_eq!(WordList::Odd.word(0x0A), "apollo"); // "Apollo" upstream
        assert_eq!(WordList::Even.word(0xFF), "zulu");
        assert_eq!(WordList::Odd.word(0xFF), "yucatan");
    }

    #[test]
    fn lists_are_complete_and_disjoint() {
        let even: std::collections::HashSet<_> = WordList::Even.words().collect();
        let odd: std::collections::HashSet<_> = WordList::Odd.words().collect();
        assert_eq!(even.len(), 256);
        assert_eq!(odd.len(), 256);
        assert!(even.is_disjoint(&odd));
    }

    #[test]
    fn codes_alternate_odd_then_even() {
        for _ in 0..50 {
            let code = make_code("17", 4);
            let parts: Vec<_> = code.split('-').collect();
            assert_eq!(parts.len(), 5);
            assert_eq!(parts[0], "17");
            for (position, word) in parts[1..].iter().enumerate() {
                assert!(
                    WordList::for_position(position).byte_of(word).is_some(),
                    "{code}"
                );
            }
        }
    }

    #[test]
    fn parse_nameplate_follows_upstream_rules() {
        assert_eq!(parse_nameplate("7-crossover-clockwork"), Ok("7"));
        assert_eq!(parse_nameplate("123"), Ok("123"));
        assert!(matches!(
            parse_nameplate("7-cross over"),
            Err(CodeError::ContainsSpaces(_))
        ));
        assert!(matches!(
            parse_nameplate("x-y"),
            Err(CodeError::BadNameplate(_))
        ));
        assert!(matches!(
            parse_nameplate("-y"),
            Err(CodeError::BadNameplate(_))
        ));
        assert!(matches!(
            parse_nameplate(""),
            Err(CodeError::BadNameplate(_))
        ));
        assert!(matches!(
            parse_nameplate("٣-y"),
            Err(CodeError::BadNameplate(_))
        ));
    }

    #[test]
    fn completes_nameplates_from_the_server_list() {
        let nameplates = vec!["1".to_owned(), "12".to_owned(), "3".to_owned()];
        assert_eq!(complete_code("1", &nameplates, 2), vec!["1-", "12-"]);
        assert_eq!(complete_code("", &nameplates, 2), vec!["1-", "12-", "3-"]);
        assert!(complete_code("4", &nameplates, 2).is_empty());
    }

    #[test]
    fn completes_first_word_from_odd_list_with_trailing_hyphen() {
        // "adroitness" and "adviser" are the odd words starting "ad"; "adrift"/"adult" are even.
        assert_eq!(
            complete_code("7-ad", &[], 2),
            vec!["7-adroitness-", "7-adviser-"]
        );
    }

    #[test]
    fn completes_last_word_from_even_list_without_hyphen() {
        assert_eq!(
            complete_code("7-adroitness-ad", &[], 2),
            vec!["7-adroitness-adrift", "7-adroitness-adult"]
        );
        assert_eq!(complete_code("7-adroitness-ad", &[], 3).len(), 2);
        assert!(complete_code("7-adroitness-ad", &[], 3)[0].ends_with('-'));
    }

    #[test]
    fn empty_word_prefix_offers_whole_list() {
        assert_eq!(complete_code("7-", &[], 2).len(), 256);
        assert!(complete_code("7-AD", &[], 2).is_empty()); // case-sensitive like upstream
    }

    proptest! {
        #[test]
        fn every_generated_code_completes_to_itself(length in 1usize..6) {
            let code = make_code("42", length);
            prop_assert_eq!(parse_nameplate(&code), Ok("42"));
            // Typing all but the last letter must offer the full code among the candidates.
            let partial = &code[..code.len() - 1];
            prop_assert!(complete_code(partial, &[], length).contains(&code));
        }

        #[test]
        fn completion_never_panics(partial in "\\PC{0,40}", num_words in 0usize..5) {
            let _ = complete_code(&partial, &["1".to_owned()], num_words);
            let _ = parse_nameplate(&partial);
        }
    }
}
