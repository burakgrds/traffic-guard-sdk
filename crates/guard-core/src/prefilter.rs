use std::fmt;

use aho_corasick::AhoCorasick;

/// Finds out in one pass which of several searches can match a haystack.
///
/// Each search is known by its position and comes with literals. A search is
/// selected if the haystack contains one of its literals, ignoring ASCII case,
/// or if it has none.
#[derive(Clone)]
pub(crate) struct PrefilterIndex {
    /// `None` if no search has literals.
    automaton: Option<AhoCorasick>,
    /// The search that each literal in the automaton belongs to.
    owners: Vec<usize>,
    /// The searches that are selected whatever the haystack contains.
    always: Vec<bool>,
}

impl PrefilterIndex {
    pub(crate) fn new<'l>(searches: impl IntoIterator<Item = &'l [&'l [u8]]>) -> Self {
        let mut literals: Vec<&[u8]> = Vec::new();
        let mut owners = Vec::new();
        let mut always = Vec::new();
        for (search, own_literals) in searches.into_iter().enumerate() {
            // An empty literal is part of every haystack.
            let is_unfiltered = own_literals.iter().any(|literal| literal.is_empty());
            always.push(is_unfiltered || own_literals.is_empty());
            if !is_unfiltered {
                literals.extend(own_literals);
                owners.resize(literals.len(), search);
            }
        }

        let mut automaton = None;
        if !literals.is_empty() {
            automaton = AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(literals)
                .ok();
            if automaton.is_none() {
                // Too many literals for an automaton. Running every search is
                // slower but misses nothing.
                always.fill(true);
            }
        }
        Self {
            automaton,
            owners,
            always,
        }
    }

    /// Returns for each search whether it has to run on `haystack`.
    pub(crate) fn select(&self, haystack: &[u8]) -> Vec<bool> {
        let mut selected = self.always.clone();
        let mut remaining = selected.iter().filter(|is_selected| !**is_selected).count();
        let Some(automaton) = self.automaton.as_ref().filter(|_| remaining > 0) else {
            return selected;
        };
        // Overlapping, because one literal can hide another: `tok_` and `ok_`.
        let Ok(matches) = automaton.try_find_overlapping_iter(haystack) else {
            selected.fill(true);
            return selected;
        };
        for found in matches {
            let owner = self.owners.get(found.pattern().as_usize());
            let Some(is_selected) = owner.and_then(|&search| selected.get_mut(search)) else {
                continue;
            };
            if !*is_selected {
                *is_selected = true;
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
        selected
    }
}

// The automaton would print its whole state table.
impl fmt::Debug for PrefilterIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrefilterIndex")
            .field("literals", &self.owners.len())
            .field("searches", &self.always.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn select(searches: &[&[&[u8]]], haystack: &[u8]) -> Vec<bool> {
        PrefilterIndex::new(searches.iter().copied()).select(haystack)
    }

    #[test]
    fn selects_searches_whose_literal_occurs_in_any_case() {
        let searches: &[&[&[u8]]] = &[&[b"bearer"], &[b"api_key", b"apiKey"], &[b"AKIA"]];

        assert_eq!(select(searches, b"nothing"), [false, false, false]);
        assert_eq!(select(searches, b"a BEARER b"), [true, false, false]);
        assert_eq!(select(searches, b"APIKEY akia"), [false, true, true]);
        assert_eq!(select(searches, b""), [false, false, false]);
    }

    #[test]
    fn searches_without_literals_always_run() {
        let searches: &[&[&[u8]]] = &[&[], &[b"key"], &[b"tok", b""]];

        assert_eq!(select(searches, b""), [true, false, true]);
        assert_eq!(select(searches, b"key"), [true, true, true]);
        assert_eq!(select(&[&[]], b"text"), [true]);
        assert!(select(&[], b"text").is_empty());
    }

    #[test]
    fn literals_that_overlap_or_repeat_do_not_hide_each_other() {
        let searches: &[&[&[u8]]] = &[&[b"tok_"], &[b"ok_"], &[b"tok_x"], &[b"k"], &[b"tok_"]];

        assert_eq!(select(searches, b"tok_x"), [true; 5]);
        assert_eq!(select(searches, b"tok_"), [true, true, false, true, true]);
    }

    #[test]
    fn matches_raw_bytes() {
        assert_eq!(select(&[&[b"\xFF\x00"]], b"\xC3\xFF\x00"), [true]);
    }
}
