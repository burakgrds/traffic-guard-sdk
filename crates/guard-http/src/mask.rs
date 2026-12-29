use guard_core::{Findings, GuardError, HttpMessage, HttpRequest, Location, Rule, SecretLeaks};

use crate::GuardEvent;

const MASK: &str = "…";

/// Makes request paths safe to store.
///
/// It looks for secrets itself instead of relying on the report alone: the
/// report of a response says nothing about the URL, and the engine may not
/// include [`SecretLeaks`] at all.
#[derive(Debug)]
pub(crate) struct PathMasker {
    secrets: SecretLeaks,
}

impl PathMasker {
    pub(crate) fn new() -> Result<Self, GuardError> {
        let secrets = SecretLeaks::new()?;
        Ok(Self { secrets })
    }

    /// Returns the path without its query and with every known secret masked.
    pub(crate) fn mask(&self, event: &GuardEvent) -> String {
        let path = event.uri.path();
        let mut found = Findings::new();
        let request = HttpRequest::new("", path, &[], b"");
        if self
            .secrets
            .inspect(&HttpMessage::Request(request), &mut found)
            .is_err()
        {
            return MASK.to_owned();
        }

        let mut spans: Vec<(usize, usize)> = found
            .as_slice()
            .iter()
            .chain(event.report.findings())
            .filter_map(|finding| match &finding.location {
                Location::Url { span } => Some((span.start, span.end)),
                _ => None,
            })
            .collect();
        spans.sort_unstable();
        replace(path, &spans)
    }
}

/// Replaces sorted `spans` of `path`, which may overlap or exceed it.
fn replace(path: &str, spans: &[(usize, usize)]) -> String {
    let mut masked = String::with_capacity(path.len());
    let mut kept_to = 0;
    for &(start, end) in spans {
        let start = start.max(kept_to);
        let end = end.min(path.len());
        if start >= end {
            continue;
        }
        // Custom rules can report spans that split a character.
        let Some(clean) = path.get(kept_to..start) else {
            return MASK.to_owned();
        };
        masked.push_str(clean);
        masked.push_str(MASK);
        kept_to = end;
    }
    match path.get(kept_to..) {
        Some(rest) => masked + rest,
        None => MASK.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_each_span() {
        assert_eq!(replace("/a/b", &[]), "/a/b");
        assert_eq!(replace("/abc/def", &[(1, 4), (5, 8)]), "/…/…");
    }

    #[test]
    fn tolerates_unusual_spans() {
        assert_eq!(replace("/abcdef", &[(1, 5), (2, 3), (4, 6)]), "/……f");
        assert_eq!(replace("/abc", &[(2, 99)]), "/a…");
        assert_eq!(replace("/abc", &[(50, 99)]), "/abc");
        assert_eq!(replace("/é", &[(2, 3)]), "…");
        assert_eq!(replace("/é", &[(1, 2)]), "…");
    }
}
