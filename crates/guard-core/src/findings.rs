use crate::SecurityFinding;

/// Collects what rules report.
///
/// With a limit, findings beyond it are dropped as they are reported, so a
/// hostile message cannot grow the collection without bound.
///
/// ```
/// use guard_core::{FindingKind, Findings, Location, RuleId, SecurityFinding, Severity};
///
/// let finding = SecurityFinding::new(
///     RuleId::from_static("example.rule"),
///     FindingKind::SecretLeak,
///     Severity::High,
///     Location::Body { span: 0..4 },
/// );
///
/// let mut findings = Findings::with_limit(1);
/// findings.push(finding.clone());
/// assert!(!findings.is_truncated());
///
/// findings.push(finding);
/// assert!(findings.is_truncated());
/// assert_eq!(findings.into_vec().len(), 1);
/// ```
#[derive(Debug, Clone, Default)]
pub struct Findings {
    items: Vec<SecurityFinding>,
    limit: Option<usize>,
    truncated: bool,
}

impl Findings {
    /// Creates a collector without a limit.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a collector that keeps at most `limit` findings.
    #[must_use]
    pub fn with_limit(limit: usize) -> Self {
        Self {
            limit: Some(limit),
            ..Self::default()
        }
    }

    /// Adds a finding, or drops it if the limit has been reached.
    pub fn push(&mut self, finding: SecurityFinding) {
        if self.limit.is_some_and(|limit| self.items.len() >= limit) {
            self.truncated = true;
        } else {
            self.items.push(finding);
        }
    }

    /// Returns the findings kept so far, in the order reported.
    #[must_use]
    pub fn as_slice(&self) -> &[SecurityFinding] {
        &self.items
    }

    /// Returns whether at least one finding was dropped.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Removes the visible prefix from the evidence of every finding.
    pub(crate) fn hide_evidence_prefixes(&mut self) {
        for evidence in self.items.iter_mut().filter_map(|f| f.evidence.as_mut()) {
            evidence.hide_prefix();
        }
    }

    /// Groups the findings by origin. `origins` holds one per finding.
    pub(crate) fn sort_by_origin(&mut self, origins: &[usize]) {
        let mut items: Vec<_> = origins.iter().zip(self.items.drain(..)).collect();
        items.sort_by_key(|(origin, _)| **origin);
        self.items = items.into_iter().map(|(_, finding)| finding).collect();
    }

    /// Consumes the collector and returns the findings.
    #[must_use]
    pub fn into_vec(self) -> Vec<SecurityFinding> {
        self.items
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FindingKind, Location, RuleId, Severity};

    fn push_numbered(findings: &mut Findings, count: usize) {
        for start in 0..count {
            findings.push(SecurityFinding::new(
                RuleId::from_static("test.rule"),
                FindingKind::SecretLeak,
                Severity::Low,
                Location::Body {
                    span: start..start + 1,
                },
            ));
        }
    }

    #[test]
    fn zero_limit_keeps_nothing() {
        let mut findings = Findings::with_limit(0);
        assert!(!findings.is_truncated());

        push_numbered(&mut findings, 1);

        assert!(findings.as_slice().is_empty());
        assert!(findings.is_truncated());
    }

    #[test]
    fn reaching_the_limit_exactly_is_not_truncation() {
        let mut findings = Findings::with_limit(2);
        push_numbered(&mut findings, 2);

        assert_eq!(findings.as_slice().len(), 2);
        assert!(!findings.is_truncated());
    }

    #[test]
    fn exceeding_the_limit_keeps_the_first_findings() {
        let mut findings = Findings::with_limit(2);
        push_numbered(&mut findings, 5);

        assert!(findings.is_truncated());
        let kept = findings.into_vec();
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].location, Location::Body { span: 0..1 });
        assert_eq!(kept[1].location, Location::Body { span: 1..2 });
    }

    #[test]
    fn new_has_no_limit() {
        let mut findings = Findings::new();
        push_numbered(&mut findings, 1_000);

        assert_eq!(findings.as_slice().len(), 1_000);
        assert!(!findings.is_truncated());
    }
}
