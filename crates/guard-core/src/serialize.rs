//! JSON-friendly `Serialize` implementations.
//!
//! They are written by hand so that the output is a contract of its own:
//! renaming a Rust item cannot change it by accident.

use serde::ser::{Serialize, SerializeStruct, Serializer};

use crate::{
    FindingKind, GuardError, InspectionReport, Location, Redacted, RuleId, SecurityFinding,
    Severity,
};

impl Serialize for RuleId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl Serialize for Redacted {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl Serialize for Severity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        })
    }
}

impl Serialize for FindingKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::SecretLeak => serializer.serialize_str("secret_leak"),
            Self::MissingHeader => serializer.serialize_str("missing_header"),
            // The prefix keeps custom kinds distinct from built-in ones.
            Self::Custom(kind) => serializer.collect_str(&format_args!("custom:{kind}")),
        }
    }
}

impl Serialize for Location {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (kind, span) = match self {
            Self::Url { span } => ("url", span),
            Self::Body { span } => ("body", span),
            Self::Header { name } => {
                let mut state = serializer.serialize_struct("Location", 2)?;
                state.serialize_field("type", "header")?;
                state.serialize_field("name", name)?;
                return state.end();
            }
        };
        let mut state = serializer.serialize_struct("Location", 3)?;
        state.serialize_field("type", kind)?;
        state.serialize_field("start", &span.start)?;
        state.serialize_field("end", &span.end)?;
        state.end()
    }
}

impl Serialize for SecurityFinding {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("SecurityFinding", 6)?;
        state.serialize_field("rule_id", &self.rule_id)?;
        state.serialize_field("kind", &self.kind)?;
        state.serialize_field("severity", &self.severity)?;
        state.serialize_field("location", &self.location)?;
        state.serialize_field("label", &self.label)?;
        state.serialize_field("evidence", &self.evidence)?;
        state.end()
    }
}

/// Serializes the messages of errors without their causes, which come from
/// custom rules and may quote the inspected message.
struct Messages<'a>(&'a [GuardError]);

impl Serialize for Messages<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(ToString::to_string))
    }
}

impl Serialize for InspectionReport {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("InspectionReport", 5)?;
        state.serialize_field("complete", &self.is_complete())?;
        state.serialize_field("body_truncated", &self.is_body_truncated())?;
        state.serialize_field("findings_truncated", &self.is_findings_truncated())?;
        state.serialize_field("errors", &Messages(self.errors()))?;
        state.serialize_field("findings", self.findings())?;
        state.end()
    }
}
