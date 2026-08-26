//! Alert model. Every detector finding becomes one `Alert`: a severity, the
//! MITRE ATT&CK for ICS technique IDs it maps to, a human message, a
//! structured evidence blob, and a *recommendation* for what an enforcing
//! responder would do about it -- FieldWarden ships detect-only today (see
//! `response.rs`), so the recommendation is always computed but never acted
//! on. This is deliberate scope, not a missing feature: see the README's
//! "Response roadmap".

use std::path::PathBuf;

use serde::Serialize;

use crate::events::Timestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// What an enforcing responder *would* do, if FieldWarden were running in
/// enforce mode. Computed by every detector today; executed by none of them.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ResponseRecommendation {
    None,
    KillProcess { pid: i32 },
    QuarantineFile { path: PathBuf },
    IsolateHost,
}

#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub ts: Timestamp,
    pub severity: Severity,
    pub detector: &'static str,
    /// MITRE ATT&CK for ICS technique IDs, e.g. ["T0849"]
    pub technique: Vec<&'static str>,
    pub message: String,
    pub evidence: serde_json::Value,
    pub recommended_response: ResponseRecommendation,
}

impl Alert {
    pub fn one_line(&self) -> String {
        format!(
            "[{}] {} ({}) - {}",
            self.severity.as_str().to_uppercase(),
            self.detector,
            self.technique.join(","),
            self.message
        )
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }
}
