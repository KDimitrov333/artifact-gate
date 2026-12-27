use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low = 0,
    Medium = 1,
    High = 2,
    Critical = 3,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Low => "note",
            Severity::Medium => "warning",
            Severity::High | Severity::Critical => "error",
        }
    }

    pub fn parse_loose(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" | "crit" => Severity::Critical,
            "high" | "error" => Severity::High,
            "medium" | "moderate" | "med" | "warning" | "warn" => Severity::Medium,
            _ => Severity::Low,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateDecision {
    Pass = 0,
    Warn = 1,
    Fail = 2,
}

impl GateDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            GateDecision::Pass => "pass",
            GateDecision::Warn => "warn",
            GateDecision::Fail => "fail",
        }
    }

    pub fn exit_code(self) -> i32 {
        match self {
            GateDecision::Pass | GateDecision::Warn => 0,
            GateDecision::Fail => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub category: String,
    pub severity: Severity,
    pub message: String,
    pub artifact: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

impl SeverityCounts {
    pub fn total(&self) -> usize {
        self.critical
            .saturating_add(self.high)
            .saturating_add(self.medium)
            .saturating_add(self.low)
    }

    pub fn add(&mut self, sev: Severity) {
        match sev {
            Severity::Critical => self.critical = self.critical.saturating_add(1),
            Severity::High => self.high = self.high.saturating_add(1),
            Severity::Medium => self.medium = self.medium.saturating_add(1),
            Severity::Low => self.low = self.low.saturating_add(1),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomSummary {
    pub format: String,
    pub components: usize,
    pub missing_versions: usize,
    pub denied_licenses: usize,
    pub cve_counts: SeverityCounts,
    pub cve_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelSummary {
    pub artifact: String,
    pub format: String,
    pub sha256_blake3: String,
    pub file_bytes: u64,
    pub tensor_count: usize,
    pub zip_entries: usize,
    pub dangerous_calls: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool_version: String,
    pub decision: GateDecision,
    pub exit_code: i32,
    pub scan_duration_ms: f64,
    pub finding_counts: SeverityCounts,
    pub cve_counts: SeverityCounts,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sbom: Option<SbomSummary>,
    pub models: Vec<ModelSummary>,
    pub rules_triggered: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffReport {
    pub tool_version: String,
    pub decision: GateDecision,
    pub exit_code: i32,
    pub baseline_cves: usize,
    pub candidate_cves: usize,
    pub added_cves: Vec<String>,
    pub removed_cves: Vec<String>,
    pub added_components: usize,
    pub removed_components: usize,
    pub findings: Vec<Finding>,
}
