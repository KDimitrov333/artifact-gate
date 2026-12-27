#![deny(
    unsafe_code,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::dbg_macro
)]

pub mod config;
pub mod contracts;
pub mod dockerfile;
pub mod error;
pub mod model_artifact;
pub mod models;
pub mod policy;
pub mod report;
pub mod sbom;

use crate::config::AppConfig;
use crate::error::GateError;
use crate::models::{Finding, ModelSummary, SbomSummary, ScanReport, SeverityCounts};
use std::fs;
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Default)]
pub struct ScanInputs<'a> {
    pub dockerfile: Option<&'a Path>,
    pub sbom: Option<&'a Path>,
    pub vulns: Option<&'a Path>,
    pub models: &'a [&'a Path],
}

/// Execute an end-to-end deterministic supply-chain scan against the supplied artifacts.
pub fn run_scan(inputs: &ScanInputs<'_>, cfg: &AppConfig) -> Result<ScanReport, GateError> {
    let start = Instant::now();
    let mut findings: Vec<Finding> = Vec::new();
    let mut sbom_summary: Option<SbomSummary> = None;
    let mut cve_counts = SeverityCounts::default();
    let mut model_summaries: Vec<ModelSummary> = Vec::new();

    if let Some(df_path) = inputs.dockerfile {
        let content = fs::read_to_string(df_path).map_err(|source| GateError::Io {
            path: df_path.display().to_string(),
            source,
        })?;
        let name = df_path.display().to_string();
        findings.extend(dockerfile::scan_dockerfile(
            &content,
            &name,
            &cfg.dockerfile,
        )?);
    }

    let extra_vulns = if let Some(vpath) = inputs.vulns {
        let raw = fs::read_to_string(vpath).map_err(|source| GateError::Io {
            path: vpath.display().to_string(),
            source,
        })?;
        sbom::parse_vulns_json(&raw)?
    } else {
        Vec::new()
    };

    if let Some(sbom_path) = inputs.sbom {
        let raw = fs::read_to_string(sbom_path).map_err(|source| GateError::Io {
            path: sbom_path.display().to_string(),
            source,
        })?;
        let parsed = sbom::parse_sbom_json_bounded(&raw, cfg.sbom.max_sbom_bytes)?;
        let name = sbom_path.display().to_string();
        let (sbom_findings, summary) =
            sbom::evaluate_sbom(&parsed, &extra_vulns, &name, &cfg.sbom, &cfg.policy);
        cve_counts = summary.cve_counts.clone();
        findings.extend(sbom_findings);
        sbom_summary = Some(summary);
    } else if !extra_vulns.is_empty() {
        let empty = sbom::ParsedSbom {
            format: "vulns-only".to_string(),
            components: Vec::new(),
            vulns: Vec::new(),
        };
        let (v_findings, summary) =
            sbom::evaluate_sbom(&empty, &extra_vulns, "vulns.json", &cfg.sbom, &cfg.policy);
        cve_counts = summary.cve_counts.clone();
        findings.extend(v_findings);
        sbom_summary = Some(summary);
    }

    for model_path in inputs.models {
        let bytes = fs::read(model_path).map_err(|source| GateError::Io {
            path: model_path.display().to_string(),
            source,
        })?;
        let name = model_path.display().to_string();
        let (m_findings, m_summary) = model_artifact::scan_model_bytes(&bytes, &name, &cfg.model);
        findings.extend(m_findings);
        model_summaries.push(m_summary);
    }

    let (decision, finding_counts, rules_triggered) =
        policy::evaluate_findings(&findings, &cve_counts, &cfg.policy);

    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    Ok(ScanReport {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        decision,
        exit_code: decision.exit_code(),
        scan_duration_ms: elapsed_ms,
        finding_counts,
        cve_counts,
        findings,
        sbom: sbom_summary,
        models: model_summaries,
        rules_triggered,
    })
}
