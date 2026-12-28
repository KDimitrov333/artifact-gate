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
use std::io::Read;
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Default)]
pub struct ScanInputs<'a> {
    pub dockerfile: Option<&'a Path>,
    pub sbom: Option<&'a Path>,
    pub vulns: Option<&'a Path>,
    pub models: &'a [&'a Path],
}

/// Read a UTF-8 file into a `String`, rejecting inputs larger than `max_bytes` before buffering.
pub fn read_to_string_bounded(
    path: &Path,
    max_bytes: u64,
    context: &'static str,
) -> Result<String, GateError> {
    let file = fs::File::open(path).map_err(|source| GateError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let meta_len = file
        .metadata()
        .map_err(|source| GateError::Io {
            path: path.display().to_string(),
            source,
        })?
        .len();
    if meta_len > max_bytes {
        return Err(GateError::SizeLimit {
            context,
            actual: meta_len,
            limit: max_bytes,
        });
    }
    let mut buf = Vec::new();
    let take_limit = max_bytes.saturating_add(1);
    file.take(take_limit)
        .read_to_end(&mut buf)
        .map_err(|source| GateError::Io {
            path: path.display().to_string(),
            source,
        })?;
    if (buf.len() as u64) > max_bytes {
        return Err(GateError::SizeLimit {
            context,
            actual: buf.len() as u64,
            limit: max_bytes,
        });
    }
    String::from_utf8(buf).map_err(|e| GateError::Io {
        path: path.display().to_string(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, e),
    })
}

/// Execute an end-to-end deterministic supply-chain scan against the supplied artifacts.
pub fn run_scan(inputs: &ScanInputs<'_>, cfg: &AppConfig) -> Result<ScanReport, GateError> {
    let start = Instant::now();
    let mut findings: Vec<Finding> = Vec::new();
    let mut sbom_summary: Option<SbomSummary> = None;
    let mut cve_counts = SeverityCounts::default();
    let mut model_summaries: Vec<ModelSummary> = Vec::new();

    if let Some(df_path) = inputs.dockerfile {
        let content =
            read_to_string_bounded(df_path, cfg.dockerfile.max_dockerfile_bytes, "dockerfile")?;
        let name = df_path.display().to_string();
        findings.extend(dockerfile::scan_dockerfile(
            &content,
            &name,
            &cfg.dockerfile,
        )?);
    }

    let extra_vulns = if let Some(vpath) = inputs.vulns {
        let raw = read_to_string_bounded(vpath, cfg.sbom.max_sbom_bytes, "vulns")?;
        sbom::parse_vulns_json_bounded(&raw, cfg.sbom.max_sbom_bytes)?
    } else {
        Vec::new()
    };

    if let Some(sbom_path) = inputs.sbom {
        let raw = read_to_string_bounded(sbom_path, cfg.sbom.max_sbom_bytes, "sbom")?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn write_temp(contents: &[u8]) -> NamedTempFile {
        let mut f = NamedTempFile::new().expect("create temp file");
        f.write_all(contents).expect("write temp file");
        f.flush().expect("flush temp file");
        f
    }

    #[test]
    fn read_to_string_bounded_accepts_exact_limit_and_rejects_oversized() {
        let file = write_temp(b"hello");
        let ok = read_to_string_bounded(file.path(), 5, "test").expect("exact limit ok");
        assert_eq!(ok, "hello");

        let err = read_to_string_bounded(file.path(), 4, "test").expect_err("over limit err");
        match err {
            GateError::SizeLimit {
                context,
                actual,
                limit,
            } => {
                assert_eq!(context, "test");
                assert_eq!(actual, 5);
                assert_eq!(limit, 4);
            }
            other => panic!("expected SizeLimit, got {other:?}"),
        }
    }

    #[test]
    fn read_to_string_bounded_rejects_invalid_utf8() {
        let file = write_temp(&[0xff, 0xfe]);
        let err = read_to_string_bounded(file.path(), 16, "test").expect_err("invalid utf8");
        match err {
            GateError::Io { source, .. } => {
                assert_eq!(source.kind(), std::io::ErrorKind::InvalidData);
            }
            other => panic!("expected Io InvalidData, got {other:?}"),
        }
    }

    #[test]
    fn run_scan_rejects_oversized_dockerfile_sbom_and_vulns() {
        let mut cfg = AppConfig::default();
        cfg.dockerfile.max_dockerfile_bytes = 8;
        cfg.sbom.max_sbom_bytes = 12;

        let big_df = write_temp(b"FROM alpine:3.20\nUSER 1000\n");
        let err = run_scan(
            &ScanInputs {
                dockerfile: Some(big_df.path()),
                ..ScanInputs::default()
            },
            &cfg,
        )
        .expect_err("oversized dockerfile");
        assert!(matches!(
            err,
            GateError::SizeLimit {
                context: "dockerfile",
                ..
            }
        ));

        let big_sbom = write_temp(br#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#);
        let err = run_scan(
            &ScanInputs {
                sbom: Some(big_sbom.path()),
                ..ScanInputs::default()
            },
            &cfg,
        )
        .expect_err("oversized sbom");
        assert!(matches!(
            err,
            GateError::SizeLimit {
                context: "sbom",
                ..
            }
        ));

        let big_vulns = write_temp(br#"[{"id":"CVE-2026-0001","severity":"high"}]"#);
        let err = run_scan(
            &ScanInputs {
                vulns: Some(big_vulns.path()),
                ..ScanInputs::default()
            },
            &cfg,
        )
        .expect_err("oversized vulns");
        assert!(matches!(
            err,
            GateError::SizeLimit {
                context: "vulns",
                ..
            }
        ));
    }

    #[test]
    fn run_scan_handles_vulns_only_input() {
        let cfg = AppConfig::default();
        let vulns = write_temp(br#"[{"id":"CVE-2026-4242","severity":"critical"}]"#);
        let report = run_scan(
            &ScanInputs {
                vulns: Some(vulns.path()),
                ..ScanInputs::default()
            },
            &cfg,
        )
        .expect("vulns-only scan");
        assert_eq!(report.decision, models::GateDecision::Fail);
        assert_eq!(report.cve_counts.critical, 1);
        assert_eq!(
            report.sbom.as_ref().map(|s| s.format.as_str()),
            Some("vulns-only")
        );
    }
}
