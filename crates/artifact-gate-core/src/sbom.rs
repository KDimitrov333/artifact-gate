use crate::config::{PolicyConfig, SbomConfig};
use crate::error::GateError;
use crate::models::{DiffReport, Finding, GateDecision, SbomSummary, Severity, SeverityCounts};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Clone)]
pub struct ParsedComponent {
    pub name: String,
    pub version: Option<String>,
    pub licenses: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ParsedVuln {
    pub id: String,
    pub severity: Severity,
    pub package: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ParsedSbom {
    pub format: String,
    pub components: Vec<ParsedComponent>,
    pub vulns: Vec<ParsedVuln>,
}

/// Parse CycloneDX 1.5/1.6 JSON or SPDX 2.3 JSON SBOMs with strict byte-size enforcement.
pub fn parse_sbom_json_bounded(raw: &str, max_bytes: u64) -> Result<ParsedSbom, GateError> {
    if (raw.len() as u64) > max_bytes {
        return Err(GateError::SizeLimit {
            context: "sbom",
            actual: raw.len() as u64,
            limit: max_bytes,
        });
    }
    parse_sbom_json(raw)
}

/// Parse CycloneDX 1.5/1.6 JSON or SPDX 2.3 JSON SBOMs.
pub fn parse_sbom_json(raw: &str) -> Result<ParsedSbom, GateError> {
    let val: Value = serde_json::from_str(raw)?;
    let obj = val
        .as_object()
        .ok_or_else(|| GateError::UnsupportedSbom("top-level JSON must be an object".into()))?;

    if obj
        .get("bomFormat")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("cyclonedx"))
    {
        return parse_cyclonedx(obj);
    }

    if obj.contains_key("spdxVersion") || obj.contains_key("packages") {
        return parse_spdx(obj);
    }

    Err(GateError::UnsupportedSbom(
        "expected CycloneDX JSON (bomFormat=CycloneDX) or SPDX JSON (spdxVersion/packages)".into(),
    ))
}

fn parse_cyclonedx(obj: &serde_json::Map<String, Value>) -> Result<ParsedSbom, GateError> {
    let spec_version = obj
        .get("specVersion")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let mut components = Vec::new();

    if let Some(arr) = obj.get("components").and_then(Value::as_array) {
        for comp in arr {
            let Some(cobj) = comp.as_object() else {
                continue;
            };
            let name = cobj
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let version = cobj
                .get("version")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            let mut licenses = Vec::new();
            if let Some(lics) = cobj.get("licenses").and_then(Value::as_array) {
                for l in lics {
                    if let Some(id) = l
                        .get("license")
                        .and_then(|inner| inner.get("id"))
                        .and_then(Value::as_str)
                    {
                        licenses.push(id.trim().to_string());
                    } else if let Some(name_str) = l
                        .get("license")
                        .and_then(|inner| inner.get("name"))
                        .and_then(Value::as_str)
                    {
                        licenses.push(name_str.trim().to_string());
                    } else if let Some(expr) = l.get("expression").and_then(Value::as_str) {
                        licenses.push(expr.trim().to_string());
                    }
                }
            }

            components.push(ParsedComponent {
                name,
                version,
                licenses,
            });
        }
    }

    let mut vulns = Vec::new();
    if let Some(arr) = obj.get("vulnerabilities").and_then(Value::as_array) {
        for v in arr {
            if let Some(parsed) = parse_vuln_value(v) {
                vulns.push(parsed);
            }
        }
    }

    Ok(ParsedSbom {
        format: format!("CycloneDX-{spec_version}"),
        components,
        vulns,
    })
}

fn parse_spdx(obj: &serde_json::Map<String, Value>) -> Result<ParsedSbom, GateError> {
    let spdx_version = obj
        .get("spdxVersion")
        .and_then(Value::as_str)
        .unwrap_or("SPDX-2.3");
    let mut components = Vec::new();

    if let Some(arr) = obj.get("packages").and_then(Value::as_array) {
        for pkg in arr {
            let Some(pobj) = pkg.as_object() else {
                continue;
            };
            let name = pobj
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let version = pobj
                .get("versionInfo")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            let mut licenses = Vec::new();
            for key in ["licenseConcluded", "licenseDeclared"] {
                if let Some(lic) = pobj.get(key).and_then(Value::as_str) {
                    let trimmed = lic.trim();
                    if !trimmed.is_empty()
                        && !trimmed.eq_ignore_ascii_case("NOASSERTION")
                        && !trimmed.eq_ignore_ascii_case("NONE")
                    {
                        licenses.push(trimmed.to_string());
                    }
                }
            }

            components.push(ParsedComponent {
                name,
                version,
                licenses,
            });
        }
    }

    Ok(ParsedSbom {
        format: spdx_version.to_string(),
        components,
        vulns: Vec::new(),
    })
}

/// Parse an external vulnerability JSON report (`{"vulnerabilities": [...]}` or CycloneDX `vulnerabilities`).
pub fn parse_vulns_json(raw: &str) -> Result<Vec<ParsedVuln>, GateError> {
    let val: Value = serde_json::from_str(raw)?;
    let mut out = Vec::new();

    if let Some(arr) = val.as_array() {
        for v in arr {
            if let Some(parsed) = parse_vuln_value(v) {
                out.push(parsed);
            }
        }
        return Ok(out);
    }

    if let Some(obj) = val.as_object() {
        if let Some(arr) = obj.get("vulnerabilities").and_then(Value::as_array) {
            for v in arr {
                if let Some(parsed) = parse_vuln_value(v) {
                    out.push(parsed);
                }
            }
        }
    }

    Ok(out)
}

fn parse_vuln_value(v: &Value) -> Option<ParsedVuln> {
    let vobj = v.as_object()?;
    let id = vobj
        .get("id")
        .or_else(|| vobj.get("cve"))
        .and_then(Value::as_str)?
        .trim()
        .to_string();
    if id.is_empty() {
        return None;
    }

    let sev = if let Some(s) = vobj.get("severity").and_then(Value::as_str) {
        Severity::parse_loose(s)
    } else if let Some(ratings) = vobj.get("ratings").and_then(Value::as_array) {
        ratings
            .iter()
            .filter_map(|r| r.get("severity").and_then(Value::as_str))
            .map(Severity::parse_loose)
            .max()
            .unwrap_or(Severity::Low)
    } else {
        Severity::Low
    };

    let package = vobj
        .get("package")
        .and_then(Value::as_str)
        .map(|s| s.to_string())
        .or_else(|| {
            vobj.get("affects")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|a| a.get("ref"))
                .and_then(Value::as_str)
                .map(|s| s.to_string())
        });

    Some(ParsedVuln {
        id,
        severity: sev,
        package,
    })
}

fn license_expression_matches_denied(expr: &str, denied_set: &BTreeSet<String>) -> bool {
    for raw_tok in expr.split(|c: char| c.is_whitespace() || c == '(' || c == ')') {
        let tok = raw_tok.trim().to_ascii_lowercase();
        if tok.is_empty() || tok == "and" || tok == "or" || tok == "with" {
            continue;
        }
        let normalized = tok
            .strip_suffix("-only")
            .or_else(|| tok.strip_suffix("-or-later"))
            .or_else(|| tok.strip_suffix('+'))
            .unwrap_or(&tok);
        if denied_set.contains(&tok) || denied_set.contains(normalized) {
            return true;
        }
    }
    false
}

/// Evaluate SBOM-001..SBOM-005 against parsed SBOM and merged vulnerability entries.
pub fn evaluate_sbom(
    sbom: &ParsedSbom,
    extra_vulns: &[ParsedVuln],
    artifact_name: &str,
    sbom_cfg: &SbomConfig,
    policy_cfg: &PolicyConfig,
) -> (Vec<Finding>, SbomSummary) {
    let mut findings = Vec::new();
    let mut missing_versions = 0usize;
    let mut denied_licenses = 0usize;

    let denied_set: BTreeSet<String> = sbom_cfg
        .denied_licenses
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();

    for comp in &sbom.components {
        if sbom_cfg.require_version && comp.version.is_none() {
            missing_versions += 1;
            findings.push(Finding {
                rule_id: "SBOM-005".to_string(),
                category: "sbom".to_string(),
                severity: Severity::Low,
                message: format!("Component '{}' is missing a version string", comp.name),
                artifact: artifact_name.to_string(),
                line: None,
            });
        }

        for lic in &comp.licenses {
            let matched = license_expression_matches_denied(lic, &denied_set);
            if matched {
                denied_licenses += 1;
                findings.push(Finding {
                    rule_id: "SBOM-004".to_string(),
                    category: "sbom".to_string(),
                    severity: Severity::High,
                    message: format!(
                        "Component '{}' declares denied license '{}'",
                        comp.name, lic
                    ),
                    artifact: artifact_name.to_string(),
                    line: None,
                });
                break;
            }
        }
    }

    // Deduplicate vulnerabilities by ID, keeping highest reported severity
    let mut cve_map: std::collections::BTreeMap<String, Severity> =
        std::collections::BTreeMap::new();
    for v in sbom.vulns.iter().chain(extra_vulns.iter()) {
        cve_map
            .entry(v.id.clone())
            .and_modify(|existing| {
                if v.severity > *existing {
                    *existing = v.severity;
                }
            })
            .or_insert(v.severity);
    }

    let mut cve_counts = SeverityCounts::default();
    let mut cve_ids = Vec::with_capacity(cve_map.len());
    for (id, sev) in cve_map {
        cve_counts.add(sev);
        cve_ids.push(id);
    }

    if cve_counts.critical > policy_cfg.max_critical_cves {
        findings.push(Finding {
            rule_id: "SBOM-001".to_string(),
            category: "sbom".to_string(),
            severity: Severity::Critical,
            message: format!(
                "Critical CVEs ({}) exceed budget ({})",
                cve_counts.critical, policy_cfg.max_critical_cves
            ),
            artifact: artifact_name.to_string(),
            line: None,
        });
    }

    if cve_counts.high > policy_cfg.max_high_cves {
        findings.push(Finding {
            rule_id: "SBOM-002".to_string(),
            category: "sbom".to_string(),
            severity: Severity::High,
            message: format!(
                "High CVEs ({}) exceed budget ({})",
                cve_counts.high, policy_cfg.max_high_cves
            ),
            artifact: artifact_name.to_string(),
            line: None,
        });
    }

    if cve_counts.total() > policy_cfg.max_total_cves {
        findings.push(Finding {
            rule_id: "SBOM-003".to_string(),
            category: "sbom".to_string(),
            severity: Severity::Medium,
            message: format!(
                "Total CVEs ({}) exceed budget ({})",
                cve_counts.total(),
                policy_cfg.max_total_cves
            ),
            artifact: artifact_name.to_string(),
            line: None,
        });
    }

    let summary = SbomSummary {
        format: sbom.format.clone(),
        components: sbom.components.len(),
        missing_versions,
        denied_licenses,
        cve_counts,
        cve_ids,
    };

    (findings, summary)
}

/// Compare baseline vs. candidate SBOMs and emit SBOM-006 on newly introduced CVEs.
pub fn diff_sboms(
    baseline: &ParsedSbom,
    candidate: &ParsedSbom,
    policy_cfg: &PolicyConfig,
    tool_version: &str,
) -> DiffReport {
    let base_cves: BTreeSet<String> = baseline.vulns.iter().map(|v| v.id.clone()).collect();
    let cand_cves: BTreeSet<String> = candidate.vulns.iter().map(|v| v.id.clone()).collect();

    let added_cves: Vec<String> = cand_cves.difference(&base_cves).cloned().collect();
    let removed_cves: Vec<String> = base_cves.difference(&cand_cves).cloned().collect();

    let base_comps: BTreeSet<(String, Option<String>)> = baseline
        .components
        .iter()
        .map(|c| (c.name.clone(), c.version.clone()))
        .collect();
    let cand_comps: BTreeSet<(String, Option<String>)> = candidate
        .components
        .iter()
        .map(|c| (c.name.clone(), c.version.clone()))
        .collect();

    let added_components = cand_comps.difference(&base_comps).count();
    let removed_components = base_comps.difference(&cand_comps).count();

    let mut findings = Vec::new();
    for cve in &added_cves {
        let sev = candidate
            .vulns
            .iter()
            .filter(|v| &v.id == cve)
            .map(|v| v.severity)
            .max()
            .unwrap_or(Severity::High);
        let finding_sev = if sev == Severity::Critical {
            Severity::Critical
        } else {
            Severity::High
        };
        findings.push(Finding {
            rule_id: "SBOM-006".to_string(),
            category: "sbom_diff".to_string(),
            severity: finding_sev,
            message: format!("Candidate introduces new vulnerability '{cve}'"),
            artifact: "candidate".to_string(),
            line: None,
        });
    }

    let decision = if findings.is_empty() {
        GateDecision::Pass
    } else if policy_cfg.warn_only {
        GateDecision::Warn
    } else {
        GateDecision::Fail
    };

    DiffReport {
        tool_version: tool_version.to_string(),
        decision,
        exit_code: decision.exit_code(),
        baseline_cves: base_cves.len(),
        candidate_cves: cand_cves.len(),
        added_cves,
        removed_cves,
        added_components,
        removed_components,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cyclonedx_and_detects_cves_license_and_missing_version() {
        let raw = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"name": "pkg-a", "version": "1.0.0", "licenses": [{"license": {"id": "GPL-3.0"}}]},
                {"name": "pkg-b"}
            ],
            "vulnerabilities": [
                {"id": "CVE-2026-9999", "ratings": [{"severity": "critical"}]}
            ]
        }"#;
        let sbom = parse_sbom_json(raw).expect("valid cyclonedx");
        let cfg = SbomConfig {
            require_version: true,
            max_sbom_bytes: 16 * 1024 * 1024,
            denied_licenses: vec!["GPL-3.0".into()],
        };
        let policy = PolicyConfig {
            warn_only: false,
            fail_on: Severity::High,
            max_critical_cves: 0,
            max_high_cves: 0,
            max_total_cves: 10,
        };
        let (findings, summary) = evaluate_sbom(&sbom, &[], "sbom.json", &cfg, &policy);
        assert_eq!(summary.cve_counts.critical, 1);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"SBOM-001"));
        assert!(ids.contains(&"SBOM-004"));
        assert!(ids.contains(&"SBOM-005"));
    }

    #[test]
    fn parses_spdx_2_3_json() {
        let raw = r#"{
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {"name": "torch", "versionInfo": "2.6.0", "licenseConcluded": "BSD-3-Clause"}
            ]
        }"#;
        let sbom = parse_sbom_json(raw).expect("valid spdx");
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(sbom.format, "SPDX-2.3");
    }
}
