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
                    let inner = l.get("license");
                    let lic = inner
                        .and_then(|i| i.get("id"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            inner
                                .and_then(|i| i.get("name"))
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                        })
                        .or_else(|| {
                            l.get("expression")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                        });
                    if let Some(val) = lic {
                        licenses.push(val.to_string());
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

/// Parse an external vulnerability JSON report with strict byte-size enforcement.
pub fn parse_vulns_json_bounded(raw: &str, max_bytes: u64) -> Result<Vec<ParsedVuln>, GateError> {
    if (raw.len() as u64) > max_bytes {
        return Err(GateError::SizeLimit {
            context: "vulns",
            actual: raw.len() as u64,
            limit: max_bytes,
        });
    }
    parse_vulns_json(raw)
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

    let sev = if let Some(s) = vobj
        .get("severity")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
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

fn normalize_license_token(raw: &str) -> &str {
    raw.strip_suffix("-only")
        .or_else(|| raw.strip_suffix("-or-later"))
        .or_else(|| raw.strip_suffix('+'))
        .unwrap_or(raw)
}

fn license_expression_matches_denied(expr: &str, denied_set: &BTreeSet<String>) -> bool {
    for raw_tok in expr.split(|c: char| c.is_whitespace() || c == '(' || c == ')' || c == '/') {
        let tok = raw_tok.trim().to_ascii_lowercase();
        if tok.is_empty() || tok == "and" || tok == "or" || tok == "with" {
            continue;
        }
        let normalized = normalize_license_token(&tok);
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
        .map(|s| {
            let lower = s.trim().to_ascii_lowercase();
            normalize_license_token(&lower).to_string()
        })
        .filter(|s| !s.is_empty())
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

    #[test]
    fn bounded_sbom_and_vulns_parsers_enforce_limits() {
        let sbom_raw = r#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#;
        let exact = sbom_raw.len() as u64;
        assert!(parse_sbom_json_bounded(sbom_raw, exact).is_ok());
        let err = parse_sbom_json_bounded(sbom_raw, exact - 1).expect_err("oversized sbom");
        assert!(matches!(
            err,
            GateError::SizeLimit {
                context: "sbom",
                actual,
                limit
            } if actual == exact && limit == exact - 1
        ));

        let vulns_arr = r#"[{"id":"CVE-2026-1000","severity":"high","package":"openssl"}]"#;
        let v_exact = vulns_arr.len() as u64;
        let parsed = parse_vulns_json_bounded(vulns_arr, v_exact).expect("exact vulns ok");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "CVE-2026-1000");
        assert_eq!(parsed[0].severity, Severity::High);
        assert_eq!(parsed[0].package.as_deref(), Some("openssl"));

        let err = parse_vulns_json_bounded(vulns_arr, v_exact - 1).expect_err("oversized vulns");
        assert!(matches!(
            err,
            GateError::SizeLimit {
                context: "vulns",
                actual,
                limit
            } if actual == v_exact && limit == v_exact - 1
        ));

        let vulns_obj = r#"{"vulnerabilities":[{"cve":"CVE-2026-2000","severity":"medium","affects":[{"ref":"pkg:pypi/requests"}]},{"id":"   ","severity":"critical"}]}"#;
        let parsed_obj = parse_vulns_json_bounded(vulns_obj, 1024).expect("object vulns ok");
        assert_eq!(parsed_obj.len(), 1);
        assert_eq!(parsed_obj[0].id, "CVE-2026-2000");
        assert_eq!(parsed_obj[0].severity, Severity::Medium);
        assert_eq!(parsed_obj[0].package.as_deref(), Some("pkg:pypi/requests"));
    }

    #[test]
    fn rejects_unsupported_sbom_formats() {
        assert!(matches!(
            parse_sbom_json("[]"),
            Err(GateError::UnsupportedSbom(_))
        ));
        assert!(matches!(
            parse_sbom_json(r#""hello""#),
            Err(GateError::UnsupportedSbom(_))
        ));
        assert!(matches!(
            parse_sbom_json(r#"{"foo":"bar"}"#),
            Err(GateError::UnsupportedSbom(_))
        ));
    }

    #[test]
    fn empty_severity_falls_through_to_ratings() {
        let raw = r#"{
            "vulnerabilities": [
                {"id": "CVE-EMPTY", "severity": "", "ratings": [{"severity": "critical"}]},
                {"id": "CVE-WS", "severity": "   ", "ratings": [{"severity": "low"}, {"severity": "high"}]},
                {"id": "CVE-EXPLICIT", "severity": "medium", "ratings": [{"severity": "critical"}]},
                {"id": "CVE-NONE"}
            ]
        }"#;
        let parsed = parse_vulns_json(raw).expect("valid vulns");
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0].severity, Severity::Critical);
        assert_eq!(parsed[1].severity, Severity::High);
        assert_eq!(parsed[2].severity, Severity::Medium);
        assert_eq!(parsed[3].severity, Severity::Low);
    }

    #[test]
    fn cyclonedx_empty_license_fields_fall_through() {
        let raw = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "name": "a",
                    "version": "1.0.0",
                    "licenses": [
                        {"license": {"id": "", "name": "GPL-3.0-only"}, "expression": "MIT"},
                        {"license": {"id": "   ", "name": "  "}, "expression": "AGPL-3.0+"},
                        {"license": {"id": "", "name": ""}, "expression": "   "}
                    ]
                }
            ]
        }"#;
        let sbom = parse_sbom_json(raw).expect("valid cyclonedx");
        assert_eq!(
            sbom.components[0].licenses,
            vec!["GPL-3.0-only", "AGPL-3.0+"]
        );
    }

    #[test]
    fn triggers_sbom_002_and_sbom_003_and_respects_boundaries() {
        let sbom = ParsedSbom {
            format: "CycloneDX-1.5".into(),
            components: vec![],
            vulns: vec![
                ParsedVuln {
                    id: "CVE-H1".into(),
                    severity: Severity::High,
                    package: None,
                },
                ParsedVuln {
                    id: "CVE-L1".into(),
                    severity: Severity::Low,
                    package: None,
                },
                ParsedVuln {
                    id: "CVE-L2".into(),
                    severity: Severity::Low,
                    package: None,
                },
            ],
        };
        let cfg = SbomConfig {
            require_version: false,
            max_sbom_bytes: 1024,
            denied_licenses: vec![],
        };
        let strict_policy = PolicyConfig {
            warn_only: false,
            fail_on: Severity::High,
            max_critical_cves: 0,
            max_high_cves: 0,
            max_total_cves: 2,
        };
        let (findings, summary) = evaluate_sbom(&sbom, &[], "sbom.json", &cfg, &strict_policy);
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(summary.cve_counts.high, 1);
        assert_eq!(summary.cve_counts.low, 2);
        assert!(!ids.contains(&"SBOM-001"));
        assert!(ids.contains(&"SBOM-002"));
        assert!(ids.contains(&"SBOM-003"));

        let exact_policy = PolicyConfig {
            warn_only: false,
            fail_on: Severity::High,
            max_critical_cves: 0,
            max_high_cves: 1,
            max_total_cves: 3,
        };
        let (exact_findings, _) = evaluate_sbom(&sbom, &[], "sbom.json", &cfg, &exact_policy);
        assert!(exact_findings.is_empty());
    }

    #[test]
    fn deduplicates_cves_keeping_max_severity_across_sbom_and_extra_vulns() {
        let sbom = ParsedSbom {
            format: "CycloneDX-1.5".into(),
            components: vec![],
            vulns: vec![
                ParsedVuln {
                    id: "CVE-1".into(),
                    severity: Severity::Low,
                    package: None,
                },
                ParsedVuln {
                    id: "CVE-2".into(),
                    severity: Severity::High,
                    package: None,
                },
            ],
        };
        let extra = vec![
            ParsedVuln {
                id: "CVE-1".into(),
                severity: Severity::Critical,
                package: None,
            },
            ParsedVuln {
                id: "CVE-2".into(),
                severity: Severity::Medium,
                package: None,
            },
            ParsedVuln {
                id: "CVE-3".into(),
                severity: Severity::Low,
                package: None,
            },
        ];
        let cfg = SbomConfig {
            require_version: false,
            max_sbom_bytes: 1024,
            denied_licenses: vec![],
        };
        let policy = PolicyConfig {
            warn_only: false,
            fail_on: Severity::High,
            max_critical_cves: 0,
            max_high_cves: 0,
            max_total_cves: 10,
        };
        let (_, summary) = evaluate_sbom(&sbom, &extra, "sbom.json", &cfg, &policy);
        assert_eq!(summary.cve_counts.critical, 1);
        assert_eq!(summary.cve_counts.high, 1);
        assert_eq!(summary.cve_counts.medium, 0);
        assert_eq!(summary.cve_counts.low, 1);
        assert_eq!(summary.cve_ids, vec!["CVE-1", "CVE-2", "CVE-3"]);
    }

    #[test]
    fn normalizes_denied_licenses_and_splits_slash_expressions() {
        let cfg = SbomConfig {
            require_version: false,
            max_sbom_bytes: 1024,
            denied_licenses: vec![
                "  GPL-3.0-only  ".into(),
                "AGPL-3.0-or-later".into(),
                "SSPL-1.0+".into(),
                "   ".into(),
            ],
        };
        let policy = PolicyConfig {
            warn_only: false,
            fail_on: Severity::High,
            max_critical_cves: 0,
            max_high_cves: 0,
            max_total_cves: 10,
        };
        let sbom = ParsedSbom {
            format: "CycloneDX-1.5".into(),
            components: vec![
                ParsedComponent {
                    name: "slash-gpl".into(),
                    version: Some("1.0".into()),
                    licenses: vec!["MIT/GPL-3.0".into()],
                },
                ParsedComponent {
                    name: "agpl-bare".into(),
                    version: Some("1.0".into()),
                    licenses: vec!["(Apache-2.0 / AGPL-3.0)".into()],
                },
                ParsedComponent {
                    name: "sspl-or-later".into(),
                    version: Some("1.0".into()),
                    licenses: vec!["SSPL-1.0-or-later".into()],
                },
                ParsedComponent {
                    name: "clean".into(),
                    version: Some("1.0".into()),
                    licenses: vec!["MIT/Apache-2.0".into()],
                },
            ],
            vulns: vec![],
        };
        let (findings, summary) = evaluate_sbom(&sbom, &[], "sbom.json", &cfg, &policy);
        assert_eq!(summary.denied_licenses, 3);
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|f| f.rule_id == "SBOM-004"));
    }

    #[test]
    fn diff_sboms_reports_severities_warn_only_and_component_deltas() {
        let baseline = ParsedSbom {
            format: "CycloneDX-1.5".into(),
            components: vec![
                ParsedComponent {
                    name: "shared".into(),
                    version: Some("1.0.0".into()),
                    licenses: vec![],
                },
                ParsedComponent {
                    name: "removed".into(),
                    version: Some("2.0.0".into()),
                    licenses: vec![],
                },
            ],
            vulns: vec![
                ParsedVuln {
                    id: "CVE-KEEP".into(),
                    severity: Severity::High,
                    package: None,
                },
                ParsedVuln {
                    id: "CVE-FIXED".into(),
                    severity: Severity::Critical,
                    package: None,
                },
            ],
        };
        let candidate = ParsedSbom {
            format: "CycloneDX-1.5".into(),
            components: vec![
                ParsedComponent {
                    name: "shared".into(),
                    version: Some("1.0.0".into()),
                    licenses: vec![],
                },
                ParsedComponent {
                    name: "added-a".into(),
                    version: Some("0.1.0".into()),
                    licenses: vec![],
                },
                ParsedComponent {
                    name: "added-b".into(),
                    version: None,
                    licenses: vec![],
                },
            ],
            vulns: vec![
                ParsedVuln {
                    id: "CVE-KEEP".into(),
                    severity: Severity::High,
                    package: None,
                },
                ParsedVuln {
                    id: "CVE-NEW-CRIT".into(),
                    severity: Severity::Low,
                    package: None,
                },
                ParsedVuln {
                    id: "CVE-NEW-CRIT".into(),
                    severity: Severity::Critical,
                    package: None,
                },
                ParsedVuln {
                    id: "CVE-NEW-LOW".into(),
                    severity: Severity::Low,
                    package: None,
                },
            ],
        };

        let fail_policy = PolicyConfig {
            warn_only: false,
            fail_on: Severity::High,
            max_critical_cves: 0,
            max_high_cves: 0,
            max_total_cves: 10,
        };
        let report = diff_sboms(&baseline, &candidate, &fail_policy, "0.1.0");
        assert_eq!(report.decision, GateDecision::Fail);
        assert_eq!(report.exit_code, 2);
        assert_eq!(report.baseline_cves, 2);
        assert_eq!(report.candidate_cves, 3);
        assert_eq!(report.added_cves, vec!["CVE-NEW-CRIT", "CVE-NEW-LOW"]);
        assert_eq!(report.removed_cves, vec!["CVE-FIXED"]);
        assert_eq!(report.added_components, 2);
        assert_eq!(report.removed_components, 1);
        assert_eq!(report.findings.len(), 2);
        assert_eq!(report.findings[0].rule_id, "SBOM-006");
        assert_eq!(report.findings[0].severity, Severity::Critical);
        assert_eq!(report.findings[1].rule_id, "SBOM-006");
        assert_eq!(report.findings[1].severity, Severity::High);

        let warn_policy = PolicyConfig {
            warn_only: true,
            ..fail_policy
        };
        let warn_report = diff_sboms(&baseline, &candidate, &warn_policy, "0.1.0");
        assert_eq!(warn_report.decision, GateDecision::Warn);
        assert_eq!(warn_report.exit_code, 0);

        let pass_report = diff_sboms(&baseline, &baseline, &fail_policy, "0.1.0");
        assert_eq!(pass_report.decision, GateDecision::Pass);
        assert_eq!(pass_report.exit_code, 0);
        assert!(pass_report.findings.is_empty());
        assert_eq!(pass_report.added_components, 0);
        assert_eq!(pass_report.removed_components, 0);
    }
}
