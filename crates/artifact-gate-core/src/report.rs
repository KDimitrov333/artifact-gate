use crate::models::ScanReport;
use serde_json::json;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Serialize a ScanReport as SARIF 2.1.0 for GitHub Code Scanning / GitLab SAST.
pub fn to_sarif_json(report: &ScanReport) -> serde_json::Value {
    let mut rule_ids = BTreeSet::new();
    for f in &report.findings {
        rule_ids.insert(f.rule_id.as_str());
    }

    let rules: Vec<serde_json::Value> = rule_ids
        .into_iter()
        .map(|id| {
            json!({
                "id": id,
                "shortDescription": { "text": rule_title(id) }
            })
        })
        .collect();

    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            let mut location = json!({
                "physicalLocation": {
                    "artifactLocation": { "uri": f.artifact }
                }
            });
            if let Some(line) = f.line {
                location["physicalLocation"]["region"] = json!({ "startLine": line });
            }
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": f.message },
                "locations": [location]
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "artifact-gate",
                    "version": report.tool_version,
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

/// Serialize a ScanReport as Prometheus / OpenMetrics text exposition format.
pub fn to_prometheus(report: &ScanReport) -> String {
    let mut out = String::new();
    let pass_val = if report.decision == crate::models::GateDecision::Fail {
        0
    } else {
        1
    };

    let _ = writeln!(
        out,
        "# HELP artifact_gate_policy_pass Whether the policy gate passed (1) or failed (0)."
    );
    let _ = writeln!(out, "# TYPE artifact_gate_policy_pass gauge");
    let _ = writeln!(out, "artifact_gate_policy_pass {pass_val}");

    let _ = writeln!(
        out,
        "# HELP artifact_gate_scan_duration_seconds Total scan wall-clock duration in seconds."
    );
    let _ = writeln!(out, "# TYPE artifact_gate_scan_duration_seconds gauge");
    let _ = writeln!(
        out,
        "artifact_gate_scan_duration_seconds {:.6}",
        report.scan_duration_ms / 1000.0
    );

    let _ = writeln!(
        out,
        "# HELP artifact_gate_findings_total Policy findings grouped by severity."
    );
    let _ = writeln!(out, "# TYPE artifact_gate_findings_total gauge");
    let _ = writeln!(
        out,
        "artifact_gate_findings_total{{severity=\"critical\"}} {}",
        report.finding_counts.critical
    );
    let _ = writeln!(
        out,
        "artifact_gate_findings_total{{severity=\"high\"}} {}",
        report.finding_counts.high
    );
    let _ = writeln!(
        out,
        "artifact_gate_findings_total{{severity=\"medium\"}} {}",
        report.finding_counts.medium
    );
    let _ = writeln!(
        out,
        "artifact_gate_findings_total{{severity=\"low\"}} {}",
        report.finding_counts.low
    );

    let _ = writeln!(
        out,
        "# HELP artifact_gate_cves_total Unique CVEs grouped by severity."
    );
    let _ = writeln!(out, "# TYPE artifact_gate_cves_total gauge");
    let _ = writeln!(
        out,
        "artifact_gate_cves_total{{severity=\"critical\"}} {}",
        report.cve_counts.critical
    );
    let _ = writeln!(
        out,
        "artifact_gate_cves_total{{severity=\"high\"}} {}",
        report.cve_counts.high
    );
    let _ = writeln!(
        out,
        "artifact_gate_cves_total{{severity=\"medium\"}} {}",
        report.cve_counts.medium
    );
    let _ = writeln!(
        out,
        "artifact_gate_cves_total{{severity=\"low\"}} {}",
        report.cve_counts.low
    );

    out
}

/// Format a crisp human-readable terminal summary.
pub fn to_text_summary(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "DECISION: {} (exit={}) | duration={:.2} ms | findings: C={} H={} M={} L={} | cves: C={} H={} M={} L={}",
        report.decision.as_str().to_uppercase(),
        report.exit_code,
        report.scan_duration_ms,
        report.finding_counts.critical,
        report.finding_counts.high,
        report.finding_counts.medium,
        report.finding_counts.low,
        report.cve_counts.critical,
        report.cve_counts.high,
        report.cve_counts.medium,
        report.cve_counts.low,
    );
    for f in &report.findings {
        let loc = match f.line {
            Some(line) => format!("{}:{line}", f.artifact),
            None => f.artifact.clone(),
        };
        let _ = writeln!(
            out,
            "  [{:<8}] {:<10} {} — {}",
            f.severity.as_str().to_uppercase(),
            f.rule_id,
            loc,
            f.message
        );
    }
    out
}

fn rule_title(id: &str) -> &'static str {
    match id {
        "DOCKER-001" => "Multi-stage Docker build required",
        "DOCKER-002" => "Non-root final stage USER required",
        "DOCKER-003" => "Pinned base image tag or digest required",
        "DOCKER-004" => "Distroless or minimal final base image required",
        "DOCKER-005" => "Hardcoded secret detected in ENV/ARG",
        "DOCKER-006" => "Unsafe remote script execution or ADD URL",
        "DOCKER-007" => "pip install missing --no-cache-dir",
        "SBOM-001" => "Critical CVE budget exceeded",
        "SBOM-002" => "High CVE budget exceeded",
        "SBOM-003" => "Total CVE budget exceeded",
        "SBOM-004" => "Denied software license detected",
        "SBOM-005" => "SBOM component missing version",
        "SBOM-006" => "Candidate SBOM introduces new CVEs",
        "MODEL-001" => "Malformed or unrecognized model artifact",
        "MODEL-002" => "Invalid or overlapping safetensors metadata",
        "MODEL-003" => "Unreferenced trailing bytes in safetensors payload",
        "MODEL-004" => "Dangerous Pickle callable reference (RCE risk)",
        "MODEL-005" => "Risky or malformed Pickle opcode stream",
        "MODEL-006" => "Unsafe or unsupported model ZIP container",
        _ => "Policy gate violation",
    }
}
