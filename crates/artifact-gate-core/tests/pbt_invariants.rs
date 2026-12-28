use artifact_gate_core::config::{DockerfileConfig, ModelConfig, PolicyConfig, SbomConfig};
use artifact_gate_core::dockerfile::scan_dockerfile;
use artifact_gate_core::model_artifact::{
    build_synthetic_safetensors, scan_model_bytes, scan_pickle_opcodes,
};
use artifact_gate_core::models::{Finding, GateDecision, ScanReport, Severity, SeverityCounts};
use artifact_gate_core::policy::evaluate_findings;
use artifact_gate_core::report::{to_prometheus, to_sarif_json};
use artifact_gate_core::sbom::{
    diff_sboms, evaluate_sbom, parse_sbom_json, parse_sbom_json_bounded, parse_vulns_json,
    parse_vulns_json_bounded, ParsedComponent, ParsedSbom, ParsedVuln,
};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

fn default_model_cfg() -> ModelConfig {
    ModelConfig {
        max_safetensors_header_bytes: 8 * 1024 * 1024,
        strict_safetensors_trailing: true,
        max_zip_entries: 128,
        max_pickle_bytes: 1024 * 1024,
    }
}

fn default_sbom_cfg() -> SbomConfig {
    SbomConfig {
        require_version: true,
        max_sbom_bytes: 16 * 1024 * 1024,
        denied_licenses: vec!["GPL-3.0".into(), "AGPL-3.0".into(), "SSPL-1.0".into()],
    }
}

fn severity_strategy() -> impl Strategy<Value = Severity> {
    prop_oneof![
        Just(Severity::Low),
        Just(Severity::Medium),
        Just(Severity::High),
        Just(Severity::Critical),
    ]
}

fn id_token_strategy(prefix: &'static str) -> impl Strategy<Value = String> {
    prop_oneof![
        Just(format!("{prefix}-1")),
        Just(format!("{prefix}-2")),
        Just(format!("{prefix}-3")),
        ".{0,24}",
    ]
}

fn component_strategy() -> impl Strategy<Value = ParsedComponent> {
    (
        id_token_strategy("pkg"),
        prop::option::of(id_token_strategy("ver")),
        prop::collection::vec(
            prop_oneof![
                Just("MIT".to_string()),
                Just("GPL-3.0".to_string()),
                Just("AGPL-3.0-or-later".to_string()),
                Just("Apache-2.0/SSPL-1.0".to_string()),
                ".{0,24}",
            ],
            0..4,
        ),
    )
        .prop_map(|(name, version, licenses)| ParsedComponent {
            name,
            version,
            licenses,
        })
}

fn vuln_strategy() -> impl Strategy<Value = ParsedVuln> {
    (
        id_token_strategy("CVE-2026"),
        severity_strategy(),
        prop::option::of(id_token_strategy("pkg")),
    )
        .prop_map(|(id, severity, package)| ParsedVuln {
            id,
            severity,
            package,
        })
}

fn sbom_strategy() -> impl Strategy<Value = ParsedSbom> {
    (
        prop_oneof![
            Just("CycloneDX-1.5".to_string()),
            Just("CycloneDX-1.6".to_string()),
            Just("SPDX-2.3".to_string()),
            ".{0,16}",
        ],
        prop::collection::vec(component_strategy(), 0..8),
        prop::collection::vec(vuln_strategy(), 0..8),
    )
        .prop_map(|(format, components, vulns)| ParsedSbom {
            format,
            components,
            vulns,
        })
}

fn hostile_sbom_json_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        ".*",
        (
            prop_oneof![
                Just(r#""CycloneDX""#),
                Just(r#""cyclonedx""#),
                Just("null"),
                Just("123"),
            ],
            prop_oneof![Just(r#""1.5""#), Just(r#""1.6""#), Just("[]")],
            ".{0,48}",
        )
            .prop_map(|(fmt, ver, noise)| {
                format!(
                    r#"{{"bomFormat":{fmt},"specVersion":{ver},"components":[{{"name":"a","version":123,"licenses":[null,{{"license":{{"id":"GPL-3.0"}}}}]}},"bad"],"vulnerabilities":[{{"id":"CVE-1","severity":{noise:?},"ratings":[{{"severity":"critical"}},123]}}]}}"#
                )
            }),
        (
            prop_oneof![Just(r#""SPDX-2.3""#), Just("null"), Just("42")],
            ".{0,48}",
        )
            .prop_map(|(ver, lic)| {
                format!(
                    r#"{{"spdxVersion":{ver},"packages":[{{"name":{lic:?},"versionInfo":"1.0","licenseConcluded":{lic:?},"licenseDeclared":"NOASSERTION"}},null]}}"#
                )
            }),
    ]
}

fn mk_findings(c: usize, h: usize, m: usize, l: usize) -> Vec<Finding> {
    let mut out = Vec::with_capacity(c + h + m + l);
    for _ in 0..c {
        out.push(Finding {
            rule_id: "SBOM-001".into(),
            category: "sbom".into(),
            severity: Severity::Critical,
            message: "crit".into(),
            artifact: "a".into(),
            line: None,
        });
    }
    for _ in 0..h {
        out.push(Finding {
            rule_id: "SBOM-002".into(),
            category: "sbom".into(),
            severity: Severity::High,
            message: "high".into(),
            artifact: "a".into(),
            line: None,
        });
    }
    for _ in 0..m {
        out.push(Finding {
            rule_id: "DOCKER-001".into(),
            category: "dockerfile".into(),
            severity: Severity::Medium,
            message: "med".into(),
            artifact: "a".into(),
            line: Some(1),
        });
    }
    for _ in 0..l {
        out.push(Finding {
            rule_id: "DOCKER-007".into(),
            category: "dockerfile".into(),
            severity: Severity::Low,
            message: "low".into(),
            artifact: "a".into(),
            line: Some(1),
        });
    }
    out
}

proptest! {
    #[test]
    fn hostile_bytes_never_panic_model_or_pickle_scanners(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let cfg = default_model_cfg();
        let _ = scan_model_bytes(&data, "fuzz.safetensors", &cfg);
        let _ = scan_model_bytes(&data, "fuzz.pt", &cfg);
        let _ = scan_pickle_opcodes(&data, "fuzz.pkl", &cfg);
    }

    #[test]
    fn arbitrary_text_never_panics_dockerfile_scanner(text in ".*") {
        let cfg = DockerfileConfig {
            require_multistage: true,
            require_non_root: true,
            forbid_latest: true,
            require_distroless: true,
            max_dockerfile_bytes: 64 * 1024,
        };
        let _ = scan_dockerfile(&text, "Dockerfile", &cfg);
    }

    #[test]
    fn arbitrary_text_never_panics_sbom_or_vuln_parsers(
        raw in hostile_sbom_json_strategy(),
        max_bytes in 0u64..1024,
        fail_on in severity_strategy(),
        warn_only in any::<bool>(),
    ) {
        let sbom_cfg = default_sbom_cfg();
        let policy = PolicyConfig {
            warn_only,
            fail_on,
            max_critical_cves: 0,
            max_high_cves: 0,
            max_total_cves: 5,
        };
        let parsed = parse_sbom_json(&raw);
        let bounded = parse_sbom_json_bounded(&raw, max_bytes);
        if (raw.len() as u64) > max_bytes {
            prop_assert!(bounded.is_err());
        } else {
            prop_assert_eq!(bounded.is_ok(), parsed.is_ok());
        }

        let vulns = parse_vulns_json(&raw);
        let vulns_bounded = parse_vulns_json_bounded(&raw, max_bytes);
        if (raw.len() as u64) > max_bytes {
            prop_assert!(vulns_bounded.is_err());
        } else {
            prop_assert_eq!(vulns_bounded.is_ok(), vulns.is_ok());
        }

        if let Ok(sbom) = parsed {
            let extra = vulns.unwrap_or_default();
            let _ = evaluate_sbom(&sbom, &extra, "fuzz-sbom.json", &sbom_cfg, &policy);
            let _ = diff_sboms(&sbom, &sbom, &policy, "0.1.0");
        }
    }

    #[test]
    fn arbitrary_parsed_sbom_never_panics_eval_or_diff(
        base in sbom_strategy(),
        cand in sbom_strategy(),
        extra in prop::collection::vec(vuln_strategy(), 0..8),
        artifact_name in ".{0,32}",
        tool_version in ".{0,16}",
        require_version in any::<bool>(),
        denied_licenses in prop::collection::vec(".{0,20}", 0..5),
        fail_on in severity_strategy(),
        warn_only in any::<bool>(),
        max_c in 0usize..10,
        max_h in 0usize..10,
        max_t in 0usize..20,
    ) {
        let sbom_cfg = SbomConfig {
            require_version,
            max_sbom_bytes: 16 * 1024 * 1024,
            denied_licenses,
        };
        let policy = PolicyConfig {
            warn_only,
            fail_on,
            max_critical_cves: max_c,
            max_high_cves: max_h,
            max_total_cves: max_t,
        };
        let _ = evaluate_sbom(&cand, &extra, &artifact_name, &sbom_cfg, &policy);
        let _ = diff_sboms(&base, &cand, &policy, &tool_version);
    }

    #[test]
    fn policy_monotonic_under_adding_findings(
        c1 in 0usize..5, h1 in 0usize..5, m1 in 0usize..5, l1 in 0usize..5,
        dc in 0usize..5, dh in 0usize..5, dm in 0usize..5, dl in 0usize..5,
        cc in 0usize..5, ch in 0usize..5, cm in 0usize..5, cl in 0usize..5,
        max_c in 0usize..5, max_h in 0usize..5, max_t in 0usize..15,
        fail_on in severity_strategy(),
        warn_only in any::<bool>(),
    ) {
        let policy = PolicyConfig {
            warn_only,
            fail_on,
            max_critical_cves: max_c,
            max_high_cves: max_h,
            max_total_cves: max_t,
        };
        let cves = SeverityCounts { critical: cc, high: ch, medium: cm, low: cl };
        let f1 = mk_findings(c1, h1, m1, l1);
        let f2 = mk_findings(c1 + dc, h1 + dh, m1 + dm, l1 + dl);
        let (d1, _, _) = evaluate_findings(&f1, &cves, &policy);
        let (d2, _, _) = evaluate_findings(&f2, &cves, &policy);
        prop_assert!(d2 >= d1);
    }

    #[test]
    fn policy_monotonic_under_tightening_thresholds(
        fc in 0usize..4, fh in 0usize..4, fm in 0usize..4, fl in 0usize..4,
        c in 0usize..5, h in 0usize..5, m in 0usize..5, l in 0usize..5,
        max_c1 in 0usize..10, max_h1 in 0usize..10, max_t1 in 0usize..20,
        fail_on in severity_strategy(),
        warn_only in any::<bool>(),
    ) {
        let findings = mk_findings(fc, fh, fm, fl);
        let cves = SeverityCounts { critical: c, high: h, medium: m, low: l };
        let p_loose = PolicyConfig {
            warn_only,
            fail_on,
            max_critical_cves: max_c1,
            max_high_cves: max_h1,
            max_total_cves: max_t1,
        };
        let p_tight = PolicyConfig {
            warn_only,
            fail_on,
            max_critical_cves: max_c1 / 2,
            max_high_cves: max_h1 / 2,
            max_total_cves: max_t1 / 2,
        };
        let (d_loose, _, _) = evaluate_findings(&findings, &cves, &p_loose);
        let (d_tight, _, _) = evaluate_findings(&findings, &cves, &p_tight);
        prop_assert!(d_tight >= d_loose);
    }

    #[test]
    fn policy_monotonic_under_tightening_fail_on(
        fc in 0usize..4, fh in 0usize..4, fm in 0usize..4, fl in 0usize..4,
        cc in 0usize..5, ch in 0usize..5, cm in 0usize..5, cl in 0usize..5,
        max_c in 0usize..10, max_h in 0usize..10, max_t in 0usize..20,
        s1 in severity_strategy(),
        s2 in severity_strategy(),
        warn_only in any::<bool>(),
    ) {
        let (fail_on_tight, fail_on_loose) = if s1 <= s2 { (s1, s2) } else { (s2, s1) };
        let findings = mk_findings(fc, fh, fm, fl);
        let cves = SeverityCounts { critical: cc, high: ch, medium: cm, low: cl };
        let p_loose = PolicyConfig {
            warn_only,
            fail_on: fail_on_loose,
            max_critical_cves: max_c,
            max_high_cves: max_h,
            max_total_cves: max_t,
        };
        let p_tight = PolicyConfig {
            warn_only,
            fail_on: fail_on_tight,
            max_critical_cves: max_c,
            max_high_cves: max_h,
            max_total_cves: max_t,
        };
        let (d_loose, _, _) = evaluate_findings(&findings, &cves, &p_loose);
        let (d_tight, _, _) = evaluate_findings(&findings, &cves, &p_tight);
        prop_assert!(d_tight >= d_loose);
    }

    #[test]
    fn policy_evaluation_is_idempotent(
        fc in 0usize..4, fh in 0usize..4, fm in 0usize..4, fl in 0usize..4,
        cc in 0usize..4, ch in 0usize..4, cm in 0usize..4, cl in 0usize..4,
        max_c in 0usize..6, max_h in 0usize..6, max_t in 0usize..16,
        fail_on in severity_strategy(),
        warn_only in any::<bool>(),
    ) {
        let policy = PolicyConfig {
            warn_only,
            fail_on,
            max_critical_cves: max_c,
            max_high_cves: max_h,
            max_total_cves: max_t,
        };
        let findings = mk_findings(fc, fh, fm, fl);
        let cves = SeverityCounts { critical: cc, high: ch, medium: cm, low: cl };
        let r1 = evaluate_findings(&findings, &cves, &policy);
        let r2 = evaluate_findings(&findings, &cves, &policy);
        prop_assert_eq!(r1, r2);
    }

    #[test]
    fn policy_critical_and_cve_budget_fail_closed_soundness(
        fc in 0usize..4, fh in 0usize..4, fm in 0usize..4, fl in 0usize..4,
        cc in 0usize..6, ch in 0usize..6, cm in 0usize..6, cl in 0usize..6,
        max_c in 0usize..6, max_h in 0usize..6, max_t in 0usize..16,
        fail_on in severity_strategy(),
        warn_only in any::<bool>(),
    ) {
        let policy = PolicyConfig {
            warn_only,
            fail_on,
            max_critical_cves: max_c,
            max_high_cves: max_h,
            max_total_cves: max_t,
        };
        let findings = mk_findings(fc, fh, fm, fl);
        let cves = SeverityCounts { critical: cc, high: ch, medium: cm, low: cl };
        let (decision, counts, _) = evaluate_findings(&findings, &cves, &policy);

        prop_assert_eq!(counts.critical, fc);
        prop_assert_eq!(counts.high, fh);
        prop_assert_eq!(counts.medium, fm);
        prop_assert_eq!(counts.low, fl);

        let breaches_budget = cc > max_c || ch > max_h || cves.total() > max_t;
        let breaches_fail_on = findings.iter().any(|f| f.severity >= fail_on);
        let has_critical = fc > 0;
        let any_issue = !findings.is_empty() || breaches_budget;

        if warn_only {
            prop_assert_ne!(decision, GateDecision::Fail);
            prop_assert_eq!(decision.exit_code(), 0);
            if any_issue {
                prop_assert_eq!(decision, GateDecision::Warn);
            } else {
                prop_assert_eq!(decision, GateDecision::Pass);
            }
        } else if has_critical || breaches_budget || breaches_fail_on {
            prop_assert_eq!(decision, GateDecision::Fail);
            prop_assert_eq!(decision.exit_code(), 2);
        } else if any_issue {
            prop_assert_eq!(decision, GateDecision::Warn);
            prop_assert_eq!(decision.exit_code(), 0);
        } else {
            prop_assert_eq!(decision, GateDecision::Pass);
            prop_assert_eq!(decision.exit_code(), 0);
        }
    }

    #[test]
    fn diff_sboms_reflexivity_and_disjointness(
        base in sbom_strategy(),
        cand in sbom_strategy(),
        fail_on in severity_strategy(),
        warn_only in any::<bool>(),
        max_c in 0usize..5, max_h in 0usize..5, max_t in 0usize..15,
    ) {
        let policy = PolicyConfig {
            warn_only,
            fail_on,
            max_critical_cves: max_c,
            max_high_cves: max_h,
            max_total_cves: max_t,
        };

        let self_diff = diff_sboms(&base, &base, &policy, "0.1.0");
        prop_assert_eq!(self_diff.decision, GateDecision::Pass);
        prop_assert_eq!(self_diff.exit_code, 0);
        prop_assert!(self_diff.added_cves.is_empty());
        prop_assert!(self_diff.removed_cves.is_empty());
        prop_assert_eq!(self_diff.added_components, 0);
        prop_assert_eq!(self_diff.removed_components, 0);
        prop_assert!(self_diff.findings.is_empty());
        prop_assert_eq!(self_diff.baseline_cves, self_diff.candidate_cves);

        let diff = diff_sboms(&base, &cand, &policy, "0.1.0");
        let added: BTreeSet<&str> = diff.added_cves.iter().map(String::as_str).collect();
        let removed: BTreeSet<&str> = diff.removed_cves.iter().map(String::as_str).collect();
        prop_assert_eq!(added.len(), diff.added_cves.len());
        prop_assert_eq!(removed.len(), diff.removed_cves.len());
        prop_assert!(added.is_disjoint(&removed));
        prop_assert_eq!(diff.baseline_cves - removed.len() + added.len(), diff.candidate_cves);
        prop_assert_eq!(diff.findings.len(), diff.added_cves.len());

        if diff.added_cves.is_empty() {
            prop_assert_eq!(diff.decision, GateDecision::Pass);
            prop_assert_eq!(diff.exit_code, 0);
        } else if policy.warn_only {
            prop_assert_eq!(diff.decision, GateDecision::Warn);
            prop_assert_eq!(diff.exit_code, 0);
        } else {
            prop_assert_eq!(diff.decision, GateDecision::Fail);
            prop_assert_eq!(diff.exit_code, 2);
        }
    }

    #[test]
    fn prometheus_gauges_match_report_state(
        fc in 0usize..5, fh in 0usize..5, fm in 0usize..5, fl in 0usize..5,
        cc in 0usize..10, ch in 0usize..10, cm in 0usize..10, cl in 0usize..10,
        max_c in 0usize..10, max_h in 0usize..10, max_t in 0usize..25,
        fail_on in severity_strategy(),
        warn_only in any::<bool>(),
        duration_ms in 0.0f64..100_000.0f64,
    ) {
        let policy = PolicyConfig {
            warn_only,
            fail_on,
            max_critical_cves: max_c,
            max_high_cves: max_h,
            max_total_cves: max_t,
        };
        let findings = mk_findings(fc, fh, fm, fl);
        let cve_counts = SeverityCounts { critical: cc, high: ch, medium: cm, low: cl };
        let (decision, finding_counts, rules_triggered) =
            evaluate_findings(&findings, &cve_counts, &policy);
        let report = ScanReport {
            tool_version: "0.1.0".into(),
            decision,
            exit_code: decision.exit_code(),
            scan_duration_ms: duration_ms,
            finding_counts: finding_counts.clone(),
            cve_counts: cve_counts.clone(),
            findings,
            sbom: None,
            models: Vec::new(),
            rules_triggered,
        };

        let prom = to_prometheus(&report);
        let metrics: BTreeMap<&str, &str> = prom
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .filter_map(|line| line.split_once(' '))
            .collect();

        let expected_pass = if decision != GateDecision::Fail { "1" } else { "0" };
        prop_assert_eq!(metrics.get("artifact_gate_policy_pass").copied(), Some(expected_pass));
        let f_crit = finding_counts.critical.to_string();
        let f_high = finding_counts.high.to_string();
        let f_med = finding_counts.medium.to_string();
        let f_low = finding_counts.low.to_string();
        let c_crit = cve_counts.critical.to_string();
        let c_high = cve_counts.high.to_string();
        let c_med = cve_counts.medium.to_string();
        let c_low = cve_counts.low.to_string();
        let expected_dur = format!("{:.6}", duration_ms / 1000.0);

        prop_assert_eq!(
            metrics.get(r#"artifact_gate_findings_total{severity="critical"}"#).copied(),
            Some(f_crit.as_str())
        );
        prop_assert_eq!(
            metrics.get(r#"artifact_gate_findings_total{severity="high"}"#).copied(),
            Some(f_high.as_str())
        );
        prop_assert_eq!(
            metrics.get(r#"artifact_gate_findings_total{severity="medium"}"#).copied(),
            Some(f_med.as_str())
        );
        prop_assert_eq!(
            metrics.get(r#"artifact_gate_findings_total{severity="low"}"#).copied(),
            Some(f_low.as_str())
        );
        prop_assert_eq!(
            metrics.get(r#"artifact_gate_cves_total{severity="critical"}"#).copied(),
            Some(c_crit.as_str())
        );
        prop_assert_eq!(
            metrics.get(r#"artifact_gate_cves_total{severity="high"}"#).copied(),
            Some(c_high.as_str())
        );
        prop_assert_eq!(
            metrics.get(r#"artifact_gate_cves_total{severity="medium"}"#).copied(),
            Some(c_med.as_str())
        );
        prop_assert_eq!(
            metrics.get(r#"artifact_gate_cves_total{severity="low"}"#).copied(),
            Some(c_low.as_str())
        );
        prop_assert_eq!(
            metrics.get("artifact_gate_scan_duration_seconds").copied(),
            Some(expected_dur.as_str())
        );
    }

    #[test]
    fn overlapping_safetensors_always_trigger_model_002(
        a_len in 1u64..128,
        overlap in 1u64..64,
        b_extra in 1u64..128,
    ) {
        let eff_overlap = overlap.min(a_len);
        let b_start = a_len - eff_overlap;
        let b_end = a_len + b_extra;
        let header = format!(
            r#"{{"a":{{"dtype":"U8","data_offsets":[0,{a_len}]}},"b":{{"dtype":"U8","data_offsets":[{b_start},{b_end}]}}}}"#
        );
        let buf = build_synthetic_safetensors(&header, &vec![0u8; b_end as usize]);
        let (findings, _) = scan_model_bytes(&buf, "ov.safetensors", &default_model_cfg());
        prop_assert!(findings.iter().any(|f| f.rule_id == "MODEL-002"));
    }

    #[test]
    fn sarif_result_count_matches_findings(c in 0usize..3, h in 0usize..3, m in 0usize..3, l in 0usize..3) {
        let findings = mk_findings(c, h, m, l);
        let report = ScanReport {
            tool_version: "0.1.0".into(),
            decision: GateDecision::Warn,
            exit_code: 0,
            scan_duration_ms: 1.0,
            finding_counts: SeverityCounts { critical: c, high: h, medium: m, low: l },
            cve_counts: SeverityCounts::default(),
            findings: findings.clone(),
            sbom: None,
            models: Vec::new(),
            rules_triggered: BTreeMap::new(),
        };
        let sarif = to_sarif_json(&report);
        prop_assert_eq!(sarif["version"].as_str(), Some("2.1.0"));
        prop_assert_eq!(
            sarif["runs"][0]["results"].as_array().map(Vec::len),
            Some(findings.len())
        );
    }
}
