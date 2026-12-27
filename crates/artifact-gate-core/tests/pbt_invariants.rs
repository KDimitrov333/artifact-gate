use artifact_gate_core::config::{DockerfileConfig, ModelConfig, PolicyConfig};
use artifact_gate_core::dockerfile::scan_dockerfile;
use artifact_gate_core::model_artifact::{
    build_synthetic_safetensors, scan_model_bytes, scan_pickle_opcodes,
};
use artifact_gate_core::models::{Finding, GateDecision, ScanReport, Severity, SeverityCounts};
use artifact_gate_core::policy::evaluate_findings;
use artifact_gate_core::report::to_sarif_json;
use proptest::prelude::*;
use std::collections::BTreeMap;

fn default_model_cfg() -> ModelConfig {
    ModelConfig {
        max_safetensors_header_bytes: 8 * 1024 * 1024,
        strict_safetensors_trailing: true,
        max_zip_entries: 128,
        max_pickle_bytes: 1024 * 1024,
    }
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
    fn policy_monotonic_under_adding_findings(
        c1 in 0usize..5, h1 in 0usize..5, m1 in 0usize..5, l1 in 0usize..5,
        dc in 0usize..5, dh in 0usize..5, dm in 0usize..5, dl in 0usize..5,
        max_c in 0usize..5, max_h in 0usize..5, max_t in 0usize..15,
        warn_only in any::<bool>(),
    ) {
        let policy = PolicyConfig {
            warn_only,
            fail_on: Severity::High,
            max_critical_cves: max_c,
            max_high_cves: max_h,
            max_total_cves: max_t,
        };
        let f1 = mk_findings(c1, h1, m1, l1);
        let f2 = mk_findings(c1 + dc, h1 + dh, m1 + dm, l1 + dl);
        let (d1, _, _) = evaluate_findings(&f1, &SeverityCounts::default(), &policy);
        let (d2, _, _) = evaluate_findings(&f2, &SeverityCounts::default(), &policy);
        prop_assert!(d2 >= d1);
    }

    #[test]
    fn policy_monotonic_under_tightening_thresholds(
        c in 0usize..5, h in 0usize..5, m in 0usize..5, l in 0usize..5,
        max_c1 in 0usize..10, max_h1 in 0usize..10, max_t1 in 0usize..20,
        warn_only in any::<bool>(),
    ) {
        let cves = SeverityCounts { critical: c, high: h, medium: m, low: l };
        let p_loose = PolicyConfig {
            warn_only,
            fail_on: Severity::High,
            max_critical_cves: max_c1,
            max_high_cves: max_h1,
            max_total_cves: max_t1,
        };
        let p_tight = PolicyConfig {
            warn_only,
            fail_on: Severity::High,
            max_critical_cves: max_c1 / 2,
            max_high_cves: max_h1 / 2,
            max_total_cves: max_t1 / 2,
        };
        let (d_loose, _, _) = evaluate_findings(&[], &cves, &p_loose);
        let (d_tight, _, _) = evaluate_findings(&[], &cves, &p_tight);
        prop_assert!(d_tight >= d_loose);
    }

    #[test]
    fn policy_evaluation_is_idempotent(c in 0usize..4, h in 0usize..4, m in 0usize..4, l in 0usize..4) {
        let policy = PolicyConfig {
            warn_only: false,
            fail_on: Severity::High,
            max_critical_cves: 0,
            max_high_cves: 0,
            max_total_cves: 10,
        };
        let findings = mk_findings(c, h, m, l);
        let r1 = evaluate_findings(&findings, &SeverityCounts::default(), &policy);
        let r2 = evaluate_findings(&findings, &SeverityCounts::default(), &policy);
        prop_assert_eq!(r1, r2);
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
