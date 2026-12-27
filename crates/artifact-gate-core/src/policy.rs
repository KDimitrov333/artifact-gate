use crate::config::PolicyConfig;
use crate::models::{Finding, GateDecision, SeverityCounts};
use std::collections::BTreeMap;

/// Monotonic, fail-closed policy evaluator matching the Z3 contracts in `contracts.rs`.
pub fn evaluate_findings(
    findings: &[Finding],
    cve_counts: &SeverityCounts,
    policy: &PolicyConfig,
) -> (GateDecision, SeverityCounts, BTreeMap<String, usize>) {
    let mut counts = SeverityCounts::default();
    let mut rules_triggered: BTreeMap<String, usize> = BTreeMap::new();
    let mut breaches_fail_on = false;

    for f in findings {
        counts.add(f.severity);
        *rules_triggered.entry(f.rule_id.clone()).or_insert(0) += 1;
        if f.severity >= policy.fail_on {
            breaches_fail_on = true;
        }
    }

    let total_cves = cve_counts.total();
    let breaches_budget = cve_counts.critical > policy.max_critical_cves
        || cve_counts.high > policy.max_high_cves
        || total_cves > policy.max_total_cves;

    let any_issue = counts.total() > 0 || breaches_budget;

    let decision = if policy.warn_only {
        if any_issue {
            GateDecision::Warn
        } else {
            GateDecision::Pass
        }
    } else if breaches_fail_on || breaches_budget || counts.critical > 0 {
        GateDecision::Fail
    } else if any_issue {
        GateDecision::Warn
    } else {
        GateDecision::Pass
    };

    (decision, counts, rules_triggered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Severity;

    fn mk_finding(sev: Severity, rule: &str) -> Finding {
        Finding {
            rule_id: rule.to_string(),
            category: "test".to_string(),
            severity: sev,
            message: "msg".to_string(),
            artifact: "a".to_string(),
            line: None,
        }
    }

    #[test]
    fn clean_passes_and_critical_always_fails_when_enforced() {
        let policy = PolicyConfig {
            warn_only: false,
            fail_on: Severity::High,
            max_critical_cves: 0,
            max_high_cves: 0,
            max_total_cves: 5,
        };
        let (d_clean, _, _) = evaluate_findings(&[], &SeverityCounts::default(), &policy);
        assert_eq!(d_clean, GateDecision::Pass);

        let (d_low, _, _) = evaluate_findings(
            &[mk_finding(Severity::Low, "DOCKER-007")],
            &SeverityCounts::default(),
            &policy,
        );
        assert_eq!(d_low, GateDecision::Warn);

        let (d_crit, _, _) = evaluate_findings(
            &[mk_finding(Severity::Critical, "MODEL-004")],
            &SeverityCounts::default(),
            &policy,
        );
        assert_eq!(d_crit, GateDecision::Fail);
    }

    #[test]
    fn warn_only_downgrades_fail_to_warn_but_never_pass() {
        let policy = PolicyConfig {
            warn_only: true,
            fail_on: Severity::Low,
            max_critical_cves: 0,
            max_high_cves: 0,
            max_total_cves: 0,
        };
        let (d, _, _) = evaluate_findings(
            &[mk_finding(Severity::Critical, "MODEL-004")],
            &SeverityCounts::default(),
            &policy,
        );
        assert_eq!(d, GateDecision::Warn);
    }
}
