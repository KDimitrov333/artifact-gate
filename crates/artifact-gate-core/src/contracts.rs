//! Pure SMT-LIB2 theorem generators for anti-vacuity policy verification via Z3.

#[derive(Debug, Clone, Copy)]
pub struct SmtTheorem {
    pub name: &'static str,
    pub pre_smt2: &'static str,
    pub full_smt2: &'static str,
}

pub fn policy_theorems() -> Vec<SmtTheorem> {
    vec![
        SmtTheorem {
            name: "critical_fail_closed_soundness",
            pre_smt2: r#"(set-logic QF_LIA)
(declare-const c Int)
(declare-const h Int)
(declare-const m Int)
(declare-const l Int)
(declare-const max_c Int)
(declare-const max_h Int)
(declare-const max_t Int)
(declare-const warn_only Bool)
(declare-const has_crit Bool)
(assert (>= c 0)) (assert (>= h 0)) (assert (>= m 0)) (assert (>= l 0))
(assert (>= max_c 0)) (assert (>= max_h 0)) (assert (>= max_t 0))
(assert (= warn_only false))
(assert (or has_crit (> c max_c)))
(check-sat)"#,
            full_smt2: r#"(set-logic QF_LIA)
(declare-const c Int)
(declare-const h Int)
(declare-const m Int)
(declare-const l Int)
(declare-const max_c Int)
(declare-const max_h Int)
(declare-const max_t Int)
(declare-const warn_only Bool)
(declare-const has_crit Bool)
(define-fun is_fail () Bool
  (ite warn_only false (or has_crit (> c max_c) (> h max_h) (> (+ c h m l) max_t))))
(assert (>= c 0)) (assert (>= h 0)) (assert (>= m 0)) (assert (>= l 0))
(assert (>= max_c 0)) (assert (>= max_h 0)) (assert (>= max_t 0))
(assert (= warn_only false))
(assert (or has_crit (> c max_c)))
(assert (not is_fail))
(check-sat)"#,
        },
        SmtTheorem {
            name: "monotonicity_under_finding_addition",
            pre_smt2: r#"(set-logic QF_LIA)
(declare-const c1 Int) (declare-const h1 Int) (declare-const m1 Int) (declare-const l1 Int)
(declare-const c2 Int) (declare-const h2 Int) (declare-const m2 Int) (declare-const l2 Int)
(declare-const max_c Int) (declare-const max_h Int) (declare-const max_t Int)
(declare-const warn_only Bool)
(assert (>= c1 0)) (assert (>= h1 0)) (assert (>= m1 0)) (assert (>= l1 0))
(assert (>= c2 c1)) (assert (>= h2 h1)) (assert (>= m2 m1)) (assert (>= l2 l1))
(assert (>= max_c 0)) (assert (>= max_h 0)) (assert (>= max_t 0))
(check-sat)"#,
            full_smt2: r#"(set-logic QF_LIA)
(declare-const c1 Int) (declare-const h1 Int) (declare-const m1 Int) (declare-const l1 Int)
(declare-const c2 Int) (declare-const h2 Int) (declare-const m2 Int) (declare-const l2 Int)
(declare-const max_c Int) (declare-const max_h Int) (declare-const max_t Int)
(declare-const warn_only Bool)
(define-fun decision ((c Int) (h Int) (m Int) (l Int)) Int
  (ite warn_only
    (ite (> (+ c h m l) 0) 1 0)
    (ite (or (> c max_c) (> h max_h) (> (+ c h m l) max_t)) 2
      (ite (> (+ c h m l) 0) 1 0))))
(assert (>= c1 0)) (assert (>= h1 0)) (assert (>= m1 0)) (assert (>= l1 0))
(assert (>= c2 c1)) (assert (>= h2 h1)) (assert (>= m2 m1)) (assert (>= l2 l1))
(assert (>= max_c 0)) (assert (>= max_h 0)) (assert (>= max_t 0))
(assert (not (>= (decision c2 h2 m2 l2) (decision c1 h1 m1 l1))))
(check-sat)"#,
        },
        SmtTheorem {
            name: "monotonicity_under_threshold_tightening",
            pre_smt2: r#"(set-logic QF_LIA)
(declare-const c Int) (declare-const h Int) (declare-const m Int) (declare-const l Int)
(declare-const max_c1 Int) (declare-const max_h1 Int) (declare-const max_t1 Int)
(declare-const max_c2 Int) (declare-const max_h2 Int) (declare-const max_t2 Int)
(declare-const warn_only Bool)
(assert (>= c 0)) (assert (>= h 0)) (assert (>= m 0)) (assert (>= l 0))
(assert (>= max_c2 0)) (assert (>= max_h2 0)) (assert (>= max_t2 0))
(assert (<= max_c2 max_c1)) (assert (<= max_h2 max_h1)) (assert (<= max_t2 max_t1))
(check-sat)"#,
            full_smt2: r#"(set-logic QF_LIA)
(declare-const c Int) (declare-const h Int) (declare-const m Int) (declare-const l Int)
(declare-const max_c1 Int) (declare-const max_h1 Int) (declare-const max_t1 Int)
(declare-const max_c2 Int) (declare-const max_h2 Int) (declare-const max_t2 Int)
(declare-const warn_only Bool)
(define-fun decision ((mc Int) (mh Int) (mt Int)) Int
  (ite warn_only
    (ite (> (+ c h m l) 0) 1 0)
    (ite (or (> c mc) (> h mh) (> (+ c h m l) mt)) 2
      (ite (> (+ c h m l) 0) 1 0))))
(assert (>= c 0)) (assert (>= h 0)) (assert (>= m 0)) (assert (>= l 0))
(assert (>= max_c2 0)) (assert (>= max_h2 0)) (assert (>= max_t2 0))
(assert (<= max_c2 max_c1)) (assert (<= max_h2 max_h1)) (assert (<= max_t2 max_t1))
(assert (not (>= (decision max_c2 max_h2 max_t2) (decision max_c1 max_h1 max_t1))))
(check-sat)"#,
        },
        SmtTheorem {
            name: "cve_budget_soundness",
            pre_smt2: r#"(set-logic QF_LIA)
(declare-const c Int) (declare-const h Int) (declare-const m Int) (declare-const l Int)
(declare-const max_c Int) (declare-const max_h Int) (declare-const max_t Int)
(declare-const warn_only Bool)
(assert (>= c 0)) (assert (>= h 0)) (assert (>= m 0)) (assert (>= l 0))
(assert (>= max_c 0)) (assert (>= max_h 0)) (assert (>= max_t 0))
(assert (= warn_only false))
(assert (> (+ c h m l) max_t))
(check-sat)"#,
            full_smt2: r#"(set-logic QF_LIA)
(declare-const c Int) (declare-const h Int) (declare-const m Int) (declare-const l Int)
(declare-const max_c Int) (declare-const max_h Int) (declare-const max_t Int)
(declare-const warn_only Bool)
(define-fun is_fail () Bool
  (ite warn_only false (or (> c max_c) (> h max_h) (> (+ c h m l) max_t))))
(assert (>= c 0)) (assert (>= h 0)) (assert (>= m 0)) (assert (>= l 0))
(assert (>= max_c 0)) (assert (>= max_h 0)) (assert (>= max_t 0))
(assert (= warn_only false))
(assert (> (+ c h m l) max_t))
(assert (not is_fail))
(check-sat)"#,
        },
    ]
}
