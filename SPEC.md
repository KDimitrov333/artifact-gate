# `artifact-gate`: Formal Specification & Architecture Contract (`SPEC.md`)

**Author:** Kaloyan Dimitrov (ILLC, University of Amsterdam)  
**Version:** 0.1.0  
**Language:** Safe Rust (`#![deny(unsafe_code)]`, edition 2021) + Python Differential Oracle (`benchmarks/`)  
**License:** MIT

---

## 1. Executive Summary

`artifact-gate` is a deterministic, zero-execution CI/CD supply-chain policy gate for **containerized ML and backend services**. In a single fast native binary, it validates:

1. **Dockerfiles** (`DOCKER-001`..`DOCKER-007`): multi-stage builds, non-root runtime user, pinned base tags, distroless/minimal runtime bases, hardcoded secret detection, unsafe remote-script piping (`curl|sh`, `wget|sh`, remote `ADD`), and `pip install --no-cache-dir`.
2. **SBOMs & CVE Reports** (`SBOM-001`..`SBOM-006`): CycloneDX 1.5/1.6 JSON and SPDX 2.3 JSON inventory parsing, vulnerability severity budgeting (`Critical` / `High` / total), denied license enforcement, missing version detection, and baseline-vs-candidate CVE regression diffing.
3. **ML Model Artifacts** (`MODEL-001`..`MODEL-006`): zero-execution `.safetensors` binary header/dtype/bounds/overlap verification and safe zero-dependency ZIP header + static Python Pickle v0–v5 opcode scanning for PyTorch `.pt`/`.pth` archives (blocking arbitrary code execution callables such as `os`, `subprocess`, `builtins.eval`, `builtins.exec`, `__import__`, `importlib`, `socket`, `shutil`, and `webbrowser` without ever invoking Python).

The gate emits **SARIF 2.1.0**, **structured JSON**, **Prometheus OpenMetrics text**, or a human-readable summary, returning deterministic exit code `0` (`PASS` / `WARN`) or `2` (`FAIL`), and `1` on invalid CLI/config/IO error.

---

## 2. Workspace Architecture

```text
artifact-gate/
├── Cargo.toml
├── crates/
│   ├── artifact-gate-core/        # Pure deterministic engine (#![deny(unsafe_code, clippy::print_stdout, ...)])
│   │   ├── src/
│   │   │   ├── error.rs           # Structured GateError (thiserror)
│   │   │   ├── models.rs          # Severity, Finding, GateDecision, ScanReport, DiffReport
│   │   │   ├── config.rs          # 4-layer YAML config merger with #[serde(deny_unknown_fields)]
│   │   │   ├── dockerfile.rs      # Line-continuation + multi-stage Dockerfile AST & DOCKER-* rules
│   │   │   ├── sbom.rs            # CycloneDX 1.5/1.6 + SPDX 2.3 parser, diff & SBOM-* rules
│   │   │   ├── model_artifact.rs  # Safetensors bounds verifier, safe ZIP reader & Pickle opcode scanner
│   │   │   ├── policy.rs          # Fail-closed monotonic policy evaluator
│   │   │   ├── report.rs          # SARIF 2.1.0, JSON, Prometheus OpenMetrics & text formatters
│   │   │   └── contracts.rs       # SMT-LIB2 generators for Z3 anti-vacuity verification
│   │   ├── tests/
│   │   │   └── pbt_invariants.rs  # proptest fuzzing & algebraic invariant suite
│   │   └── benches/
│   │       └── gate_benchmarks.rs # Criterion microbenchmarks
│   └── artifact-gate-cli/         # clap CLI: --smoke-test, --print-config, --demo, scan, diff, verify-contracts
├── configs/
│   ├── base.yaml
│   ├── where/{cpu_local,ci,docker}.yaml
│   └── experiments/{strict_prod,ml_only,warn_only}.yaml
├── fixtures/                      # Minimal text/JSON test fixtures (binary models generated in-memory/tests)
├── benchmarks/                    # Steel-man Python oracle, differential suite, stats harness, results.json
├── docker/Dockerfile              # Multi-stage rust:1-bookworm -> gcr.io/distroless/cc-debian12:nonroot
├── .github/workflows/ci.yml
└── .gitlab-ci.example.yml
```

---

## 3. Executable Rule Catalog

### 3.1 Dockerfile Rules (`dockerfile.rs`)

| Rule ID | Default Severity | Condition |
| :--- | :---: | :--- |
| `DOCKER-001` | `Medium` | Single-stage build when `require_multistage = true` (fewer than 2 `FROM` stages). |
| `DOCKER-002` | `High` | Final stage missing non-root `USER` (or `USER root` / `USER 0` / `USER 0:*`). Distroless `:nonroot` tags implicitly satisfy non-root unless overridden by `USER root`/`USER 0`. |
| `DOCKER-003` | `High` | Unpinned base image tag (`:latest` or tag omitted without `@sha256:` digest) when `forbid_latest = true` (excluding `scratch`). |
| `DOCKER-004` | `Medium` | Final stage base image is not in minimal/distroless allowlist (`gcr.io/distroless/*`, `scratch`, `alpine`, `chainguard/*`, `cgr.dev/*`) when `require_distroless = true`. |
| `DOCKER-005` | `Critical` | Potential secret embedded in `ENV` or `ARG` key matching sensitive pattern (`PASSWORD`, `SECRET`, `API_KEY`, `ACCESS_KEY`, `PRIVATE_KEY`, `TOKEN`, `AWS_SECRET`, `GITHUB_TOKEN`) with a non-empty literal value. |
| `DOCKER-006` | `High` | Remote execution pattern (`curl ... | sh/bash`, `wget ... | sh/bash`) in `RUN`, or remote `http://`/`https://` source in `ADD`. |
| `DOCKER-007` | `Low` | `pip install` / `pip3 install` inside `RUN` missing `--no-cache-dir`. |

### 3.2 SBOM & Vulnerability Rules (`sbom.rs`)

| Rule ID | Default Severity | Condition |
| :--- | :---: | :--- |
| `SBOM-001` | `Critical` | `critical_cves > policy.max_critical_cves` (default `0`). |
| `SBOM-002` | `High` | `high_cves > policy.max_high_cves` (default `0`). |
| `SBOM-003` | `Medium` | `total_cves > policy.max_total_cves` (default `10`). |
| `SBOM-004` | `High` | Component declares a denied license (exact/case-insensitive match against `sbom.denied_licenses`, default `["GPL-3.0", "AGPL-3.0", "SSPL-1.0"]`). |
| `SBOM-005` | `Low` | Component missing a `version` string (or empty/whitespace). |
| `SBOM-006` | `High` | Diff mode: candidate introduces new CVE IDs not present in baseline report (`new_cves > 0`). |

### 3.3 ML Model Artifact Rules (`model_artifact.rs`)

| Rule ID | Default Severity | Condition |
| :--- | :---: | :--- |
| `MODEL-001` | `Critical` | Malformed `.safetensors` container: file `< 8` bytes, header length `0` or `> max_safetensors_header_bytes`, truncated header, invalid UTF-8/JSON, or non-object header. |
| `MODEL-002` | `Critical` | Invalid tensor metadata in `.safetensors`: disallowed dtype, `data_offsets[0] > data_offsets[1]`, `data_offsets[1]` exceeding payload length, or overlapping tensor byte ranges. |
| `MODEL-003` | `High` | `.safetensors` payload contains unexpected trailing unreferenced bytes or non-object/non-`__metadata__` unexpected entry when strict bounds enabled. |
| `MODEL-004` | `Critical` | Pickle / PyTorch archive references a dangerous module/callable via `GLOBAL`, `STACK_GLOBAL`, `INST`, or `OBJ` (`os`, `posix`, `nt`, `subprocess`, `builtins.eval`, `builtins.exec`, `builtins.__import__`, `importlib`, `socket`, `shutil`, `webbrowser`, `ctypes`, `marshal`, `commands`). |
| `MODEL-005` | `High` | Pickle stream triggers high-risk execution opcode (`REDUCE`, `NEWOBJ`, `NEWOBJ_EX`, `BUILD`, `INST`, `OBJ`) or hits malformed/truncated/oversized opcode stream (`> max_pickle_bytes`). Fail-closed on corrupt pickle bytes. |
| `MODEL-006` | `Critical` | Unsafe or unsupported archive in `.pt`/`.pth` ZIP container: path traversal (`..` or absolute path), encrypted entry, entry count `> max_zip_entries`, compressed/unsupported method that cannot be safely inspected without decompression-bomb risk, or corrupt Central Directory. |

---

## 4. Formal Policy Algebra & Z3 Contracts

Every finding carries a severity ordered strictly:
$$\text{Low}(0) < \text{Medium}(1) < \text{High}(2) < \text{Critical}(3)$$

Let `mode` be `enforce` (default) or `warn_only`. Policy decision `eval(c, h, m, l, max_c, max_h, max_t, fail_on, warn_only)` satisfies:

1. **Theorem 1 — Critical Fail-Closed Soundness (`enforce` mode):**  
   If `critical_count > max_c` OR `has_critical_finding`, and `!warn_only`, then `decision == Fail` (exit code `2`).
2. **Theorem 2 — Monotonicity Under Finding Addition:**  
   Adding any finding (`c' >= c`, `h' >= h`, `m' >= m`, `l' >= l`) never downgrades a decision (`decision(F') >= decision(F)`).
3. **Theorem 3 — Monotonicity Under Threshold Tightening:**  
   Decreasing `max_c`, `max_h`, or `max_t` never downgrades a decision (`decision(T') >= decision(T)`).
4. **Theorem 4 — CVE Budget Soundness (`enforce` mode):**  
   For any non-negative counts `(c, h, m, l)` with `c + h + m + l > max_t` and `!warn_only`, `decision == Fail`.

All four contracts are discharged with explicit **anti-vacuity** (`SAT(Pre)` followed by `UNSAT(Pre ∧ ¬Post)`) via both the MCP Z3 verifier and `artifact-gate-cli verify-contracts`.

---

## 5. Property-Based Testing (PBT) Invariant Catalog

| Invariant | Property | Verification |
| :--- | :--- | :--- |
| **Crash-Free Hostile Parsing** | Arbitrary byte slices (`0..4096 B`) passed to `.safetensors`, Pickle, ZIP, Dockerfile, and SBOM parsers never panic. | `proptest` (`pbt_invariants.rs`) |
| **Policy Monotonicity** | Adding findings or tightening budgets never relaxes `Fail → Warn` or `Warn → Pass`. | `proptest` (`pbt_invariants.rs`) |
| **Idempotence** | Evaluating the same findings + config twice yields identical `ScanReport` (decision, counts, rule order). | `proptest` (`pbt_invariants.rs`) |
| **Safetensors Overlap Detection** | Any two tensor intervals with non-empty intersection always emit `MODEL-002`. | `proptest` (`pbt_invariants.rs`) |
| **SARIF Structural Soundness** | Serialized SARIF 2.1.0 JSON always validates `version == "2.1.0"`, non-empty `runs[0].tool.driver.name`, and exact 1:1 result count with `findings`. | `proptest` (`pbt_invariants.rs`) |
| **Differential Oracle Equivalence** | 100% agreement on `decision` and triggered rule IDs between Rust CLI and independent Python baseline on 30+ corpus cases. | `benchmarks/test_differential.py` |

---

## 6. Adversarial Complexity & OOM Threat Model

| Attack Vector | Worst-Case Mitigation |
| :--- | :--- |
| **Safetensors Header Bomb** (`header_len = u64::MAX`) | Checked immediately against `max_safetensors_header_bytes` (default `64 MiB`) and actual `file_len - 8` before allocating a single byte. |
| **Safetensors Overlapping Offsets** ($O(N^2)$ pairwise naive check) | Sort intervals by `(start, end)` and sweep linearly: **$O(N \log N)$ time, $O(N)$ memory**. |
| **ZIP Bomb / Zip Slip** | Reads Central Directory / Local Headers only; rejects `Deflate`/unknown compression when inspecting pickle streams safely without inflating untrusted compressed streams; rejects `..`, absolute paths, encrypted entries, and `entries > max_zip_entries` (`1024`). |
| **Pickle Deserialization RCE** | Pure static bytecode scanner over `u8` slices — zero `eval`, zero `import`, zero Python interpreter execution. Hard cap `max_pickle_bytes` (`16 MiB`). |
| **Pathological Dockerfile Continuations** | Single-pass linear scanner with `max_dockerfile_bytes` (`2 MiB`) ceiling. |
| **ReDoS on Secret Patterns** | Rust `regex` crate guarantees linear-time NFA/DFA matching ($O(n)$ in input length, zero catastrophic backtracking). |
| **Unknown Config Field Injection** | `#[serde(deny_unknown_fields)]` on every YAML config struct. |

---

## 7. Quantitative Performance & Correctness Budgets

| Metric | Target Budget | Measurement Method |
| :--- | :---: | :--- |
| **`--smoke-test` Wall Time** | `< 1.0 s` | Release binary wall clock in isolated temp dir |
| **Medium Scan `p95` Latency** (500-pkg SBOM + Dockerfile + 512 KB model) | `< 25 ms` | Isolated fresh subprocess / Criterion ($K \ge 10, N \ge 30$) |
| **Peak RSS (Medium Scan)** | `< 25 MB` | `/usr/bin/time -f %M` isolated subprocess |
| **Critical CVE / RCE Recall** | **100.0%** | Differential corpus (`benchmarks/test_differential.py`) |
| **Rust vs. Python Differential Agreement** | **100.0%** | Exact `decision` + rule-ID set equality |
| **Unsafe Rust Code** | **0 lines** | `#![deny(unsafe_code)]` enforced by `rustc` |

---

- **Safetensors Header Cap:** `max_safetensors_header_bytes = 8 MiB` (aligned with `< 25 MB` Peak RSS target).
- **SBOM Size Cap:** `max_sbom_bytes = 16 MiB` enforced before JSON parsing.
- **Blind Formal Spec Critic Trace (2026-12-26):** Hardened `dockerfile.rs` (anchored minimal/distroless prefixes, digest-safe `:nonroot`, strict `USER` UID check, stage-alias exemption, `python -m pip install`), `sbom.rs` (max severity across ratings, SPDX compound license tokenization, `max_sbom_bytes`), and `model_artifact.rs` (shape×dtype byte check, interior-gap cover check, memo-table `STACK_GLOBAL` resolution, expanded dangerous callable list, `8 MiB` header ceiling).

## 8. 4-Layer Configuration Hierarchy

Merged in strict struct mode (`#[serde(deny_unknown_fields)]`):
1. `configs/base.yaml` — safe production defaults
2. `configs/where/<profile>.yaml` — `cpu_local`, `ci`, `docker`
3. `configs/experiments/<overlay>.yaml` — `strict_prod`, `ml_only`, `warn_only`
4. `--override dotted.key=value` — validated CLI overrides
