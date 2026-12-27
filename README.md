# `artifact-gate`

[![CI](https://github.com/KDimitrov333/artifact-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/KDimitrov333/artifact-gate/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust: Safe](https://img.shields.io/badge/rust-%23!%5Bdeny(unsafe__code)%5D-orange.svg)](crates/artifact-gate-core/src/lib.rs)
[![Z3: Verified](https://img.shields.io/badge/contracts-Z3%20QF__LIA-purple.svg)](crates/artifact-gate-core/src/contracts.rs)
[![Container: Distroless](https://img.shields.io/badge/container-distroless%20nonroot-success.svg)](docker/Dockerfile)

**Fast, zero-execution CI/CD supply-chain policy gate for containerized ML and backend services.**

`artifact-gate` validates **Dockerfiles**, **CycloneDX / SPDX SBOMs & CVEs**, and **ML model weights** (`.safetensors` bounds/overlap + static PyTorch `.pt`/Pickle RCE opcode scanning) in a single safe Rust binary (`#![deny(unsafe_code)]`) shipped as a non-root Distroless container. On a 500-component SBOM + Dockerfile + 512 KiB model workload, it runs in **`3.24 ms` `p95`** (`5.91 MB` Peak RSS) — **9.33× faster** and **2.61× lower RAM** than a Python 3.12 reference implementation, with **100% differential agreement** across 37 corpus cases and **4/4 Z3 anti-vacuity policy theorems** verified sound.

Developed by **Kaloyan Dimitrov** (ILLC, University of Amsterdam).  
Architecture spec: [SPEC.md](SPEC.md) | Benchmarks: [BENCHMARKS.md](BENCHMARKS.md) | ADR: [docs/adr/0001-architecture.md](docs/adr/0001-architecture.md)

---

## Architecture

```mermaid
flowchart TD
    CI["GitLab CI / GitHub Actions / CLI"] --> CLI["artifact-gate-cli (clap)\n--smoke-test | --demo | scan | diff | verify-contracts"]
    CFG["4-Layer YAML Config\nbase + where + experiments + --override"] --> CLI
    CLI --> DF["dockerfile.rs\nMulti-Stage AST & DOCKER-001..007"]
    CLI --> SBOM["sbom.rs\nCycloneDX 1.5/1.6, SPDX 2.3 & SBOM-001..006"]
    CLI --> ML["model_artifact.rs\nsafetensors Bounds + Safe ZIP + Pickle v0–v5 Scanner"]
    DF --> POL["policy.rs\nFail-Closed Monotonic Evaluator"]
    SBOM --> POL
    ML --> POL
    POL --> OUT["report.rs\nSARIF 2.1.0 | JSON | Prometheus | Text"]
    POL -.-> Z3["contracts.rs\nZ3 QF_LIA Anti-Vacuity Proofs"]
```

---

## Quickstart (`< 1 s` Verification)

```bash
# Build & run isolated self-test (synthetic secure + insecure fixtures)
cargo run -p artifact-gate-cli --release -- --smoke-test

# Side-by-side demo: legacy root/:latest/CVE/malicious-.pt vs. hardened distroless/.safetensors
cargo run -p artifact-gate-cli --release -- --demo

# Scan real artifacts & emit SARIF 2.1.0 or Prometheus metrics
cargo run -p artifact-gate-cli --release -- --where ci scan \
  --dockerfile fixtures/Dockerfile.insecure \
  --sbom fixtures/sbom_cyclonedx_vuln.json \
  --format sarif

# Diff baseline vs. candidate SBOMs (fails on new CVEs with SBOM-006)
cargo run -p artifact-gate-cli --release -- diff \
  --baseline fixtures/sbom_cyclonedx_clean.json \
  --candidate fixtures/sbom_cyclonedx_vuln.json

# Discharge all 4 formal policy theorems via system Z3
cargo run -p artifact-gate-cli --release -- verify-contracts
```

### Run via Distroless Container

```bash
docker build -f docker/Dockerfile -t artifact-gate:latest .
docker run --rm artifact-gate:latest --smoke-test
docker run --rm artifact-gate:latest --demo
```

Drop-in GitLab CI configuration: [.gitlab-ci.example.yml](.gitlab-ci.example.yml)

---

## Rule Catalog

| Domain | Rules | Key Guarantees |
| :--- | :--- | :--- |
| **Dockerfile** | `DOCKER-001`..`DOCKER-007` | Multi-stage build, non-root `USER` (digest-safe `:nonroot` & UID `0`/`+0`/`00`), pinned tags (with stage-alias exemption), anchored distroless/minimal bases, secret detection in `ENV`/`ARG`, `curl\|sh` & remote `ADD`, `pip install --no-cache-dir` (incl. `python -m pip`). |
| **SBOM & CVEs** | `SBOM-001`..`SBOM-006` | CycloneDX 1.5/1.6 JSON & SPDX 2.3 JSON (`max_sbom_bytes = 16 MiB`), max severity across ratings, Critical/High/Total CVE budgets, SPDX compound license tokenization (`GPL-3.0-only`, `AGPL-3.0+`, `(MIT OR ...)`), missing versions, and baseline-vs-candidate CVE regression diffs. |
| **ML Artifacts** | `MODEL-001`..`MODEL-006` | Zero-execution `.safetensors` header/dtype/`shape × dtype`/overlap/interior-gap verification (`8 MiB` header cap), safe ZIP header reader (rejecting Zip Slip, encrypted entries, and compressed pickle bombs), and static Pickle v0–v5 opcode walker with memo-table `STACK_GLOBAL` resolution. |

---

## Verified Benchmark Highlights

Isolated fresh subprocesses (`K = 10` warmup, `N = 30` samples, `/usr/bin/time -f %M`, full methodology in [BENCHMARKS.md](BENCHMARKS.md)):

| Workload | Rust `p95` | Rust Peak RSS | Python `p95` | Python Peak RSS | Speedup | RSS Reduction |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Small** (`20` pkg, `64 KiB` model) | **`1.945 ms`** | **`4.92 MB`** | `30.949 ms` | `14.34 MB` | **15.91×** | **2.91×** |
| **Medium** (`500` pkg, `50` CVE, `512 KiB`) | **`3.238 ms`** | **`5.91 MB`** | `30.197 ms` | `15.43 MB` | **9.33×** | **2.61×** |
| **Large** (`2,000` pkg, `250` CVE, `4 MiB`) | **`8.507 ms`** | **`10.14 MB`** | `34.591 ms` | `20.23 MB` | **4.07×** | **2.00×** |

---

## Testing & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
PYTHONPATH=. pytest benchmarks/test_differential.py -v
```

- **Unit & `proptest` PBT suite:** 20/20 passing (hostile byte fuzzing, policy monotonicity, idempotence, `.safetensors` overlap soundness, SARIF schema invariants).
- **Differential Oracle:** 26/26 pytest cases (37 corpus artifacts) with **100% exact `decision` + rule-ID equality** between Rust and the independent Python 3.12 baseline.
- **Z3 Formal Contracts:** 4/4 `QF_LIA` theorems discharged with explicit anti-vacuity checks (`SAT(Pre)` ∧ `UNSAT(Pre ∧ ¬Post)`).

---

## Development & Verification

Developed using AI-assisted coding workflows. System architecture, supply-chain security rules (`DOCKER-*`, `SBOM-*`, `MODEL-*`), formal Z3 policy contracts, differential oracle equivalence suite, and empirical benchmarks were designed, audited via blind spec review, and verified directly.

## Citation

```bibtex
@software{dimitrov2026artifactgate,
  author = {Dimitrov, Kaloyan},
  title = {artifact-gate: Safe Rust Supply-Chain Policy Gate for Containers, SBOMs, and ML Artifacts},
  year = {2026},
  institution = {Institute for Logic, Language and Computation, University of Amsterdam},
  url = {https://github.com/KDimitrov333/artifact-gate}
}
```

## License

Licensed under the [MIT License](LICENSE).
