# Empirical Benchmarks & Differential Evaluation: `artifact-gate`

**Author:** Kaloyan Dimitrov (ILLC, University of Amsterdam)  
**Version:** `0.1.0`  
**Raw Archives:** [benchmarks/results.json](benchmarks/results.json), [benchmarks/hw_manifest.json](benchmarks/hw_manifest.json)

---

## 1. Methodology

All latencies and peak RSS figures were measured in **isolated fresh subprocesses** via `benchmarks/compare_engines.py` with $K = 10$ warmup runs discarded and $N = 30$ timed samples per arm. Non-parametric comparisons report 95% bootstrap CIs (`2,000` resamples, `seed=42`), Mann–Whitney U two-sided $p$-values, and Cliff's $\delta$. Memory was recorded with `/usr/bin/time -f %M` (`ru_maxrss`).

---

## 2. Rust vs. Python Reference Oracle (Isolated Subprocess Latency & Peak RSS)

| Workload | Rust `p50` | Rust `p95` `[95% CI]` | Rust RSS | Python `p95` `[95% CI]` | Python RSS | Speedup (`p95`) | RSS Reduction | Cliff's `δ` (`p`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Small** (`20` pkg, `0` CVE, `64 KiB` model) | `1.818 ms` | **`1.945 ms`** `[1.901, 2.208]` | **`4.92 MB`** | `30.949 ms` `[28.048, 32.358]` | `14.34 MB` | **15.91×** | **2.91×** | `-1.0` (`2.87e-11`) |
| **Medium** (`500` pkg, `50` CVE, `512 KiB` model) | `3.021 ms` | **`3.238 ms`** `[3.103, 3.346]` | **`5.91 MB`** | `30.197 ms` `[27.880, 31.628]` | `15.43 MB` | **9.33×** | **2.61×** | `-1.0` (`2.87e-11`) |
| **Large** (`2,000` pkg, `250` CVE, `4 MiB` model) | `6.938 ms` | **`8.507 ms`** `[7.636, 8.623]` | **`10.14 MB`** | `34.591 ms` `[31.823, 37.209]` | `20.23 MB` | **4.07×** | **2.00×** | `-1.0` (`2.87e-11`) |

*Note:* Both Rust and Python subprocess timings include full process startup, CLI parsing, disk reads, and JSON output; Rust also merges the 4-layer YAML config and computes the BLAKE3 hash of the model artifact.

---

## 3. Component Ablation (Medium Workload, Rust Release)

| Configuration | `p50` | `p95` `[95% CI]` | Peak RSS |
| :--- | :---: | :---: | :---: |
| **`full_scan`** (Dockerfile + 500-pkg SBOM + 512 KiB `.safetensors`) | `2.930 ms` | **`3.152 ms`** `[3.053, 3.195]` | `6.02 MB` |
| **`dockerfile_only`** | `1.684 ms` | `1.866 ms` `[1.808, 1.927]` | `4.82 MB` |
| **`sbom_only`** | `2.123 ms` | `2.347 ms` `[2.205, 2.485]` | `5.36 MB` |
| **`model_only`** (includes BLAKE3 hashing) | `1.543 ms` | `1.706 ms` `[1.666, 1.731]` | `4.39 MB` |

---

## 4. `SPEC.md` Budget Compliance

| Budget Target | Measured Result | Status |
| :--- | :---: | :---: |
| `--smoke-test` wall time `< 1.0 s` | `0.87 ms` | **PASS** |
| Medium Scan `p95` latency `< 25 ms` | `3.238 ms` | **PASS** |
| Medium Scan Peak RSS `< 25 MB` | `5.91 MB` | **PASS** |
| Rust vs. Python Differential Agreement (`100%`) | `37 / 37` cases (`26` pytest cases, `0` mismatches) | **PASS** |
| Z3 Anti-Vacuity Policy Theorems (`4 / 4`) | `4 / 4 VERIFIED_SOUND` | **PASS** |
| `unsafe` Rust Code (`0` lines) | Enforced via `#![deny(unsafe_code)]` | **PASS** |
