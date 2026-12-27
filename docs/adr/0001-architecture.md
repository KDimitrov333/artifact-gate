# ADR-0001: Safe Rust Supply-Chain Gate with Zero-Execution Binary & Pickle Inspection

- **Status:** Accepted
- **Date:** 2026-12-26
- **Context:** Greenfield container and ML-artifact CI/CD policy gate (`artifact-gate`)

## Context and Problem Statement

Teams shipping containerized ML and backend services face two distinct classes of supply-chain failures in the same release artifact:

1. **Container & SBOM regressions:** root runtime users, unpinned `:latest` tags, embedded secrets, bloated images, denied licenses, and newly introduced CVEs.
2. **Unsafe ML artifact serialization:** truncated or overlapping `.safetensors` buffers and PyTorch `.pt`/`.pth` pickle archives embedding arbitrary code execution gadgets (`os.system`, `subprocess.Popen`, `eval`).

Existing CI setups stitch together several slow, heavyweight Python/JVM tools, and naive Python validators risk executing untrusted bytecode if they misuse `pickle.load()`.

## Decision Drivers

- **Memory safety without `unsafe`:** Parsing hostile binary headers (`.safetensors`, ZIP, Pickle) demands compile-time bounds safety (`#![deny(unsafe_code)]`).
- **Deterministic linear-time scanning:** Rust's `regex` engine avoids ReDoS, and sorted interval sweeps enforce $O(N \log N)$ overlap checks.
- **Zero-execution guarantee:** Model artifacts must be analyzed strictly as inert byte slices—never invoking Python or loading weights into memory.
- **Minimal CI/CD container footprint:** A single statically linked binary inside `gcr.io/distroless/cc-debian12:nonroot` drops into GitLab CI and GitHub Actions with sub-second cold start and low RSS.
- **Offline reproducibility:** Use a compact, zero-`unsafe`, well-audited dependency set (`serde`, `clap`, `thiserror`, `regex`, `blake3`) plus zero-dependency binary parsers for `.safetensors`, ZIP headers, and Pickle opcodes.

## Options Considered

1. **Python (`uv` + `pydantic` + `pickletools`):** Fast to prototype, but higher cold-start latency and RSS (~40–60 MB), weaker binary parser safety, and risk of drifting into dynamic execution helpers. *(Retained as `benchmarks/python_baseline.py` differential oracle.)*
2. **C++20:** Fast native execution, but manual parsing of untrusted binary formats invites buffer over-reads and integer overflows, requiring extra sanitizer/build complexity (`CMake`, `ASan`/`UBSan`).
3. **Go:** Good CLI ergonomics and GC simplicity, but lacks Rust's exhaustive enums, strict zero-`unsafe` lints, and `proptest`/Criterion ecosystem parity.
4. **Safe Rust (`artifact-gate-core` + `artifact-gate-cli`) — Selected:** Compile-time memory/type safety, zero-`unsafe` enforcement, exact byte-slice bounds checks (`get()`, `checked_add()`), linear-time `regex`, small distroless image, and clean `proptest` + Criterion + Z3 verification.

## Consequences

- `.safetensors`, PyTorch `STORED` ZIP archives, and Pickle v0–v5 opcode streams are parsed directly in safe Rust (`crates/artifact-gate-core/src/model_artifact.rs`).
- Compressed or encrypted ZIP entries fail closed (`MODEL-006`) rather than risking zip-bomb inflation or blind bypass.
- All policy thresholds and rules are verified with Z3 SMT anti-vacuity checks (`verify-contracts`) and compared against an independent Python reference implementation (`benchmarks/test_differential.py`).
