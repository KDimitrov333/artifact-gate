"""Statistical Rust vs. Python benchmark suite & component ablation for artifact-gate."""

from __future__ import annotations

import json
import math
import platform
import random
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
RUST_BIN = REPO_ROOT / "target" / "release" / "artifact-gate"
PY_BIN = sys.executable


def _make_cyclonedx(n_comp: int, n_cve: int) -> str:
    comps = [
        {"name": f"pkg-{i}", "version": f"1.{i % 10}.{i % 20}", "licenses": [{"license": {"id": "MIT"}}]}
        for i in range(n_comp)
    ]
    vulns = [
        {"id": f"CVE-2026-{i:05d}", "ratings": [{"severity": ["low", "medium", "high", "critical"][i % 4]}]}
        for i in range(n_cve)
    ]
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": comps, "vulnerabilities": vulns})


def _make_safetensors(n_bytes: int) -> bytes:
    header = json.dumps({"weights": {"dtype": "U8", "shape": [n_bytes], "data_offsets": [0, n_bytes]}}).encode("utf-8")
    return struct.pack("<Q", len(header)) + header + (b"\x00" * n_bytes)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * pct
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def _bootstrap_ci(vals: list[float], stat_fn: Any, n_boot: int = 2000, seed: int = 42) -> list[float]:
    rng = random.Random(seed)
    n = len(vals)
    boots = sorted(stat_fn([vals[rng.randrange(n)] for _ in range(n)]) for _ in range(n_boot))
    return [round(_percentile(boots, 0.025), 3), round(_percentile(boots, 0.975), 3)]


def _mann_whitney_cliffs(xs: list[float], ys: list[float]) -> tuple[float, float]:
    """Return (approx_p_value_two_sided, cliffs_delta) comparing xs vs ys."""
    nx, ny = len(xs), len(ys)
    greater = 0
    less = 0
    ties = 0
    for x in xs:
        for y in ys:
            if x > y:
                greater += 1
            elif x < y:
                less += 1
            else:
                ties += 1
    delta = (greater - less) / (nx * ny)
    u = greater + 0.5 * ties
    mu = nx * ny / 2.0
    sigma = math.sqrt(nx * ny * (nx + ny + 1) / 12.0)
    z = (u - mu) / sigma if sigma > 0 else 0.0
    p = math.erfc(abs(z) / math.sqrt(2.0))
    return p, round(delta, 4)


def _summarize(vals: list[float]) -> dict[str, Any]:
    s = sorted(vals)
    return {
        "n": len(s),
        "mean_ms": round(statistics.fmean(s), 3),
        "std_ms": round(statistics.stdev(s), 3) if len(s) > 1 else 0.0,
        "p50_ms": round(_percentile(s, 0.50), 3),
        "p90_ms": round(_percentile(s, 0.90), 3),
        "p95_ms": round(_percentile(s, 0.95), 3),
        "p99_ms": round(_percentile(s, 0.99), 3),
        "p95_ci95_ms": _bootstrap_ci(s, lambda vs: _percentile(sorted(vs), 0.95)),
    }


def _time_subproc(cmd: list[str], warmup: int = 10, samples: int = 30) -> tuple[list[float], float]:
    for _ in range(warmup):
        subprocess.run(cmd, capture_output=True, check=False)
    times: list[float] = []
    for _ in range(samples):
        t0 = time.perf_counter_ns()
        subprocess.run(cmd, capture_output=True, check=False)
        t1 = time.perf_counter_ns()
        times.append((t1 - t0) / 1_000_000.0)
    # Isolated Peak RSS via /usr/bin/time -f %M (KB -> MB)
    rss_proc = subprocess.run(
        ["/usr/bin/time", "-f", "%M", *cmd],
        capture_output=True,
        text=True,
        check=False,
    )
    rss_mb = 0.0
    for line in reversed(rss_proc.stderr.strip().splitlines()):
        if line.strip().isdigit():
            rss_mb = round(int(line.strip()) / 1024.0, 2)
            break
    return times, rss_mb


def main() -> None:
    df_text = "FROM python:3.12-slim AS builder\nRUN pip install --no-cache-dir numpy\nFROM gcr.io/distroless/python3-debian12:nonroot\nUSER nonroot:nonroot\n"
    configs = REPO_ROOT / "configs"
    py_script = (
        "import sys; sys.path.insert(0, r'" + str(REPO_ROOT) + "'); "
        "from pathlib import Path; from benchmarks.python_baseline import scan_bundle; "
        "scan_bundle(Path(sys.argv[1]) if sys.argv[1] != '-' else None, "
        "Path(sys.argv[2]) if sys.argv[2] != '-' else None, "
        "Path(sys.argv[3]) if sys.argv[3] != '-' else None)"
    )

    workloads = [
        ("small", 20, 0, 64 * 1024),
        ("medium", 500, 50, 512 * 1024),
        ("large", 2000, 250, 4 * 1024 * 1024),
    ]

    results: dict[str, Any] = {
        "schema_version": "1.0",
        "tool": "artifact-gate",
        "version": "0.1.0",
        "warmup_k": 10,
        "samples_n": 30,
        "workloads": {},
        "ablations": [],
    }

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        df_path = tdir / "Dockerfile"
        df_path.write_text(df_text, encoding="utf-8")

        for name, n_comp, n_cve, n_bytes in workloads:
            sbom_path = tdir / f"sbom_{name}.json"
            model_path = tdir / f"model_{name}.safetensors"
            sbom_path.write_text(_make_cyclonedx(n_comp, n_cve), encoding="utf-8")
            model_path.write_bytes(_make_safetensors(n_bytes))

            rust_cmd = [
                str(RUST_BIN), "--config-dir", str(configs),
                "scan", "--dockerfile", str(df_path), "--sbom", str(sbom_path),
                "--model", str(model_path), "--format", "json",
            ]
            py_cmd = [PY_BIN, "-c", py_script, str(df_path), str(sbom_path), str(model_path)]

            r_times, r_rss = _time_subproc(rust_cmd)
            p_times, p_rss = _time_subproc(py_cmd)
            r_stats = _summarize(r_times)
            p_stats = _summarize(p_times)
            p_val, delta = _mann_whitney_cliffs(r_times, p_times)
            speedup = round(p_stats["p95_ms"] / r_stats["p95_ms"], 2) if r_stats["p95_ms"] > 0 else 0.0
            rss_ratio = round(p_rss / r_rss, 2) if r_rss > 0 else 0.0

            results["workloads"][name] = {
                "components": n_comp,
                "cves": n_cve,
                "model_bytes": n_bytes,
                "rust": {**r_stats, "peak_rss_mb": r_rss},
                "python": {**p_stats, "peak_rss_mb": p_rss},
                "speedup_p95": speedup,
                "rss_reduction_x": rss_ratio,
                "mann_whitney_p": p_val,
                "cliffs_delta": delta,
            }

            if name == "medium":
                # Component ablation on medium workload (Rust)
                for label, args in [
                    ("full_scan", ["--dockerfile", str(df_path), "--sbom", str(sbom_path), "--model", str(model_path)]),
                    ("dockerfile_only", ["--dockerfile", str(df_path)]),
                    ("sbom_only", ["--sbom", str(sbom_path)]),
                    ("model_only", ["--model", str(model_path)]),
                ]:
                    acmd = [str(RUST_BIN), "--config-dir", str(configs), "scan", *args, "--format", "json"]
                    atimes, arss = _time_subproc(acmd)
                    results["ablations"].append({"component": label, **_summarize(atimes), "peak_rss_mb": arss})

    out_path = REPO_ROOT / "benchmarks" / "results.json"
    out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    manifest = {
        "os": platform.platform(),
        "machine": platform.machine(),
        "python": sys.version.split()[0],
        "rustc": subprocess.check_output(["rustc", "--version"], text=True).strip(),
        "cpu_count": subprocess.check_output(["nproc"], text=True).strip(),
    }
    (REPO_ROOT / "benchmarks" / "hw_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
