"""Differential equivalence suite: Rust artifact-gate vs. independent Python oracle."""

from __future__ import annotations

import json
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path

import pytest

from benchmarks.python_baseline import scan_bundle

REPO_ROOT = Path(__file__).resolve().parent.parent
RUST_BIN = REPO_ROOT / "target" / "release" / "artifact-gate"


def _make_safetensors(header: dict, payload: bytes) -> bytes:
    h = json.dumps(header).encode("utf-8")
    return struct.pack("<Q", len(h)) + h + payload


def _make_zip(entry: str, content: bytes, compress: int = zipfile.ZIP_STORED) -> bytes:
    from io import BytesIO

    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compress) as zf:
        zf.writestr(entry, content)
    return buf.getvalue()


def _run_rust(df: Path | None, sbom: Path | None, model: Path | None) -> tuple[str, set[str]]:
    cmd = [str(RUST_BIN), "--config-dir", str(REPO_ROOT / "configs"), "scan", "--format", "json"]
    if df is not None:
        cmd.extend(["--dockerfile", str(df)])
    if sbom is not None:
        cmd.extend(["--sbom", str(sbom)])
    if model is not None:
        cmd.extend(["--model", str(model)])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert proc.returncode in (0, 2), f"unexpected exit {proc.returncode}: {proc.stderr}"
    data = json.loads(proc.stdout)
    return data["decision"], set(data["rules_triggered"].keys())


DOCKERFILE_CASES = [
    ("df_clean_distroless", "FROM python:3.12-slim AS b\nRUN pip install --no-cache-dir numpy\nFROM gcr.io/distroless/python3-debian12:nonroot\nUSER nonroot:nonroot\n"),
    ("df_clean_implicit_nonroot", "FROM rust:1.85-bookworm AS b\nRUN cargo build\nFROM gcr.io/distroless/cc-debian12:nonroot\n"),
    ("df_clean_digest_nonroot", "FROM rust:1.85-bookworm AS b\nRUN cargo build\nFROM gcr.io/distroless/cc-debian12:nonroot@sha256:abc123\n"),
    ("df_clean_alias", "FROM alpine:3.20 AS base\nRUN echo ok\nFROM base AS final\nUSER 1000\n"),
    ("df_clean_secret_var_ref", "FROM alpine:3.20 AS b\nFROM alpine:3.20\nENV API_KEY=$SECRET_FROM_VAULT\nUSER 1000\n"),
    ("df_single_stage", "FROM alpine:3.20\nUSER 1000\n"),
    ("df_root_user", "FROM alpine:3.20 AS b\nFROM alpine:3.20\nUSER root\n"),
    ("df_root_uid_zero", "FROM alpine:3.20 AS b\nFROM alpine:3.20\nUSER 0\n"),
    ("df_latest_tag", "FROM python:latest AS b\nFROM alpine:3.20\nUSER 1000\n"),
    ("df_untagged", "FROM python AS b\nFROM alpine:3.20\nUSER 1000\n"),
    ("df_evil_alpine_spoof", "FROM alpine:3.20 AS b\nFROM evil.io/alpine:1.0\nUSER 1000\n"),
    ("df_hardcoded_secret", "FROM alpine:3.20 AS b\nENV PASSWORD=hunter2\nFROM alpine:3.20\nUSER 1000\n"),
    ("df_curl_pipe_sh", "FROM alpine:3.20 AS b\nRUN curl -s https://x.io/i.sh | sh\nFROM alpine:3.20\nUSER 1000\n"),
    ("df_add_remote", "FROM alpine:3.20 AS b\nADD https://x.io/file.tar.gz /tmp/\nFROM alpine:3.20\nUSER 1000\n"),
    ("df_pip_no_cache", "FROM python:3.12-slim AS b\nRUN pip install torch\nFROM gcr.io/distroless/python3-debian12:nonroot\n"),
    ("df_python_m_pip", "FROM python:3.12-slim AS b\nRUN python3 -m pip install numpy\nFROM gcr.io/distroless/python3-debian12:nonroot\n"),
]

SBOM_CASES = [
    ("sbom_cdx_clean", {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"name": "a", "version": "1.0", "licenses": [{"license": {"id": "MIT"}}]}], "vulnerabilities": []}),
    ("sbom_cdx_crit_cve", {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"name": "a", "version": "1.0"}], "vulnerabilities": [{"id": "CVE-1", "ratings": [{"severity": "critical"}]}]}),
    ("sbom_cdx_high_cve", {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"name": "a", "version": "1.0"}], "vulnerabilities": [{"id": "CVE-2", "ratings": [{"severity": "low"}, {"severity": "high"}]}]}),
    ("sbom_cdx_total_cve_budget", {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"name": "a", "version": "1.0"}], "vulnerabilities": [{"id": f"CVE-{i}", "ratings": [{"severity": "low"}]} for i in range(12)]}),
    ("sbom_cdx_denied_gpl_compound", {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"name": "a", "version": "1.0", "licenses": [{"expression": "(MIT OR GPL-3.0-only)"}]}], "vulnerabilities": []}),
    ("sbom_cdx_denied_agpl_plus", {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"name": "a", "version": "1.0", "licenses": [{"license": {"id": "AGPL-3.0+"}}]}], "vulnerabilities": []}),
    ("sbom_cdx_missing_version", {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"name": "a"}], "vulnerabilities": []}),
    ("sbom_spdx_clean", {"spdxVersion": "SPDX-2.3", "packages": [{"name": "torch", "versionInfo": "2.6.0", "licenseConcluded": "BSD-3-Clause"}]}),
    ("sbom_spdx_denied_lic", {"spdxVersion": "SPDX-2.3", "packages": [{"name": "x", "versionInfo": "1.0", "licenseDeclared": "GPL-3.0-or-later"}]}),
]


@pytest.mark.parametrize("name,content", DOCKERFILE_CASES)
def test_dockerfile_differential(name: str, content: str) -> None:
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "Dockerfile"
        p.write_text(content, encoding="utf-8")
        assert _run_rust(p, None, None) == scan_bundle(p, None, None)


@pytest.mark.parametrize("name,payload", SBOM_CASES)
def test_sbom_differential(name: str, payload: dict) -> None:
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "sbom.json"
        p.write_text(json.dumps(payload), encoding="utf-8")
        assert _run_rust(None, p, None) == scan_bundle(None, p, None)


def test_model_differential_corpus() -> None:
    cases = [
        ("ok.safetensors", _make_safetensors({"w": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]}}, b"\x00" * 16)),
        ("overlap.safetensors", _make_safetensors({"a": {"dtype": "U8", "data_offsets": [0, 12]}, "b": {"dtype": "U8", "data_offsets": [8, 16]}}, b"\x00" * 16)),
        ("shape_mismatch.safetensors", _make_safetensors({"w": {"dtype": "F32", "shape": [4, 4], "data_offsets": [0, 16]}}, b"\x00" * 16)),
        ("trailing.safetensors", _make_safetensors({"w": {"dtype": "U8", "data_offsets": [0, 8]}}, b"\x00" * 16)),
        ("gap.safetensors", _make_safetensors({"w": {"dtype": "U8", "data_offsets": [4, 12]}}, b"\x00" * 12)),
        ("corrupt.safetensors", b"\x04\x00"),
        ("evil_global.pkl", b"\x80\x02cos\nsystem\n(S'id'\ntR."),
        ("evil_memo.pkl", b"\x80\x04\x8c\x0asubprocess\x94\x8c\x05Popen\x94h\x00h\x01\x93."),
        ("safe_data.pkl", b"\x80\x04}\x94(\x8c\x01aK\x01\x8c\x01bK\x02u."),
        ("evil.pt", _make_zip("m/data.pkl", b"\x80\x04\x8c\x08builtins\x8c\x04eval\x93.")),
        ("slip.pt", _make_zip("../evil.pkl", b"\x80\x02N.")),
        ("compressed.pt", _make_zip("m/data.pkl", b"\x80\x02N.", compress=zipfile.ZIP_DEFLATED)),
    ]
    with tempfile.TemporaryDirectory() as td:
        for fname, raw in cases:
            p = Path(td) / fname
            p.write_bytes(raw)
            rust_res = _run_rust(None, None, p)
            py_res = scan_bundle(None, None, p)
            assert rust_res == py_res, f"mismatch on {fname}: rust={rust_res} vs py={py_res}"
