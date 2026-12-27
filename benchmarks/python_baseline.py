"""Independent Python 3.12 reference implementation of artifact-gate (zero pickle execution).

Used as the differential oracle and steel-man baseline in benchmarks/compare_engines.py.
"""

from __future__ import annotations

import json
import re
import struct
import zipfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import Any

SECRET_KEY_RE = re.compile(
    r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?token|github[_-]?token|^token$)"
)
PIPE_SHELL_RE = re.compile(r"(?i)\b(curl|wget)\b[^|;\n]*\|\s*(sh|bash|zsh|ash)\b")
PIP_INSTALL_RE = re.compile(r"(?i)\b(?:python3?\s+-m\s+)?pip3?\s+install\b")

ALLOWED_DTYPES = {
    "BOOL", "U8", "I8", "I16", "U16", "I32", "U32", "I64", "U64",
    "F16", "BF16", "F32", "F64", "F8_E4M3", "F8_E5M2",
}
DTYPE_WIDTH = {
    "BOOL": 1, "U8": 1, "I8": 1, "F8_E4M3": 1, "F8_E5M2": 1,
    "I16": 2, "U16": 2, "F16": 2, "BF16": 2,
    "I32": 4, "U32": 4, "F32": 4,
    "I64": 8, "U64": 8, "F64": 8,
}
DANGEROUS_MODULES = {
    "os", "posix", "nt", "subprocess", "sys", "runpy", "importlib", "socket",
    "shutil", "webbrowser", "ctypes", "marshal", "commands", "codecs",
    "tarfile", "zipfile", "_pickle", "pty", "pipes", "popen2",
}
DANGEROUS_GLOBALS = {
    ("builtins", "eval"), ("builtins", "exec"), ("builtins", "__import__"),
    ("builtins", "compile"), ("builtins", "getattr"),
    ("__builtin__", "eval"), ("__builtin__", "exec"),
    ("__builtin__", "__import__"), ("__builtin__", "getattr"),
    ("operator", "attrgetter"), ("operator", "methodcaller"),
}
SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str


def _parse_sev(raw: str) -> str:
    s = raw.strip().lower()
    if s in ("critical", "crit"):
        return "critical"
    if s in ("high", "error"):
        return "high"
    if s in ("medium", "moderate", "med", "warning", "warn"):
        return "medium"
    return "low"


def _join_continuations(content: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    buf = ""
    start_line = 1
    for idx, raw_line in enumerate(content.splitlines(), start=1):
        trimmed_end = raw_line.rstrip()
        trimmed = trimmed_end.lstrip()
        if not buf:
            if not trimmed or trimmed.startswith("#"):
                continue
            start_line = idx
        elif trimmed.startswith("#"):
            continue
        if trimmed_end.endswith("\\"):
            buf += trimmed_end[:-1].lstrip() + " "
        else:
            buf += trimmed
            out.append((start_line, buf))
            buf = ""
    if buf.strip():
        out.append((start_line, buf))
    return out


def _is_unpinned(image: str) -> bool:
    lower = image.lower()
    if not lower or lower == "scratch" or "@sha256:" in lower:
        return False
    after_slash = lower.rsplit("/", 1)[-1]
    if ":" not in after_slash:
        return True
    tag = after_slash.split(":", 1)[1]
    return not tag or tag == "latest"


def _is_implicit_nonroot(image: str) -> bool:
    lower = image.lower().split("@", 1)[0]
    return lower.startswith("gcr.io/distroless/") and lower.endswith(":nonroot")


def _is_minimal_base(image: str) -> bool:
    lower = image.lower().split("@", 1)[0]
    repo = lower.split(":", 1)[0]
    return (
        repo == "scratch"
        or repo.startswith("gcr.io/distroless/")
        or repo.startswith("cgr.dev/chainguard/")
        or repo == "alpine"
        or repo == "docker.io/library/alpine"
        or (repo.startswith("python") and "alpine" in lower)
    )


def _is_root_user(user: str) -> bool:
    primary = user.split(":", 1)[0].strip()
    if primary.lower() == "root":
        return True
    stripped = primary[1:] if primary.startswith("+") else primary
    return bool(stripped) and all(ch == "0" for ch in stripped)


def _extract_kv(rest: str) -> list[tuple[str, str]]:
    trimmed = rest.strip()
    pairs: list[tuple[str, str]] = []
    if "=" in trimmed:
        for tok in trimmed.split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                pairs.append((k.strip(), v.strip().strip("\"'")))
    else:
        parts = trimmed.split(None, 1)
        if len(parts) == 2:
            pairs.append((parts[0].strip(), parts[1].strip().strip("\"'")))
    return pairs


def scan_dockerfile(content: str) -> list[Finding]:
    lines = _join_continuations(content)
    stages: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line_no, line in lines:
        parts = line.split(None, 1)
        if not parts:
            continue
        op = parts[0].upper()
        rest = parts[1].strip() if len(parts) > 1 else ""
        if op == "FROM":
            if current is not None:
                stages.append(current)
            toks = [t for t in rest.split() if not t.startswith("--")]
            image = toks[0] if toks else ""
            alias = toks[2] if len(toks) >= 3 and toks[1].upper() == "AS" else None
            current = {"image": image, "alias": alias, "user": None, "instructions": []}
        elif current is not None:
            if op == "USER":
                current["user"] = rest
            current["instructions"].append((op, rest, line_no))
    if current is not None:
        stages.append(current)

    findings: list[Finding] = []
    if not stages:
        return [Finding("DOCKER-001", "high")]
    if len(stages) < 2:
        findings.append(Finding("DOCKER-001", "medium"))

    prior_aliases: set[str] = set()
    for st in stages:
        is_alias = st["image"].lower() in prior_aliases
        if not is_alias and _is_unpinned(st["image"]):
            findings.append(Finding("DOCKER-003", "high"))
        for op, rest, _ in st["instructions"]:
            if op in ("ENV", "ARG"):
                for k, v in _extract_kv(rest):
                    if SECRET_KEY_RE.search(k) and v and not v.startswith("$") and v.lower() not in ("changeme", "none"):
                        findings.append(Finding("DOCKER-005", "critical"))
            elif op == "ADD":
                src = rest.split()[0] if rest.split() else ""
                if src.startswith("http://") or src.startswith("https://"):
                    findings.append(Finding("DOCKER-006", "high"))
            elif op == "RUN":
                if PIPE_SHELL_RE.search(rest):
                    findings.append(Finding("DOCKER-006", "high"))
                if PIP_INSTALL_RE.search(rest) and "--no-cache-dir" not in rest:
                    findings.append(Finding("DOCKER-007", "low"))
        if st["alias"]:
            prior_aliases.add(st["alias"].lower())

    final = stages[-1]
    if final["user"] is not None:
        if _is_root_user(final["user"]):
            findings.append(Finding("DOCKER-002", "high"))
    elif not _is_implicit_nonroot(final["image"]):
        findings.append(Finding("DOCKER-002", "high"))
    if not _is_minimal_base(final["image"]):
        findings.append(Finding("DOCKER-004", "medium"))
    return findings


def _license_denied(expr: str, denied: set[str]) -> bool:
    for raw_tok in re.split(r"[\s()]+", expr):
        tok = raw_tok.strip().lower()
        if not tok or tok in ("and", "or", "with"):
            continue
        norm = re.sub(r"(-only|-or-later|\+)$", "", tok)
        if tok in denied or norm in denied:
            return True
    return False


def scan_sbom(raw: str, denied_licenses: list[str] | None = None, max_c: int = 0, max_h: int = 0, max_t: int = 10) -> tuple[list[Finding], dict[str, int]]:
    denied = {d.lower() for d in (denied_licenses or ["GPL-3.0", "AGPL-3.0", "SSPL-1.0"])}
    obj = json.loads(raw)
    findings: list[Finding] = []
    cve_map: dict[str, str] = {}

    if str(obj.get("bomFormat", "")).lower() == "cyclonedx":
        for comp in obj.get("components", []):
            if not str(comp.get("version", "")).strip():
                findings.append(Finding("SBOM-005", "low"))
            for lic in comp.get("licenses", []):
                val = (lic.get("license", {}) or {}).get("id") or (lic.get("license", {}) or {}).get("name") or lic.get("expression") or ""
                if _license_denied(str(val), denied):
                    findings.append(Finding("SBOM-004", "high"))
                    break
        for v in obj.get("vulnerabilities", []):
            vid = str(v.get("id") or v.get("cve") or "").strip()
            if not vid:
                continue
            if "severity" in v and isinstance(v["severity"], str):
                sev = _parse_sev(v["severity"])
            else:
                ratings = v.get("ratings") or []
                sevs = [_parse_sev(str(r["severity"])) for r in ratings if isinstance(r, dict) and isinstance(r.get("severity"), str)]
                sev = max(sevs, key=lambda s: SEV_RANK[s]) if sevs else "low"
            if vid not in cve_map or SEV_RANK[sev] > SEV_RANK[cve_map[vid]]:
                cve_map[vid] = sev
    else:
        for pkg in obj.get("packages", []):
            if not str(pkg.get("versionInfo", "")).strip():
                findings.append(Finding("SBOM-005", "low"))
            for key in ("licenseConcluded", "licenseDeclared"):
                val = str(pkg.get(key, "")).strip()
                if val and val.upper() not in ("NOASSERTION", "NONE") and _license_denied(val, denied):
                    findings.append(Finding("SBOM-004", "high"))
                    break

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for sev in cve_map.values():
        counts[sev] += 1
    if counts["critical"] > max_c:
        findings.append(Finding("SBOM-001", "critical"))
    if counts["high"] > max_h:
        findings.append(Finding("SBOM-002", "high"))
    if sum(counts.values()) > max_t:
        findings.append(Finding("SBOM-003", "medium"))
    return findings, counts


def scan_safetensors(data: bytes) -> list[Finding]:
    if len(data) < 8:
        return [Finding("MODEL-001", "critical")]
    hlen = struct.unpack("<Q", data[:8])[0]
    if hlen == 0 or hlen > 8 * 1024 * 1024 or 8 + hlen > len(data):
        return [Finding("MODEL-001", "critical")]
    try:
        header = json.loads(data[8:8 + hlen].decode("utf-8"))
    except Exception:
        return [Finding("MODEL-001", "critical")]
    if not isinstance(header, dict):
        return [Finding("MODEL-001", "critical")]
    payload_len = len(data) - (8 + hlen)
    findings: list[Finding] = []
    intervals: list[tuple[int, int]] = []
    for name, meta in header.items():
        if name == "__metadata__":
            continue
        if not isinstance(meta, dict):
            findings.append(Finding("MODEL-002", "critical"))
            continue
        dtype = meta.get("dtype", "")
        if dtype not in ALLOWED_DTYPES:
            findings.append(Finding("MODEL-002", "critical"))
        offs = meta.get("data_offsets")
        if not isinstance(offs, list) or len(offs) != 2 or not all(isinstance(x, int) and x >= 0 for x in offs):
            findings.append(Finding("MODEL-002", "critical"))
            continue
        s, e = offs
        if s > e or e > payload_len:
            findings.append(Finding("MODEL-002", "critical"))
            continue
        shape = meta.get("shape")
        if dtype in DTYPE_WIDTH and isinstance(shape, list) and all(isinstance(d, int) and d >= 0 for d in shape):
            exp = DTYPE_WIDTH[dtype]
            for d in shape:
                exp *= d
            if exp != e - s:
                findings.append(Finding("MODEL-002", "critical"))
        intervals.append((s, e))
    intervals.sort()
    prev_end = 0
    has_gap = False
    for idx, (s, e) in enumerate(intervals):
        if idx > 0 and s < prev_end:
            findings.append(Finding("MODEL-002", "critical"))
        elif s > prev_end:
            has_gap = True
        prev_end = max(prev_end, e)
    if prev_end < payload_len or has_gap:
        findings.append(Finding("MODEL-003", "high"))
    return findings


def scan_pickle_static(data: bytes) -> list[Finding]:
    """Static opcode scanner (never calls pickle.loads)."""
    if not data:
        return [Finding("MODEL-005", "high")]
    pos = 0
    str_stack: list[str] = []
    memo: list[str | None] = []
    bad: set[str] = set()
    saw_stop = False
    saw_exec = False

    def check_global(mod: str, name: str) -> None:
        if mod.split(".", 1)[0].lower() in DANGEROUS_MODULES or (mod.lower(), name.lower()) in DANGEROUS_GLOBALS:
            bad.add(f"{mod}.{name}")

    while pos < len(data):
        op = data[pos]
        pos += 1
        if op == 0x80:
            if pos >= len(data) or data[pos] > 5:
                break
            pos += 1
        elif op == 0x95:
            pos += 8
        elif op in (0x8C, 0x43, 0x55):
            if pos >= len(data):
                break
            n = data[pos]
            pos += 1
            if pos + n > len(data):
                break
            str_stack.append(data[pos:pos + n].decode("utf-8", errors="replace"))
            pos += n
        elif op == 0x58:
            if pos + 4 > len(data):
                break
            n = struct.unpack("<I", data[pos:pos + 4])[0]
            pos += 4
            if pos + n > len(data):
                break
            str_stack.append(data[pos:pos + n].decode("utf-8", errors="replace"))
            pos += n
        elif op in (ord("c"), ord("i")):
            nl1 = data.find(b"\n", pos)
            if nl1 == -1:
                break
            mod = data[pos:nl1].decode("utf-8", errors="replace")
            nl2 = data.find(b"\n", nl1 + 1)
            if nl2 == -1:
                break
            name = data[nl1 + 1:nl2].decode("utf-8", errors="replace")
            pos = nl2 + 1
            if op == ord("i"):
                saw_exec = True
            check_global(mod, name)
        elif op == 0x93:
            name = str_stack.pop() if str_stack else ""
            mod = str_stack.pop() if str_stack else ""
            if mod or name:
                check_global(mod, name)
        elif op == 0x94:
            memo.append(str_stack[-1] if str_stack else None)
        elif op == ord("q") and pos < len(data):
            idx = data[pos]
            pos += 1
            while len(memo) <= idx:
                memo.append(None)
            memo[idx] = str_stack[-1] if str_stack else None
        elif op == ord("h") and pos < len(data):
            idx = data[pos]
            pos += 1
            if idx < len(memo) and memo[idx] is not None:
                str_stack.append(memo[idx] or "")
        elif op in (ord("S"), ord("I"), ord("L"), ord("F"), ord("g"), ord("p"), ord("V")):
            nl = data.find(b"\n", pos)
            if nl == -1:
                break
            val = data[pos:nl].decode("utf-8", errors="replace")
            if op in (ord("S"), ord("V")):
                str_stack.append(val.strip("\"'"))
            pos = nl + 1
        elif op in (ord("K"), 0x82):
            pos += 1
        elif op in (ord("M"), 0x83):
            pos += 2
        elif op in (ord("J"), ord("j"), ord("r"), 0x84):
            pos += 4
        elif op in (ord("G"),):
            pos += 8
        elif op in (ord("R"), ord("b"), 0x81, 0x92, ord("o")):
            saw_exec = True
        elif op == ord("."):
            saw_stop = True
            break

    findings = [Finding("MODEL-004", "critical") for _ in sorted(bad)]
    if not saw_stop and not bad:
        findings.append(Finding("MODEL-005", "high"))
    elif saw_exec and not bad:
        findings.append(Finding("MODEL-005", "high"))
    return findings


def scan_bundle(dockerfile_path: Path | None, sbom_path: Path | None, model_path: Path | None) -> tuple[str, set[str]]:
    findings: list[Finding] = []
    cve_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    if dockerfile_path is not None:
        findings.extend(scan_dockerfile(dockerfile_path.read_text(encoding="utf-8")))
    if sbom_path is not None:
        sf, cve_counts = scan_sbom(sbom_path.read_text(encoding="utf-8"))
        findings.extend(sf)
    if model_path is not None:
        raw = model_path.read_bytes()
        if model_path.name.lower().endswith(".safetensors"):
            findings.extend(scan_safetensors(raw))
        elif raw.startswith(b"PK\x03\x04"):
            with zipfile.ZipFile(BytesIO(raw), "r") as zf:
                for info in zf.infolist():
                    if info.filename.startswith("/") or ".." in info.filename.split("/"):
                        findings.append(Finding("MODEL-006", "critical"))
                    elif info.filename.lower().endswith(".pkl"):
                        if info.compress_type != 0:
                            findings.append(Finding("MODEL-006", "critical"))
                        else:
                            findings.extend(scan_pickle_static(zf.read(info.filename)))
        else:
            findings.extend(scan_pickle_static(raw))

    breaches_budget = cve_counts["critical"] > 0 or cve_counts["high"] > 0 or sum(cve_counts.values()) > 10
    breaches_fail = any(SEV_RANK[f.severity] >= SEV_RANK["high"] for f in findings)
    if breaches_fail or breaches_budget:
        decision = "fail"
    elif findings:
        decision = "warn"
    else:
        decision = "pass"
    return decision, {f.rule_id for f in findings}
