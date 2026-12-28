use crate::config::DockerfileConfig;
use crate::error::GateError;
use crate::models::{Finding, Severity};
use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone)]
struct Stage {
    image: String,
    alias: Option<String>,
    from_line: usize,
    user: Option<(String, usize)>,
    instructions: Vec<(String, String, usize)>,
}

fn secret_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?token|github[_-]?token|^token$)")
            .expect("valid static secret regex")
    })
}

fn pipe_shell_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(curl|wget)\b[^|;\n]*\|\s*(?:(?:/usr)?/bin/)?(?:env\s+)?(?:(?:/usr)?/bin/)?(sh|bash|zsh|ash)\b")
            .expect("valid static pipe shell regex")
    })
}

fn shell_sep_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"&&|\|\||;").expect("valid static shell separator regex"))
}

fn pip_install_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:python3?\s+-m\s+)?pip3?\s+install\b")
            .expect("valid static pip install regex")
    })
}

/// Parse a Dockerfile (handling backslash line continuations) and evaluate DOCKER-001..DOCKER-007.
pub fn scan_dockerfile(
    content: &str,
    artifact_name: &str,
    cfg: &DockerfileConfig,
) -> Result<Vec<Finding>, GateError> {
    let byte_len = content.len() as u64;
    if byte_len > cfg.max_dockerfile_bytes {
        return Err(GateError::SizeLimit {
            context: "dockerfile",
            actual: byte_len,
            limit: cfg.max_dockerfile_bytes,
        });
    }

    let logical_lines = join_continuations(content);
    let stages = parse_stages(&logical_lines);
    let mut findings = Vec::new();

    if stages.is_empty() {
        findings.push(Finding {
            rule_id: "DOCKER-001".to_string(),
            category: "dockerfile".to_string(),
            severity: Severity::High,
            message: "Dockerfile contains no valid FROM instruction".to_string(),
            artifact: artifact_name.to_string(),
            line: Some(1),
        });
        return Ok(findings);
    }

    if cfg.require_multistage && stages.len() < 2 {
        findings.push(Finding {
            rule_id: "DOCKER-001".to_string(),
            category: "dockerfile".to_string(),
            severity: Severity::Medium,
            message: format!(
                "Single-stage build detected ({} FROM stage); multi-stage build required",
                stages.len()
            ),
            artifact: artifact_name.to_string(),
            line: Some(stages[0].from_line),
        });
    }

    let mut prior_aliases = std::collections::BTreeSet::new();
    for stage in &stages {
        let is_internal_alias = prior_aliases.contains(&stage.image.to_ascii_lowercase());
        if cfg.forbid_latest && !is_internal_alias && is_unpinned_image(&stage.image) {
            findings.push(Finding {
                rule_id: "DOCKER-003".to_string(),
                category: "dockerfile".to_string(),
                severity: Severity::High,
                message: format!(
                    "Unpinned or :latest base image '{}'; pin an explicit tag or @sha256 digest",
                    stage.image
                ),
                artifact: artifact_name.to_string(),
                line: Some(stage.from_line),
            });
        }

        for (op, rest, line) in &stage.instructions {
            match op.as_str() {
                "ENV" | "ARG" => {
                    for (k, v) in extract_kv_pairs(rest) {
                        if secret_key_re().is_match(&k) && !is_placeholder_value(&v) {
                            findings.push(Finding {
                                rule_id: "DOCKER-005".to_string(),
                                category: "dockerfile".to_string(),
                                severity: Severity::Critical,
                                message: format!(
                                    "Potential hardcoded secret assigned in {op} key '{k}'"
                                ),
                                artifact: artifact_name.to_string(),
                                line: Some(*line),
                            });
                        }
                    }
                }
                "ADD" => {
                    let operands: Vec<&str> = rest
                        .split_whitespace()
                        .skip_while(|tok| tok.starts_with("--"))
                        .collect();
                    if operands.len() >= 2 {
                        for src in &operands[..operands.len() - 1] {
                            if is_remote_url(src) {
                                findings.push(Finding {
                                    rule_id: "DOCKER-006".to_string(),
                                    category: "dockerfile".to_string(),
                                    severity: Severity::High,
                                    message: format!(
                                        "Remote URL in ADD instruction ('{src}'); prefer verified checksum downloads"
                                    ),
                                    artifact: artifact_name.to_string(),
                                    line: Some(*line),
                                });
                            }
                        }
                    }
                }
                "RUN" => {
                    if pipe_shell_re().is_match(rest) {
                        findings.push(Finding {
                            rule_id: "DOCKER-006".to_string(),
                            category: "dockerfile".to_string(),
                            severity: Severity::High,
                            message: "Unsafe remote script piped directly to a shell in RUN"
                                .to_string(),
                            artifact: artifact_name.to_string(),
                            line: Some(*line),
                        });
                    }
                    let has_uncached_pip = shell_sep_re().split(rest).any(|seg| {
                        pip_install_re().is_match(seg) && !seg.contains("--no-cache-dir")
                    });
                    if has_uncached_pip {
                        findings.push(Finding {
                            rule_id: "DOCKER-007".to_string(),
                            category: "dockerfile".to_string(),
                            severity: Severity::Low,
                            message: "pip install missing --no-cache-dir (inflates image size)"
                                .to_string(),
                            artifact: artifact_name.to_string(),
                            line: Some(*line),
                        });
                    }
                }
                _ => {}
            }
        }
        if let Some(alias) = &stage.alias {
            prior_aliases.insert(alias.to_ascii_lowercase());
        }
    }

    if let Some(final_stage) = stages.last() {
        let implicit_nonroot = is_implicit_nonroot(&final_stage.image);
        if cfg.require_non_root {
            match &final_stage.user {
                Some((u, line)) if is_root_user(u) => {
                    findings.push(Finding {
                        rule_id: "DOCKER-002".to_string(),
                        category: "dockerfile".to_string(),
                        severity: Severity::High,
                        message: format!("Final stage explicitly sets root USER '{u}'"),
                        artifact: artifact_name.to_string(),
                        line: Some(*line),
                    });
                }
                None if !implicit_nonroot => {
                    findings.push(Finding {
                        rule_id: "DOCKER-002".to_string(),
                        category: "dockerfile".to_string(),
                        severity: Severity::High,
                        message: "Final stage missing non-root USER instruction".to_string(),
                        artifact: artifact_name.to_string(),
                        line: Some(final_stage.from_line),
                    });
                }
                _ => {}
            }
        }

        if cfg.require_distroless && !is_minimal_base(&final_stage.image) {
            findings.push(Finding {
                rule_id: "DOCKER-004".to_string(),
                category: "dockerfile".to_string(),
                severity: Severity::Medium,
                message: format!(
                    "Final stage base '{}' is not a distroless or minimal runtime image",
                    final_stage.image
                ),
                artifact: artifact_name.to_string(),
                line: Some(final_stage.from_line),
            });
        }
    }

    Ok(findings)
}

fn join_continuations(content: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start_line = 1usize;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed_end = raw_line.trim_end();
        let trimmed = trimmed_end.trim_start();
        if buf.is_empty() {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            start_line = line_no;
        } else if trimmed.starts_with('#') {
            continue;
        }

        if let Some(without_slash) = trimmed_end.strip_suffix('\\') {
            buf.push_str(without_slash.trim_start());
            buf.push(' ');
        } else {
            buf.push_str(trimmed);
            out.push((start_line, std::mem::take(&mut buf)));
        }
    }

    if !buf.trim().is_empty() {
        out.push((start_line, buf));
    }

    out
}

fn parse_stages(lines: &[(usize, String)]) -> Vec<Stage> {
    let mut stages = Vec::new();
    let mut current: Option<Stage> = None;

    for (line_no, line) in lines {
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(op_raw) = parts.next() else {
            continue;
        };
        let op = op_raw.to_ascii_uppercase();
        let rest = parts.next().unwrap_or("").trim().to_string();

        if op == "FROM" {
            if let Some(st) = current.take() {
                stages.push(st);
            }
            let (image, alias) = parse_from_image_and_alias(&rest);
            current = Some(Stage {
                image,
                alias,
                from_line: *line_no,
                user: None,
                instructions: Vec::new(),
            });
        } else if let Some(st) = current.as_mut() {
            if op == "USER" {
                st.user = Some((rest.clone(), *line_no));
            }
            st.instructions.push((op, rest, *line_no));
        }
    }

    if let Some(st) = current {
        stages.push(st);
    }

    stages
}

fn parse_from_image_and_alias(rest: &str) -> (String, Option<String>) {
    let tokens: Vec<&str> = rest
        .split_whitespace()
        .filter(|tok| !tok.starts_with("--"))
        .collect();
    let image = tokens.first().copied().unwrap_or("").to_string();
    let alias = if tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("AS") {
        Some(tokens[2].to_string())
    } else {
        None
    };
    (image, alias)
}

fn is_unpinned_image(image: &str) -> bool {
    let lower = image.to_ascii_lowercase();
    if lower.is_empty() || lower == "scratch" || lower.contains("@sha256:") {
        return false;
    }
    // Check tag after the last '/' so registry port colons don't confuse tag detection
    let after_slash = lower.rsplit('/').next().unwrap_or(&lower);
    match after_slash.split_once(':') {
        None => true,
        Some((_, tag)) => tag.is_empty() || tag == "latest",
    }
}

fn is_implicit_nonroot(image: &str) -> bool {
    let lower = image.to_ascii_lowercase();
    let without_digest = lower.split('@').next().unwrap_or(&lower);
    without_digest.starts_with("gcr.io/distroless/") && without_digest.ends_with(":nonroot")
}

fn is_remote_url(src: &str) -> bool {
    src.get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        || src
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
}

fn is_minimal_base(image: &str) -> bool {
    let lower = image.to_ascii_lowercase();
    let without_digest = lower.split('@').next().unwrap_or(&lower);
    let repo = without_digest.split(':').next().unwrap_or(without_digest);
    // Allow official distroless, scratch, Chainguard, or official alpine image prefixes only
    repo == "scratch"
        || repo.starts_with("gcr.io/distroless/")
        || repo.starts_with("cgr.dev/chainguard/")
        || repo == "alpine"
        || repo == "docker.io/library/alpine"
        || ((repo == "python" || repo == "docker.io/library/python")
            && without_digest.contains("alpine"))
}

fn is_root_user(user: &str) -> bool {
    let primary = user.split(':').next().unwrap_or("").trim();
    if primary.eq_ignore_ascii_case("root") {
        return true;
    }
    let stripped = primary.strip_prefix('+').unwrap_or(primary);
    !stripped.is_empty() && stripped.bytes().all(|b| b == b'0')
}

fn extract_kv_pairs(rest: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let trimmed = rest.trim();
    if trimmed
        .split_whitespace()
        .next()
        .is_some_and(|tok| tok.contains('='))
    {
        for tok in trimmed.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                pairs.push((
                    k.trim().to_string(),
                    v.trim().trim_matches(|c| c == '"' || c == '\'').to_string(),
                ));
            }
        }
    } else if let Some((k, v)) = trimmed.split_once(char::is_whitespace) {
        pairs.push((
            k.trim().to_string(),
            v.trim().trim_matches(|c| c == '"' || c == '\'').to_string(),
        ));
    }
    pairs
}

fn is_placeholder_value(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.is_empty()
        || trimmed.starts_with('$')
        || trimmed.eq_ignore_ascii_case("changeme")
        || trimmed.eq_ignore_ascii_case("none")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_cfg() -> DockerfileConfig {
        DockerfileConfig {
            require_multistage: true,
            require_non_root: true,
            forbid_latest: true,
            require_distroless: true,
            max_dockerfile_bytes: 2 * 1024 * 1024,
        }
    }

    #[test]
    fn clean_distroless_multistage_passes_all_rules() {
        let df = "\
FROM rust:1.85-bookworm AS builder\n\
WORKDIR /app\n\
COPY . .\n\
RUN cargo build --release\n\
FROM gcr.io/distroless/cc-debian12:nonroot\n\
COPY --from=builder /app/target/release/svc /svc\n\
USER nonroot:nonroot\n\
ENTRYPOINT [\"/svc\"]\n";
        let findings = scan_dockerfile(df, "Dockerfile", &default_cfg()).expect("scan ok");
        assert!(
            findings.is_empty(),
            "expected no findings, got {findings:?}"
        );
    }

    #[test]
    fn insecure_dockerfile_triggers_all_expected_rules() {
        let df = "\
FROM python:latest\n\
ENV API_KEY=super-secret-value\n\
ADD https://example.com/x.sh /tmp/x.sh\n\
RUN curl -fsSL https://example.com/install.sh | bash\n\
RUN pip install torch\n";
        let findings = scan_dockerfile(df, "Dockerfile", &default_cfg()).expect("scan ok");
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        for expected in [
            "DOCKER-001",
            "DOCKER-002",
            "DOCKER-003",
            "DOCKER-004",
            "DOCKER-005",
            "DOCKER-006",
            "DOCKER-007",
        ] {
            assert!(ids.contains(&expected), "missing {expected} in {ids:?}");
        }
    }

    #[test]
    fn line_continuations_and_registry_ports_parsed_correctly() {
        let df = "\
FROM localhost:5000/org/base:1.2.3 AS build\n\
RUN pip install \\\n\
    --no-cache-dir \\\n\
    numpy\n\
FROM gcr.io/distroless/python3-debian12:nonroot\n";
        let findings = scan_dockerfile(df, "Dockerfile", &default_cfg()).expect("scan ok");
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn add_remote_detects_flags_multiple_sources_and_uppercase_scheme() {
        let flagged_cases = [
            "FROM alpine:3.20 AS b\nADD --chown=nonroot:nonroot https://example.com/a.tar.gz /tmp/\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nADD --chmod=755 --link local.txt https://example.com/b.sh /tmp/\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nADD HTTPS://example.com/c.sh /tmp/\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nADD HTTP://example.com/d.sh /tmp/\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
        ];
        for df in flagged_cases {
            let findings = scan_dockerfile(df, "Dockerfile", &default_cfg()).expect("scan ok");
            assert!(
                findings.iter().any(|f| f.rule_id == "DOCKER-006"),
                "expected DOCKER-006 for:\n{df}\ngot: {findings:?}"
            );
        }

        let clean_cases = [
            "FROM alpine:3.20 AS b\nADD --chown=nonroot:nonroot local.txt /tmp/\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nADD local.txt /tmp/https://not-a-source\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
        ];
        for df in clean_cases {
            let findings = scan_dockerfile(df, "Dockerfile", &default_cfg()).expect("scan ok");
            assert!(
                findings.is_empty(),
                "expected no findings for:\n{df}\ngot: {findings:?}"
            );
        }
    }

    #[test]
    fn pipe_shell_detects_absolute_paths_and_env_prefix() {
        let flagged_cases = [
            "FROM alpine:3.20 AS b\nRUN curl -fsSL https://example.com/i.sh | /bin/sh\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nRUN curl -fsSL https://example.com/i.sh | /usr/bin/bash\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nRUN wget -qO- https://example.com/i.sh | /usr/bin/env bash\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nRUN wget -qO- https://example.com/i.sh | env zsh\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nRUN curl -fsSL https://example.com/i.sh | /bin/env ash\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
        ];
        for df in flagged_cases {
            let findings = scan_dockerfile(df, "Dockerfile", &default_cfg()).expect("scan ok");
            assert!(
                findings.iter().any(|f| f.rule_id == "DOCKER-006"),
                "expected DOCKER-006 for:\n{df}\ngot: {findings:?}"
            );
        }

        let clean_df = "\
FROM alpine:3.20 AS b\n\
RUN curl -fsSL https://example.com/data.bin | sha256sum\n\
FROM gcr.io/distroless/cc-debian12:nonroot\n";
        let findings = scan_dockerfile(clean_df, "Dockerfile", &default_cfg()).expect("scan ok");
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn chained_pip_install_checks_each_segment_independently() {
        let flagged_cases = [
            "FROM python:3.12-slim AS b\nRUN pip install --no-cache-dir a && pip install b\nFROM gcr.io/distroless/python3-debian12:nonroot\n",
            "FROM python:3.12-slim AS b\nRUN pip install --no-cache-dir a || pip install b\nFROM gcr.io/distroless/python3-debian12:nonroot\n",
            "FROM python:3.12-slim AS b\nRUN pip install --no-cache-dir a; python3 -m pip install b\nFROM gcr.io/distroless/python3-debian12:nonroot\n",
            "FROM python:3.12-slim AS b\nRUN pip install a && pip install b\nFROM gcr.io/distroless/python3-debian12:nonroot\n",
        ];
        for df in flagged_cases {
            let findings = scan_dockerfile(df, "Dockerfile", &default_cfg()).expect("scan ok");
            let count = findings
                .iter()
                .filter(|f| f.rule_id == "DOCKER-007")
                .count();
            assert_eq!(
                count, 1,
                "expected exactly 1 DOCKER-007 for:\n{df}\ngot: {findings:?}"
            );
        }

        let clean_cases = [
            "FROM python:3.12-slim AS b\nRUN pip install --no-cache-dir a && pip install --no-cache-dir b\nFROM gcr.io/distroless/python3-debian12:nonroot\n",
            "FROM python:3.12-slim AS b\nRUN pip install \\\n    --no-cache-dir \\\n    numpy\nFROM gcr.io/distroless/python3-debian12:nonroot\n",
        ];
        for df in clean_cases {
            let findings = scan_dockerfile(df, "Dockerfile", &default_cfg()).expect("scan ok");
            assert!(
                findings.is_empty(),
                "expected no findings for:\n{df}\ngot: {findings:?}"
            );
        }
    }

    #[test]
    fn minimal_base_rejects_spoofed_python_registries() {
        let flagged_cases = [
            "FROM alpine:3.20 AS b\nFROM python.evil.io/app:alpine\nUSER 1000\n",
            "FROM alpine:3.20 AS b\nFROM python.evil.io/foo:3.12-alpine\nUSER 1000\n",
            "FROM alpine:3.20 AS b\nFROM python-evil:alpine\nUSER 1000\n",
        ];
        for df in flagged_cases {
            let findings = scan_dockerfile(df, "Dockerfile", &default_cfg()).expect("scan ok");
            assert!(
                findings.iter().any(|f| f.rule_id == "DOCKER-004"),
                "expected DOCKER-004 for:\n{df}\ngot: {findings:?}"
            );
        }

        let clean_cases = [
            "FROM alpine:3.20 AS b\nFROM python:3.12-alpine\nUSER 1000\n",
            "FROM alpine:3.20 AS b\nFROM docker.io/library/python:3.12-alpine3.20\nUSER 1000\n",
            "FROM alpine:3.20 AS b\nFROM python:3.12-alpine@sha256:deadbeef\nUSER 1000\n",
        ];
        for df in clean_cases {
            let findings = scan_dockerfile(df, "Dockerfile", &default_cfg()).expect("scan ok");
            assert!(
                findings.is_empty(),
                "expected no findings for:\n{df}\ngot: {findings:?}"
            );
        }
    }

    #[test]
    fn env_legacy_values_containing_equals_still_trigger_docker_005() {
        let flagged_cases = [
            "FROM alpine:3.20 AS b\nENV API_KEY sk_live_abc==\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nENV DB_PASSWORD postgres://u:p@host/db?sslmode=require\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nENV PASSWORD my=secret\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nENV FOO=bar API_KEY=secret\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nENV API_KEY=\"sk_live_abc==\"\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nARG API_KEY sk_live_abc==\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
        ];
        for df in flagged_cases {
            let findings = scan_dockerfile(df, "Dockerfile", &default_cfg()).expect("scan ok");
            assert!(
                findings.iter().any(|f| f.rule_id == "DOCKER-005"),
                "expected DOCKER-005 for:\n{df}\ngot: {findings:?}"
            );
        }

        let clean_cases = [
            "FROM alpine:3.20 AS b\nENV API_KEY=$SECRET_REF\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nENV API_KEY changeme\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
            "FROM alpine:3.20 AS b\nENV API_KEY $SECRET_REF\nFROM gcr.io/distroless/cc-debian12:nonroot\n",
        ];
        for df in clean_cases {
            let findings = scan_dockerfile(df, "Dockerfile", &default_cfg()).expect("scan ok");
            assert!(
                findings.is_empty(),
                "expected no findings for:\n{df}\ngot: {findings:?}"
            );
        }
    }
}
