use artifact_gate_core::config::{DockerfileConfig, ModelConfig, PolicyConfig, SbomConfig};
use artifact_gate_core::dockerfile::scan_dockerfile;
use artifact_gate_core::model_artifact::{build_synthetic_safetensors, scan_model_bytes};
use artifact_gate_core::models::Severity;
use artifact_gate_core::sbom::{evaluate_sbom, parse_sbom_json_bounded};
use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;

fn synth_cyclonedx(n_components: usize, n_cves: usize) -> String {
    let comps: Vec<String> = (0..n_components)
        .map(|i| {
            format!(
                r#"{{"name":"pkg-{i}","version":"1.2.{m}","licenses":[{{"license":{{"id":"MIT"}}}}]}}"#,
                m = i % 20
            )
        })
        .collect();
    let vulns: Vec<String> = (0..n_cves)
        .map(|i| {
            let sev = match i % 4 {
                0 => "critical",
                1 => "high",
                2 => "medium",
                _ => "low",
            };
            format!(r#"{{"id":"CVE-2026-{i:04}","ratings":[{{"severity":"{sev}"}}]}}"#)
        })
        .collect();
    format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{}],"vulnerabilities":[{}]}}"#,
        comps.join(","),
        vulns.join(",")
    )
}

fn bench_scanners(c: &mut Criterion) {
    let df = "FROM python:3.12-slim AS builder\nRUN pip install --no-cache-dir numpy\nFROM gcr.io/distroless/python3-debian12:nonroot\nUSER nonroot:nonroot\n";
    let df_cfg = DockerfileConfig {
        require_multistage: true,
        require_non_root: true,
        forbid_latest: true,
        require_distroless: true,
        max_dockerfile_bytes: 2 * 1024 * 1024,
    };
    c.bench_function("dockerfile_scan", |b| {
        b.iter(|| scan_dockerfile(black_box(df), "Dockerfile", &df_cfg).unwrap());
    });

    let sbom_raw = synth_cyclonedx(500, 50);
    let sbom_cfg = SbomConfig {
        require_version: true,
        max_sbom_bytes: 16 * 1024 * 1024,
        denied_licenses: vec!["GPL-3.0".into(), "AGPL-3.0".into()],
    };
    let policy_cfg = PolicyConfig {
        warn_only: false,
        fail_on: Severity::High,
        max_critical_cves: 0,
        max_high_cves: 0,
        max_total_cves: 10,
    };
    c.bench_function("sbom_500_components_50_cves", |b| {
        b.iter(|| {
            let parsed =
                parse_sbom_json_bounded(black_box(&sbom_raw), sbom_cfg.max_sbom_bytes).unwrap();
            evaluate_sbom(&parsed, &[], "sbom.json", &sbom_cfg, &policy_cfg)
        });
    });

    let payload = vec![0u8; 512 * 1024];
    let st_buf = build_synthetic_safetensors(
        r#"{"weights":{"dtype":"U8","shape":[524288],"data_offsets":[0,524288]}}"#,
        &payload,
    );
    let model_cfg = ModelConfig {
        max_safetensors_header_bytes: 8 * 1024 * 1024,
        strict_safetensors_trailing: true,
        max_zip_entries: 1024,
        max_pickle_bytes: 16 * 1024 * 1024,
    };
    c.bench_function("safetensors_512kb", |b| {
        b.iter(|| scan_model_bytes(black_box(&st_buf), "model.safetensors", &model_cfg));
    });
}

criterion_group!(benches, bench_scanners);
criterion_main!(benches);
