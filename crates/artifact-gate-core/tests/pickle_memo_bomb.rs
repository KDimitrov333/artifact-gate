use artifact_gate_core::config::ModelConfig;
use artifact_gate_core::model_artifact::scan_pickle_opcodes;
use std::process::Command;

const PAYLOAD_BYTES: usize = 256 * 1024;
const MEMO_REPEATS: usize = 1024;
// 256 KiB * 1024 clones = 256 MiB live heap on baseline; bounded fix stays well under 32 MiB.
const MAX_ALLOWED_HWM_DELTA_BYTES: u64 = 32 * 1024 * 1024;

fn model_cfg() -> ModelConfig {
    ModelConfig {
        max_safetensors_header_bytes: 8 * 1024 * 1024,
        strict_safetensors_trailing: true,
        max_zip_entries: 1024,
        max_pickle_bytes: 16 * 1024 * 1024,
    }
}

fn read_vm_hwm_bytes() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .expect("VmHWM value")
                .parse()
                .expect("parse VmHWM");
            return kb * 1024;
        }
    }
    panic!("VmHWM not found in /proc/self/status");
}

fn build_binunicode_memo_bomb() -> Vec<u8> {
    let mut pkl = Vec::with_capacity(7 + PAYLOAD_BYTES + MEMO_REPEATS + 1);
    pkl.extend_from_slice(&[0x80, 0x04, 0x58]);
    pkl.extend_from_slice(&(PAYLOAD_BYTES as u32).to_le_bytes());
    pkl.resize(pkl.len() + PAYLOAD_BYTES, b'A');
    pkl.resize(pkl.len() + MEMO_REPEATS, 0x94); // MEMOIZE x 1024
    pkl.push(b'.');
    pkl
}

fn build_binunicode_binput_bomb() -> Vec<u8> {
    let mut pkl = Vec::with_capacity(7 + PAYLOAD_BYTES + MEMO_REPEATS * 5 + 1);
    pkl.extend_from_slice(&[0x80, 0x04, 0x58]);
    pkl.extend_from_slice(&(PAYLOAD_BYTES as u32).to_le_bytes());
    pkl.resize(pkl.len() + PAYLOAD_BYTES, b'A');
    for idx in 0..MEMO_REPEATS as u32 {
        pkl.push(b'r'); // LONG_BINPUT
        pkl.extend_from_slice(&idx.to_le_bytes());
    }
    pkl.push(b'.');
    pkl
}

fn build_newline_str_memo_bomb(opcode: u8) -> Vec<u8> {
    let mut pkl = Vec::with_capacity(4 + PAYLOAD_BYTES + MEMO_REPEATS + 1);
    pkl.extend_from_slice(&[0x80, 0x04, opcode]);
    pkl.resize(pkl.len() + PAYLOAD_BYTES, b'A');
    pkl.push(b'\n');
    pkl.resize(pkl.len() + MEMO_REPEATS, 0x94); // MEMOIZE x 1024
    pkl.push(b'.');
    pkl
}

fn assert_bounded_hwm(label: &str, pickle: Vec<u8>) {
    let before = read_vm_hwm_bytes();
    let (findings, calls) = scan_pickle_opcodes(&pickle, label, &model_cfg());
    let after = read_vm_hwm_bytes();
    assert!(
        findings.is_empty(),
        "{label} produced unexpected findings: {findings:?}"
    );
    assert!(calls.is_empty());
    let delta = after.saturating_sub(before);
    assert!(
        delta < MAX_ALLOWED_HWM_DELTA_BYTES,
        "{label}: heap amplification detected (VmHWM delta = {} MiB, limit = {} MiB)",
        delta / (1024 * 1024),
        MAX_ALLOWED_HWM_DELTA_BYTES / (1024 * 1024),
    );
}

fn run_isolated(env_case: &str) {
    let exe = std::env::current_exe().expect("current_exe");
    let output = Command::new(exe)
        .arg("--exact")
        .arg("--ignored")
        .arg("isolated_memo_bomb_worker")
        .arg("--test-threads=1")
        .env("ARTIFACT_GATE_MEMO_BOMB_CASE", env_case)
        .output()
        .expect("spawn isolated worker");
    assert!(
        output.status.success(),
        "case {env_case} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
#[ignore = "invoked in isolated subprocess by memo bomb regression tests"]
fn isolated_memo_bomb_worker() {
    let case = std::env::var("ARTIFACT_GATE_MEMO_BOMB_CASE").expect("env case");
    match case.as_str() {
        "binunicode" => assert_bounded_hwm("binunicode_bomb.pkl", build_binunicode_memo_bomb()),
        "binunicode_binput" => {
            assert_bounded_hwm("binunicode_binput_bomb.pkl", build_binunicode_binput_bomb())
        }
        "string_s" => assert_bounded_hwm("string_s_bomb.pkl", build_newline_str_memo_bomb(b'S')),
        "unicode_v" => assert_bounded_hwm("unicode_v_bomb.pkl", build_newline_str_memo_bomb(b'V')),
        other => panic!("unknown case: {other}"),
    }
}

#[test]
fn binunicode_memoize_bomb_stays_memory_bounded() {
    run_isolated("binunicode");
}

#[test]
fn binunicode_long_binput_bomb_stays_memory_bounded() {
    run_isolated("binunicode_binput");
}

#[test]
fn string_s_memoize_bomb_stays_memory_bounded() {
    run_isolated("string_s");
}

#[test]
fn unicode_v_memoize_bomb_stays_memory_bounded() {
    run_isolated("unicode_v");
}
