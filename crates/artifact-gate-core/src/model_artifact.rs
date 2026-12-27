use crate::config::ModelConfig;
use crate::models::{Finding, ModelSummary, Severity};
use serde_json::Value;
use std::collections::BTreeSet;

const ALLOWED_DTYPES: &[&str] = &[
    "BOOL", "U8", "I8", "I16", "U16", "I32", "U32", "I64", "U64", "F16", "BF16", "F32", "F64",
    "F8_E4M3", "F8_E5M2",
];

const DANGEROUS_MODULES: &[&str] = &[
    "os",
    "posix",
    "nt",
    "subprocess",
    "sys",
    "runpy",
    "importlib",
    "socket",
    "shutil",
    "webbrowser",
    "ctypes",
    "marshal",
    "commands",
    "codecs",
    "tarfile",
    "zipfile",
    "_pickle",
    "pty",
    "pipes",
    "popen2",
];

const DANGEROUS_GLOBALS: &[(&str, &str)] = &[
    ("builtins", "eval"),
    ("builtins", "exec"),
    ("builtins", "__import__"),
    ("builtins", "compile"),
    ("builtins", "getattr"),
    ("__builtin__", "eval"),
    ("__builtin__", "exec"),
    ("__builtin__", "__import__"),
    ("__builtin__", "getattr"),
    ("operator", "attrgetter"),
    ("operator", "methodcaller"),
];

fn dtype_byte_width(dtype: &str) -> Option<u64> {
    match dtype {
        "BOOL" | "U8" | "I8" | "F8_E4M3" | "F8_E5M2" => Some(1),
        "I16" | "U16" | "F16" | "BF16" => Some(2),
        "I32" | "U32" | "F32" => Some(4),
        "I64" | "U64" | "F64" => Some(8),
        _ => None,
    }
}

/// Inspect an ML model artifact strictly as inert bytes (zero Python/code execution).
pub fn scan_model_bytes(
    bytes: &[u8],
    artifact_name: &str,
    cfg: &ModelConfig,
) -> (Vec<Finding>, ModelSummary) {
    let hash = blake3::hash(bytes).to_hex().to_string();
    let lower_name = artifact_name.to_ascii_lowercase();

    if lower_name.ends_with(".safetensors") {
        return scan_safetensors(bytes, artifact_name, hash, cfg);
    }

    // PyTorch .pt/.pth archives start with ZIP magic PK\x03\x04 or PK\x05\x06
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return scan_pytorch_zip(bytes, artifact_name, hash, cfg);
    }

    // Raw pickle stream (.pkl / legacy .pt)
    if lower_name.ends_with(".pkl")
        || lower_name.ends_with(".pickle")
        || lower_name.ends_with(".pt")
        || lower_name.ends_with(".pth")
        || lower_name.ends_with(".bin")
    {
        return scan_raw_pickle(bytes, artifact_name, hash, cfg);
    }

    // Unknown extension: treat conservatively as raw pickle check if magic matches protocol 2..=5
    if bytes.len() >= 2 && bytes[0] == 0x80 && (2..=5).contains(&bytes[1]) {
        return scan_raw_pickle(bytes, artifact_name, hash, cfg);
    }

    let summary = ModelSummary {
        artifact: artifact_name.to_string(),
        format: "unknown".to_string(),
        sha256_blake3: hash,
        file_bytes: bytes.len() as u64,
        tensor_count: 0,
        zip_entries: 0,
        dangerous_calls: Vec::new(),
    };
    let findings = vec![Finding {
        rule_id: "MODEL-001".to_string(),
        category: "model".to_string(),
        severity: Severity::Medium,
        message: "Unrecognized model artifact format; prefer verified .safetensors".to_string(),
        artifact: artifact_name.to_string(),
        line: None,
    }];
    (findings, summary)
}

fn scan_safetensors(
    bytes: &[u8],
    artifact_name: &str,
    hash: String,
    cfg: &ModelConfig,
) -> (Vec<Finding>, ModelSummary) {
    let mut findings = Vec::new();
    let mut summary = ModelSummary {
        artifact: artifact_name.to_string(),
        format: "safetensors".to_string(),
        sha256_blake3: hash,
        file_bytes: bytes.len() as u64,
        tensor_count: 0,
        zip_entries: 0,
        dangerous_calls: Vec::new(),
    };

    if bytes.len() < 8 {
        findings.push(model_finding(
            "MODEL-001",
            Severity::Critical,
            "Truncated .safetensors file (< 8-byte header length prefix)",
            artifact_name,
        ));
        return (findings, summary);
    }

    let header_len_bytes: [u8; 8] = [
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ];
    let header_len = u64::from_le_bytes(header_len_bytes);

    if header_len == 0 || header_len > cfg.max_safetensors_header_bytes {
        findings.push(model_finding(
            "MODEL-001",
            Severity::Critical,
            &format!(
                "Invalid .safetensors header length ({header_len} bytes; limit {} bytes)",
                cfg.max_safetensors_header_bytes
            ),
            artifact_name,
        ));
        return (findings, summary);
    }

    let Some(header_end) = 8u64.checked_add(header_len) else {
        findings.push(model_finding(
            "MODEL-001",
            Severity::Critical,
            "Overflow computing .safetensors header end offset",
            artifact_name,
        ));
        return (findings, summary);
    };

    if header_end > bytes.len() as u64 {
        findings.push(model_finding(
            "MODEL-001",
            Severity::Critical,
            &format!(
                "Truncated .safetensors header: declared {header_len} bytes but file is only {} bytes",
                bytes.len()
            ),
            artifact_name,
        ));
        return (findings, summary);
    }

    let header_slice = &bytes[8..header_end as usize];
    let Ok(header_str) = std::str::from_utf8(header_slice) else {
        findings.push(model_finding(
            "MODEL-001",
            Severity::Critical,
            ".safetensors header is not valid UTF-8",
            artifact_name,
        ));
        return (findings, summary);
    };

    let Ok(parsed_json) = serde_json::from_str::<Value>(header_str) else {
        findings.push(model_finding(
            "MODEL-001",
            Severity::Critical,
            ".safetensors header is not valid JSON",
            artifact_name,
        ));
        return (findings, summary);
    };

    let Some(header_obj) = parsed_json.as_object() else {
        findings.push(model_finding(
            "MODEL-001",
            Severity::Critical,
            ".safetensors JSON header must be an object",
            artifact_name,
        ));
        return (findings, summary);
    };

    let payload_len = (bytes.len() as u64).saturating_sub(header_end);
    let mut intervals: Vec<(u64, u64, String)> = Vec::new();

    for (name, meta) in header_obj {
        if name == "__metadata__" {
            continue;
        }
        let Some(mobj) = meta.as_object() else {
            findings.push(model_finding(
                "MODEL-002",
                Severity::Critical,
                &format!("Tensor entry '{name}' metadata must be a JSON object"),
                artifact_name,
            ));
            continue;
        };

        let dtype = mobj.get("dtype").and_then(Value::as_str).unwrap_or("");
        if !ALLOWED_DTYPES.contains(&dtype) {
            findings.push(model_finding(
                "MODEL-002",
                Severity::Critical,
                &format!("Tensor '{name}' uses disallowed or missing dtype '{dtype}'"),
                artifact_name,
            ));
        }

        let Some(offsets) = mobj.get("data_offsets").and_then(Value::as_array) else {
            findings.push(model_finding(
                "MODEL-002",
                Severity::Critical,
                &format!("Tensor '{name}' missing data_offsets array"),
                artifact_name,
            ));
            continue;
        };

        if offsets.len() != 2 {
            findings.push(model_finding(
                "MODEL-002",
                Severity::Critical,
                &format!("Tensor '{name}' data_offsets must have exactly 2 integers"),
                artifact_name,
            ));
            continue;
        }

        let (Some(start), Some(end)) = (offsets[0].as_u64(), offsets[1].as_u64()) else {
            findings.push(model_finding(
                "MODEL-002",
                Severity::Critical,
                &format!("Tensor '{name}' data_offsets must be unsigned integers"),
                artifact_name,
            ));
            continue;
        };

        if start > end || end > payload_len {
            findings.push(model_finding(
                "MODEL-002",
                Severity::Critical,
                &format!(
                    "Tensor '{name}' range [{start}, {end}) out of bounds for payload ({payload_len} bytes)"
                ),
                artifact_name,
            ));
            continue;
        }

        if let (Some(width), Some(shape_arr)) = (
            dtype_byte_width(dtype),
            mobj.get("shape").and_then(Value::as_array),
        ) {
            let mut expected = Some(width);
            for dim in shape_arr {
                if let Some(d) = dim.as_u64() {
                    expected = expected.and_then(|acc| acc.checked_mul(d));
                } else {
                    expected = None;
                    break;
                }
            }
            if let Some(exp_bytes) = expected {
                let actual_bytes = end - start;
                if exp_bytes != actual_bytes {
                    findings.push(model_finding(
                        "MODEL-002",
                        Severity::Critical,
                        &format!(
                            "Tensor '{name}' shape/dtype implies {exp_bytes} bytes but data_offsets spans {actual_bytes} bytes"
                        ),
                        artifact_name,
                    ));
                }
            }
        }

        intervals.push((start, end, name.clone()));
    }

    summary.tensor_count = intervals.len();

    // O(N log N) overlap & gap verification
    intervals.sort_unstable_by_key(|(s, e, _)| (*s, *e));
    let mut prev_end = 0u64;
    let mut has_interior_gap = false;
    for (idx, (start, end, name)) in intervals.iter().enumerate() {
        if idx > 0 && *start < prev_end {
            findings.push(model_finding(
                "MODEL-002",
                Severity::Critical,
                &format!(
                    "Tensor '{name}' byte range [{start}, {end}) overlaps previous tensor ending at {prev_end}"
                ),
                artifact_name,
            ));
        } else if *start > prev_end {
            has_interior_gap = true;
        }
        prev_end = prev_end.max(*end);
    }

    if cfg.strict_safetensors_trailing && (prev_end < payload_len || has_interior_gap) {
        findings.push(model_finding(
            "MODEL-003",
            Severity::High,
            &format!(
                ".safetensors payload contains unreferenced bytes (cover ends at {prev_end} / {payload_len}, gap={has_interior_gap})"
            ),
            artifact_name,
        ));
    }

    (findings, summary)
}

fn scan_raw_pickle(
    bytes: &[u8],
    artifact_name: &str,
    hash: String,
    cfg: &ModelConfig,
) -> (Vec<Finding>, ModelSummary) {
    let (findings, dangerous_calls) = scan_pickle_opcodes(bytes, artifact_name, cfg);
    let summary = ModelSummary {
        artifact: artifact_name.to_string(),
        format: "pickle".to_string(),
        sha256_blake3: hash,
        file_bytes: bytes.len() as u64,
        tensor_count: 0,
        zip_entries: 0,
        dangerous_calls,
    };
    (findings, summary)
}

/// Safe zero-dependency ZIP header scanner tailored to PyTorch `.pt`/`.pth` archives (STORED entries).
/// Fails closed on encrypted entries, compressed entries (anti-zip-bomb), path traversal, or corruption.
fn scan_pytorch_zip(
    bytes: &[u8],
    artifact_name: &str,
    hash: String,
    cfg: &ModelConfig,
) -> (Vec<Finding>, ModelSummary) {
    let mut findings = Vec::new();
    let mut dangerous_calls = BTreeSet::new();
    let mut entry_count = 0usize;
    let mut offset = 0usize;

    while offset + 30 <= bytes.len() {
        let sig = u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]);

        // Reached Central Directory header or End-of-Central-Directory
        if sig == 0x0201_4b50 || sig == 0x0605_4b50 {
            break;
        }
        if sig != 0x0403_4b50 {
            findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                "Corrupt ZIP local file header signature inside model archive",
                artifact_name,
            ));
            break;
        }

        entry_count += 1;
        if entry_count > cfg.max_zip_entries {
            findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                &format!(
                    "ZIP archive exceeds max_zip_entries ({})",
                    cfg.max_zip_entries
                ),
                artifact_name,
            ));
            break;
        }

        let flags = u16::from_le_bytes([bytes[offset + 6], bytes[offset + 7]]);
        let method = u16::from_le_bytes([bytes[offset + 8], bytes[offset + 9]]);
        let comp_size = u32::from_le_bytes([
            bytes[offset + 18],
            bytes[offset + 19],
            bytes[offset + 20],
            bytes[offset + 21],
        ]) as usize;
        let fname_len = u16::from_le_bytes([bytes[offset + 26], bytes[offset + 27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[offset + 28], bytes[offset + 29]]) as usize;

        let Some(name_start) = offset.checked_add(30) else {
            findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                "ZIP offset overflow",
                artifact_name,
            ));
            break;
        };
        let Some(name_end) = name_start.checked_add(fname_len) else {
            findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                "ZIP filename overflow",
                artifact_name,
            ));
            break;
        };
        let Some(data_start) = name_end.checked_add(extra_len) else {
            findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                "ZIP extra field overflow",
                artifact_name,
            ));
            break;
        };
        if data_start > bytes.len() {
            findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                "Truncated ZIP entry header",
                artifact_name,
            ));
            break;
        }

        let entry_name = String::from_utf8_lossy(&bytes[name_start..name_end]);
        if is_path_traversal(&entry_name) {
            findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                &format!("ZIP slip / path traversal entry detected: '{entry_name}'"),
                artifact_name,
            ));
        }

        if (flags & 0x0001) != 0 {
            findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                &format!("Encrypted ZIP entry cannot be inspected: '{entry_name}'"),
                artifact_name,
            ));
        }

        // Data descriptor flag without inline size fails closed to avoid ambiguous framing
        if (flags & 0x0008) != 0 && comp_size == 0 {
            findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                &format!(
                    "ZIP entry '{entry_name}' uses streaming data descriptor with unknown size"
                ),
                artifact_name,
            ));
            break;
        }

        let Some(data_end) = data_start.checked_add(comp_size) else {
            findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                "ZIP payload offset overflow",
                artifact_name,
            ));
            break;
        };
        if data_end > bytes.len() {
            findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                &format!("Truncated ZIP payload for entry '{entry_name}'"),
                artifact_name,
            ));
            break;
        }

        let lower_entry = entry_name.to_ascii_lowercase();
        let is_pickle_entry = lower_entry.ends_with(".pkl")
            || lower_entry.ends_with(".pickle")
            || lower_entry.ends_with("/data.pkl");

        if is_pickle_entry {
            if method != 0 {
                findings.push(model_finding(
                    "MODEL-006",
                    Severity::Critical,
                    &format!(
                        "Compressed pickle entry '{entry_name}' (method {method}) rejected to prevent decompression-bomb bypass"
                    ),
                    artifact_name,
                ));
            } else {
                let (pkl_findings, calls) = scan_pickle_opcodes(
                    &bytes[data_start..data_end],
                    &format!("{artifact_name}:{entry_name}"),
                    cfg,
                );
                findings.extend(pkl_findings);
                for c in calls {
                    dangerous_calls.insert(c);
                }
            }
        }

        offset = data_end;
    }

    let summary = ModelSummary {
        artifact: artifact_name.to_string(),
        format: "pytorch-zip".to_string(),
        sha256_blake3: hash,
        file_bytes: bytes.len() as u64,
        tensor_count: 0,
        zip_entries: entry_count,
        dangerous_calls: dangerous_calls.into_iter().collect(),
    };

    (findings, summary)
}

fn is_path_traversal(name: &str) -> bool {
    name.starts_with('/')
        || name.starts_with('\\')
        || name.split(['/', '\\']).any(|seg| seg == "..")
}

/// Static Python Pickle v0–v5 opcode walker (zero execution).
/// Extracts module/callable references from GLOBAL, INST, and STACK_GLOBAL patterns
/// and flags dangerous imports as well as execution opcodes (REDUCE, BUILD, NEWOBJ, etc.).
pub fn scan_pickle_opcodes(
    bytes: &[u8],
    artifact_name: &str,
    cfg: &ModelConfig,
) -> (Vec<Finding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut dangerous_calls = BTreeSet::new();

    if bytes.is_empty() {
        findings.push(model_finding(
            "MODEL-005",
            Severity::High,
            "Empty pickle stream",
            artifact_name,
        ));
        return (findings, Vec::new());
    }

    if bytes.len() as u64 > cfg.max_pickle_bytes {
        findings.push(model_finding(
            "MODEL-005",
            Severity::High,
            &format!(
                "Pickle stream exceeds max_pickle_bytes ({})",
                cfg.max_pickle_bytes
            ),
            artifact_name,
        ));
        return (findings, Vec::new());
    }

    let mut pos = 0usize;
    let mut str_stack: Vec<String> = Vec::new();
    let mut memo: Vec<Option<String>> = Vec::new();
    let mut saw_stop = false;
    let mut saw_exec_op = false;

    while pos < bytes.len() {
        let op = bytes[pos];
        pos += 1;

        match op {
            // PROTO (0x80): 1-byte protocol version
            0x80 => {
                if pos >= bytes.len() || bytes[pos] > 5 {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Invalid or truncated Pickle PROTO header",
                        artifact_name,
                    ));
                    break;
                }
                pos += 1;
            }
            // FRAME (0x95): 8-byte LE frame size
            0x95 => {
                let Some(next) = pos.checked_add(8) else {
                    break;
                };
                if next > bytes.len() {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Truncated Pickle FRAME",
                        artifact_name,
                    ));
                    break;
                }
                pos = next;
            }
            // SHORT_BINUNICODE (0x8c): 1-byte length + UTF-8
            0x8c => {
                if let Some((s, next)) = read_len_prefixed_str(bytes, pos, 1) {
                    push_bounded(&mut str_stack, s);
                    pos = next;
                } else {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Truncated SHORT_BINUNICODE",
                        artifact_name,
                    ));
                    break;
                }
            }
            // BINUNICODE (0x58): 4-byte LE length + UTF-8
            0x58 => {
                if let Some((s, next)) = read_len_prefixed_str(bytes, pos, 4) {
                    push_bounded(&mut str_stack, s);
                    pos = next;
                } else {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Truncated BINUNICODE",
                        artifact_name,
                    ));
                    break;
                }
            }
            // SHORT_BINBYTES (0x43): 1-byte len
            0x43 | 0x55 => {
                // SHORT_BINBYTES or SHORT_BINSTRING
                if let Some((s, next)) = read_len_prefixed_str(bytes, pos, 1) {
                    push_bounded(&mut str_stack, s);
                    pos = next;
                } else {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Truncated short string/bytes opcode",
                        artifact_name,
                    ));
                    break;
                }
            }
            // BINBYTES (0x42) / BINSTRING (0x54): 4-byte LE len
            0x42 | 0x54 => {
                if let Some((_, next)) = read_len_prefixed_str(bytes, pos, 4) {
                    pos = next;
                } else {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Truncated 4-byte string/bytes opcode",
                        artifact_name,
                    ));
                    break;
                }
            }
            // BINUNICODE8 (0x8d) / BINBYTES8 (0x8e): 8-byte LE len
            0x8d | 0x8e => {
                let Some(len_end) = pos.checked_add(8) else {
                    break;
                };
                if len_end > bytes.len() {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Truncated 8-byte length prefix",
                        artifact_name,
                    ));
                    break;
                }
                let len = u64::from_le_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                    bytes[pos + 4],
                    bytes[pos + 5],
                    bytes[pos + 6],
                    bytes[pos + 7],
                ]);
                let Some(next) = (len_end as u64).checked_add(len) else {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Pickle length overflow",
                        artifact_name,
                    ));
                    break;
                };
                if next > bytes.len() as u64 {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Truncated 8-byte pickle payload",
                        artifact_name,
                    ));
                    break;
                }
                pos = next as usize;
            }
            // GLOBAL (b'c' = 0x63) / INST (b'i' = 0x69): "<module>\n<name>\n"
            b'c' | b'i' => {
                let Some((module, next1)) = read_newline_str(bytes, pos) else {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Truncated Pickle GLOBAL/INST module",
                        artifact_name,
                    ));
                    break;
                };
                let Some((name, next2)) = read_newline_str(bytes, next1) else {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Truncated Pickle GLOBAL/INST name",
                        artifact_name,
                    ));
                    break;
                };
                pos = next2;
                if op == b'i' {
                    saw_exec_op = true;
                }
                check_global(
                    &module,
                    &name,
                    artifact_name,
                    &mut dangerous_calls,
                    &mut findings,
                );
            }
            // STACK_GLOBAL (0x93): pops name, module from string stack
            0x93 => {
                let name = str_stack.pop().unwrap_or_default();
                let module = str_stack.pop().unwrap_or_default();
                if !module.is_empty() || !name.is_empty() {
                    check_global(
                        &module,
                        &name,
                        artifact_name,
                        &mut dangerous_calls,
                        &mut findings,
                    );
                }
            }
            // STRING (b'S') / INT (b'I') / LONG (b'L') / FLOAT (b'F') / GET (b'g') / PUT (b'p')
            b'S' | b'I' | b'L' | b'F' | b'g' | b'p' | b'V' => {
                let Some((val, next)) = read_newline_str(bytes, pos) else {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Truncated newline-terminated pickle arg",
                        artifact_name,
                    ));
                    break;
                };
                if op == b'S' || op == b'V' {
                    push_bounded(
                        &mut str_stack,
                        val.trim_matches(|c| c == '\'' || c == '"').to_string(),
                    );
                }
                pos = next;
            }
            // MEMOIZE (0x94): save top string in memo table
            0x94 => {
                if memo.len() < 1024 {
                    memo.push(str_stack.last().cloned());
                }
            }
            // BINPUT (q): 1-byte memo index
            b'q' => {
                if pos >= bytes.len() {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Truncated BINPUT",
                        artifact_name,
                    ));
                    break;
                }
                let idx = bytes[pos] as usize;
                pos += 1;
                if idx < 1024 {
                    if memo.len() <= idx {
                        memo.resize(idx + 1, None);
                    }
                    memo[idx] = str_stack.last().cloned();
                }
            }
            // BINGET (h): 1-byte memo recall
            b'h' => {
                if pos >= bytes.len() {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Truncated BINGET",
                        artifact_name,
                    ));
                    break;
                }
                let idx = bytes[pos] as usize;
                pos += 1;
                if let Some(Some(s)) = memo.get(idx) {
                    push_bounded(&mut str_stack, s.clone());
                }
            }
            // 1-byte argument opcodes: BININT1(K), EXT1(0x82)
            b'K' | 0x82 => {
                if pos >= bytes.len() {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Truncated 1-byte pickle arg",
                        artifact_name,
                    ));
                    break;
                }
                pos += 1;
            }
            // LONG_BINGET (j): 4-byte memo recall
            b'j' => {
                let Some(next) = pos.checked_add(4) else {
                    break;
                };
                if next > bytes.len() {
                    break;
                }
                let idx = u32::from_le_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]) as usize;
                pos = next;
                if let Some(Some(s)) = memo.get(idx) {
                    push_bounded(&mut str_stack, s.clone());
                }
            }
            // LONG_BINPUT (r): 4-byte memo store
            b'r' => {
                let Some(next) = pos.checked_add(4) else {
                    break;
                };
                if next > bytes.len() {
                    break;
                }
                let idx = u32::from_le_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]) as usize;
                pos = next;
                if idx < 1024 {
                    if memo.len() <= idx {
                        memo.resize(idx + 1, None);
                    }
                    memo[idx] = str_stack.last().cloned();
                }
            }
            // 2-byte argument opcodes: BININT2(M), EXT2(0x83)
            b'M' | 0x83 => {
                let Some(next) = pos.checked_add(2) else {
                    break;
                };
                if next > bytes.len() {
                    break;
                }
                pos = next;
            }
            // 4-byte argument opcodes: BININT(J), EXT4(0x84)
            b'J' | 0x84 => {
                let Some(next) = pos.checked_add(4) else {
                    break;
                };
                if next > bytes.len() {
                    break;
                }
                pos = next;
            }
            // BINFLOAT(G): 8-byte IEEE-754
            b'G' => {
                let Some(next) = pos.checked_add(8) else {
                    break;
                };
                if next > bytes.len() {
                    break;
                }
                pos = next;
            }
            // Execution opcodes: REDUCE(R), BUILD(b), NEWOBJ(0x81), NEWOBJ_EX(0x92), OBJ(o)
            b'R' | b'b' | 0x81 | 0x92 | b'o' => {
                saw_exec_op = true;
            }
            // STOP (b'.')
            b'.' => {
                saw_stop = true;
                break;
            }
            // Common safe 0-arg structural opcodes
            b'N' | b'}' | b'{' | b']' | b'[' | b')' | b'(' | b'0' | b'1' | b'2' | b'a' | b'e'
            | b's' | b't' | b'u' | 0x85 | 0x86 | 0x87 | 0x88 | 0x89 | 0x90 | 0x91 | b'd' | b'l' => {
            }
            _ => {
                // Unknown opcode: record fail-closed risk warning and continue bounded scan
                saw_exec_op = true;
            }
        }
    }

    if !saw_stop && dangerous_calls.is_empty() {
        findings.push(model_finding(
            "MODEL-005",
            Severity::High,
            "Pickle stream missing STOP opcode (truncated or malformed)",
            artifact_name,
        ));
    } else if saw_exec_op && dangerous_calls.is_empty() {
        findings.push(model_finding(
            "MODEL-005",
            Severity::High,
            "Pickle stream contains executable reconstruction opcodes (REDUCE/BUILD/NEWOBJ/OBJ); prefer .safetensors",
            artifact_name,
        ));
    }

    (findings, dangerous_calls.into_iter().collect())
}

fn check_global(
    module: &str,
    name: &str,
    artifact_name: &str,
    dangerous_calls: &mut BTreeSet<String>,
    findings: &mut Vec<Finding>,
) {
    let mod_root = module.split('.').next().unwrap_or(module);
    let is_bad_mod = DANGEROUS_MODULES
        .iter()
        .any(|m| mod_root.eq_ignore_ascii_case(m));
    let is_bad_global = DANGEROUS_GLOBALS
        .iter()
        .any(|(m, n)| module.eq_ignore_ascii_case(m) && name.eq_ignore_ascii_case(n));

    if is_bad_mod || is_bad_global {
        let sym = format!("{module}.{name}");
        if dangerous_calls.insert(sym.clone()) {
            findings.push(model_finding(
                "MODEL-004",
                Severity::Critical,
                &format!("Arbitrary code execution risk: Pickle references '{sym}'"),
                artifact_name,
            ));
        }
    }
}

fn push_bounded(stack: &mut Vec<String>, s: String) {
    if stack.len() >= 128 {
        stack.remove(0);
    }
    stack.push(s);
}

fn read_newline_str(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let slice = bytes.get(start..)?;
    let rel_nl = slice.iter().position(|&b| b == b'\n')?;
    let s = String::from_utf8_lossy(&slice[..rel_nl]).to_string();
    Some((s, start + rel_nl + 1))
}

fn read_len_prefixed_str(bytes: &[u8], start: usize, width: usize) -> Option<(String, usize)> {
    let len_end = start.checked_add(width)?;
    let len_bytes = bytes.get(start..len_end)?;
    let len = match width {
        1 => len_bytes[0] as usize,
        4 => u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize,
        _ => return None,
    };
    let payload_end = len_end.checked_add(len)?;
    let payload = bytes.get(len_end..payload_end)?;
    Some((String::from_utf8_lossy(payload).to_string(), payload_end))
}

fn model_finding(rule_id: &str, severity: Severity, msg: &str, artifact: &str) -> Finding {
    Finding {
        rule_id: rule_id.to_string(),
        category: "model".to_string(),
        severity,
        message: msg.to_string(),
        artifact: artifact.to_string(),
        line: None,
    }
}

/// Helper to build a valid minimal `.safetensors` byte buffer (used by tests & smoke-test).
pub fn build_synthetic_safetensors(header_json: &str, payload: &[u8]) -> Vec<u8> {
    let hbytes = header_json.as_bytes();
    let mut out = Vec::with_capacity(8 + hbytes.len() + payload.len());
    out.extend_from_slice(&(hbytes.len() as u64).to_le_bytes());
    out.extend_from_slice(hbytes);
    out.extend_from_slice(payload);
    out
}

/// Helper to wrap a single `STORED` entry in a valid minimal ZIP archive (used by tests & demo).
pub fn build_synthetic_stored_zip(entry_name: &str, content: &[u8]) -> Vec<u8> {
    let name_bytes = entry_name.as_bytes();
    let size = content.len() as u32;
    let mut out = Vec::new();
    // Local file header
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method = STORED
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&0u32.to_le_bytes()); // crc32 placeholder (not executed)
    out.extend_from_slice(&size.to_le_bytes()); // comp size
    out.extend_from_slice(&size.to_le_bytes()); // uncomp size
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(content);
    let cd_offset = out.len() as u32;
    // Central directory header
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name_bytes);
    let cd_size = (out.len() as u32) - cd_offset;
    // End of central directory
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_cfg() -> ModelConfig {
        ModelConfig {
            max_safetensors_header_bytes: 64 * 1024 * 1024,
            strict_safetensors_trailing: true,
            max_zip_entries: 1024,
            max_pickle_bytes: 16 * 1024 * 1024,
        }
    }

    #[test]
    fn valid_safetensors_passes() {
        let header = r#"{"w":{"dtype":"F32","shape":[2,2],"data_offsets":[0,16]}}"#;
        let payload = vec![0u8; 16];
        let buf = build_synthetic_safetensors(header, &payload);
        let (findings, summary) = scan_model_bytes(&buf, "model.safetensors", &default_cfg());
        assert!(findings.is_empty(), "got {findings:?}");
        assert_eq!(summary.tensor_count, 1);
    }

    #[test]
    fn overlapping_safetensors_triggers_model_002() {
        let header = r#"{"a":{"dtype":"F32","data_offsets":[0,12]},"b":{"dtype":"F32","data_offsets":[8,16]}}"#;
        let buf = build_synthetic_safetensors(header, &[0u8; 16]);
        let (findings, _) = scan_model_bytes(&buf, "overlap.safetensors", &default_cfg());
        assert!(findings.iter().any(|f| f.rule_id == "MODEL-002"));
    }

    #[test]
    fn malicious_pickle_global_and_stack_global_detected() {
        // Protocol 2 GLOBAL os.system + REDUCE + STOP
        let pkl_global = b"\x80\x02cos\nsystem\n(S'id'\ntR.";
        let (f1, s1) = scan_model_bytes(pkl_global, "evil.pkl", &default_cfg());
        assert!(f1.iter().any(|f| f.rule_id == "MODEL-004"));
        assert!(s1.dangerous_calls.contains(&"os.system".to_string()));

        // Protocol 4 STACK_GLOBAL subprocess.Popen + STOP
        let pkl_stack = b"\x80\x04\x8c\x0asubprocess\x8c\x05Popen\x93.";
        let zip = build_synthetic_stored_zip("archive/data.pkl", pkl_stack);
        let (f2, s2) = scan_model_bytes(&zip, "evil.pt", &default_cfg());
        assert!(f2.iter().any(|f| f.rule_id == "MODEL-004"));
        assert!(s2.dangerous_calls.contains(&"subprocess.Popen".to_string()));
    }

    #[test]
    fn zip_slip_entry_rejected() {
        let zip = build_synthetic_stored_zip("../../etc/evil.pkl", b"\x80\x02N.");
        let (findings, _) = scan_model_bytes(&zip, "slip.pt", &default_cfg());
        assert!(findings.iter().any(|f| f.rule_id == "MODEL-006"));
    }
}
