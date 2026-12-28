use crate::config::ModelConfig;
use crate::models::{Finding, ModelSummary, Severity};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX_PICKLE_STACK_STR_BYTES: usize = 4096;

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
            let mut expected = width;
            let mut shape_invalid = false;
            for dim in shape_arr {
                let Some(d) = dim.as_u64() else {
                    findings.push(model_finding(
                        "MODEL-002",
                        Severity::Critical,
                        &format!("Tensor '{name}' shape contains non-unsigned-integer dimension"),
                        artifact_name,
                    ));
                    shape_invalid = true;
                    break;
                };
                let Some(next) = expected.checked_mul(d) else {
                    findings.push(model_finding(
                        "MODEL-002",
                        Severity::Critical,
                        &format!("Tensor '{name}' shape/dtype byte size overflows u64"),
                        artifact_name,
                    ));
                    shape_invalid = true;
                    break;
                };
                expected = next;
            }
            if !shape_invalid {
                let actual_bytes = end - start;
                if expected != actual_bytes {
                    findings.push(model_finding(
                        "MODEL-002",
                        Severity::Critical,
                        &format!(
                            "Tensor '{name}' shape/dtype implies {expected} bytes but data_offsets spans {actual_bytes} bytes"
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
        if idx > 0 && *start < *end && *start < prev_end {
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

struct LfhEntry {
    flags: u16,
    method: u16,
    crc32: u32,
    comp_size: usize,
    uncomp_size: usize,
    name_start: usize,
    name_end: usize,
    data_start: usize,
    data_end: usize,
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let s = bytes.get(offset..end)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let s = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn is_pickle_entry_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".pkl") || lower.ends_with(".pickle") || lower.ends_with("/data.pkl")
}

fn parse_lfh_header(bytes: &[u8], offset: usize) -> Result<LfhEntry, &'static str> {
    if offset.checked_add(30).is_none_or(|end| end > bytes.len()) {
        return Err("Truncated ZIP local file header");
    }
    let sig = read_u32_le(bytes, offset).ok_or("Truncated ZIP local file header signature")?;
    if sig != 0x0403_4b50 {
        return Err("Corrupt ZIP local file header signature inside model archive");
    }
    let flags = read_u16_le(bytes, offset + 6).ok_or("Truncated ZIP header")?;
    let method = read_u16_le(bytes, offset + 8).ok_or("Truncated ZIP header")?;
    let crc32 = read_u32_le(bytes, offset + 14).ok_or("Truncated ZIP header")?;
    let comp_size_u32 = read_u32_le(bytes, offset + 18).ok_or("Truncated ZIP header")?;
    let uncomp_size_u32 = read_u32_le(bytes, offset + 22).ok_or("Truncated ZIP header")?;
    if comp_size_u32 == u32::MAX || uncomp_size_u32 == u32::MAX {
        return Err("ZIP64 local file header not supported");
    }
    let comp_size = comp_size_u32 as usize;
    let uncomp_size = uncomp_size_u32 as usize;
    let fname_len = read_u16_le(bytes, offset + 26).ok_or("Truncated ZIP header")? as usize;
    let extra_len = read_u16_le(bytes, offset + 28).ok_or("Truncated ZIP header")? as usize;

    let name_start = offset.checked_add(30).ok_or("ZIP offset overflow")?;
    let name_end = name_start
        .checked_add(fname_len)
        .ok_or("ZIP filename overflow")?;
    let data_start = name_end
        .checked_add(extra_len)
        .ok_or("ZIP extra field overflow")?;
    if data_start > bytes.len() {
        return Err("Truncated ZIP entry header");
    }
    let data_end = data_start
        .checked_add(comp_size)
        .ok_or("ZIP payload offset overflow")?;

    Ok(LfhEntry {
        flags,
        method,
        crc32,
        comp_size,
        uncomp_size,
        name_start,
        name_end,
        data_start,
        data_end,
    })
}

fn find_eocd(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 22 {
        return None;
    }
    let min_pos = bytes.len().saturating_sub(22 + u16::MAX as usize);
    let max_pos = bytes.len() - 22;
    for pos in (min_pos..=max_pos).rev() {
        if read_u32_le(bytes, pos) == Some(0x0605_4b50) {
            if let Some(comment_len) = read_u16_le(bytes, pos + 20) {
                if pos
                    .checked_add(22)
                    .and_then(|v| v.checked_add(comment_len as usize))
                    == Some(bytes.len())
                {
                    return Some(pos);
                }
            }
        }
    }
    None
}

struct ZipScanCtx<'a> {
    bytes: &'a [u8],
    artifact_name: &'a str,
    cfg: &'a ModelConfig,
    scanned_ranges: BTreeSet<(usize, usize)>,
    dangerous_calls: BTreeSet<String>,
    findings: Vec<Finding>,
}

impl<'a> ZipScanCtx<'a> {
    fn new(bytes: &'a [u8], artifact_name: &'a str, cfg: &'a ModelConfig) -> Self {
        Self {
            bytes,
            artifact_name,
            cfg,
            scanned_ranges: BTreeSet::new(),
            dangerous_calls: BTreeSet::new(),
            findings: Vec::new(),
        }
    }

    fn scan_pickle_slice(
        &mut self,
        data_start: usize,
        data_end: usize,
        method: u16,
        entry_name: &str,
    ) {
        if method != 0 {
            if self.scanned_ranges.insert((data_start, data_end)) {
                self.findings.push(model_finding(
                    "MODEL-006",
                    Severity::Critical,
                    &format!(
                        "Compressed pickle entry '{entry_name}' (method {method}) rejected to prevent decompression-bomb bypass"
                    ),
                    self.artifact_name,
                ));
            }
            return;
        }
        if data_end > self.bytes.len() || data_start > data_end {
            return;
        }
        if self.scanned_ranges.insert((data_start, data_end)) {
            let (pkl_findings, calls) = scan_pickle_opcodes(
                &self.bytes[data_start..data_end],
                &format!("{}:{entry_name}", self.artifact_name),
                self.cfg,
            );
            self.findings.extend(pkl_findings);
            for c in calls {
                self.dangerous_calls.insert(c);
            }
        }
    }
}

/// Safe zero-dependency ZIP header scanner tailored to PyTorch `.pt`/`.pth` archives (STORED entries).
/// Validates both sequential Local File Headers and the End-of-Central-Directory / Central Directory
/// to block LFH/CD offset differentials, unindexed headers, overlaps, and header mismatches.
/// Fails closed on encrypted entries, compressed entries (anti-zip-bomb), path traversal, or corruption.
fn scan_pytorch_zip(
    bytes: &[u8],
    artifact_name: &str,
    hash: String,
    cfg: &ModelConfig,
) -> (Vec<Finding>, ModelSummary) {
    let mut ctx = ZipScanCtx::new(bytes, artifact_name, cfg);
    let mut lfh_by_offset: BTreeMap<usize, LfhEntry> = BTreeMap::new();
    let mut entry_count = 0usize;
    let mut offset = 0usize;
    let mut lfh_aborted = false;

    while offset + 4 <= bytes.len() {
        let Some(sig) = read_u32_le(bytes, offset) else {
            lfh_aborted = true;
            break;
        };

        // Reached Central Directory header or End-of-Central-Directory
        if sig == 0x0201_4b50 || sig == 0x0605_4b50 {
            break;
        }
        if sig != 0x0403_4b50 {
            ctx.findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                "Corrupt ZIP local file header signature inside model archive",
                artifact_name,
            ));
            lfh_aborted = true;
            break;
        }

        let entry = match parse_lfh_header(bytes, offset) {
            Ok(e) => e,
            Err(msg) => {
                ctx.findings.push(model_finding(
                    "MODEL-006",
                    Severity::Critical,
                    msg,
                    artifact_name,
                ));
                lfh_aborted = true;
                break;
            }
        };

        entry_count += 1;
        if entry_count > cfg.max_zip_entries {
            ctx.findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                &format!(
                    "ZIP archive exceeds max_zip_entries ({})",
                    cfg.max_zip_entries
                ),
                artifact_name,
            ));
            lfh_aborted = true;
            break;
        }

        let entry_name = String::from_utf8_lossy(&bytes[entry.name_start..entry.name_end]);
        if is_path_traversal(&entry_name) {
            ctx.findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                &format!("ZIP slip / path traversal entry detected: '{entry_name}'"),
                artifact_name,
            ));
        }

        if (entry.flags & 0x0001) != 0 {
            ctx.findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                &format!("Encrypted ZIP entry cannot be inspected: '{entry_name}'"),
                artifact_name,
            ));
        }

        // Data descriptor flag without inline size fails closed to avoid ambiguous framing
        if (entry.flags & 0x0008) != 0 && entry.comp_size == 0 {
            ctx.findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                &format!(
                    "ZIP entry '{entry_name}' uses streaming data descriptor with unknown size"
                ),
                artifact_name,
            ));
            lfh_aborted = true;
            break;
        }

        if entry.method == 0 && entry.comp_size != entry.uncomp_size {
            ctx.findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                &format!(
                    "STORED ZIP entry '{entry_name}' has mismatched compressed ({}) and uncompressed ({}) sizes",
                    entry.comp_size, entry.uncomp_size
                ),
                artifact_name,
            ));
        }

        if entry.data_end > bytes.len() {
            ctx.findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                &format!("Truncated ZIP payload for entry '{entry_name}'"),
                artifact_name,
            ));
            lfh_aborted = true;
            break;
        }

        if is_pickle_entry_name(&entry_name) {
            ctx.scan_pickle_slice(entry.data_start, entry.data_end, entry.method, &entry_name);
        }

        let next_offset = entry.data_end;
        lfh_by_offset.insert(offset, entry);
        offset = next_offset;
    }

    let lfh_scan_end = offset;
    let mut cd_count = 0usize;

    // Parse End of Central Directory (EOCD) and cross-check every Central Directory entry against LFHs
    if let Some(eocd_pos) = find_eocd(bytes) {
        let disk_num = read_u16_le(bytes, eocd_pos + 4).unwrap_or(u16::MAX);
        let cd_disk = read_u16_le(bytes, eocd_pos + 6).unwrap_or(u16::MAX);
        let entries_on_disk = read_u16_le(bytes, eocd_pos + 8).unwrap_or(u16::MAX);
        let total_entries = read_u16_le(bytes, eocd_pos + 10).unwrap_or(u16::MAX);
        let cd_size_u32 = read_u32_le(bytes, eocd_pos + 12).unwrap_or(u32::MAX);
        let cd_offset_u32 = read_u32_le(bytes, eocd_pos + 16).unwrap_or(u32::MAX);

        if disk_num != 0 || cd_disk != 0 || entries_on_disk != total_entries {
            ctx.findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                "Multi-disk ZIP archive not supported",
                artifact_name,
            ));
        } else if total_entries == u16::MAX || cd_size_u32 == u32::MAX || cd_offset_u32 == u32::MAX
        {
            ctx.findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                "ZIP64 archive not supported for static inspection",
                artifact_name,
            ));
        } else if (total_entries as usize) > cfg.max_zip_entries {
            ctx.findings.push(model_finding(
                "MODEL-006",
                Severity::Critical,
                &format!(
                    "ZIP Central Directory exceeds max_zip_entries ({})",
                    cfg.max_zip_entries
                ),
                artifact_name,
            ));
        } else {
            let cd_offset = cd_offset_u32 as usize;
            let cd_size = cd_size_u32 as usize;
            let cd_end = cd_offset.checked_add(cd_size);

            if let Some(cd_end) = cd_end.filter(|&end| end <= eocd_pos) {
                if cd_end != eocd_pos {
                    ctx.findings.push(model_finding(
                        "MODEL-006",
                        Severity::Critical,
                        "Gap or unexpected bytes between ZIP Central Directory and EOCD",
                        artifact_name,
                    ));
                }
                if !lfh_aborted && lfh_scan_end != cd_offset {
                    ctx.findings.push(model_finding(
                        "MODEL-006",
                        Severity::Critical,
                        &format!(
                            "ZIP Local File Header region ends at offset {lfh_scan_end} but Central Directory starts at {cd_offset}"
                        ),
                        artifact_name,
                    ));
                }

                let mut cd_pos = cd_offset;
                let mut seen_cd_offsets: BTreeSet<usize> = BTreeSet::new();
                let mut matched_lfh_offsets: BTreeSet<usize> = BTreeSet::new();
                let mut cd_aborted = false;

                while cd_pos < cd_end && cd_count < cfg.max_zip_entries {
                    if cd_pos.checked_add(46).is_none_or(|end| end > cd_end) {
                        ctx.findings.push(model_finding(
                            "MODEL-006",
                            Severity::Critical,
                            "Truncated ZIP Central Directory header",
                            artifact_name,
                        ));
                        cd_aborted = true;
                        break;
                    }
                    if read_u32_le(bytes, cd_pos) != Some(0x0201_4b50) {
                        ctx.findings.push(model_finding(
                            "MODEL-006",
                            Severity::Critical,
                            "Corrupt ZIP Central Directory header signature",
                            artifact_name,
                        ));
                        cd_aborted = true;
                        break;
                    }

                    let cd_flags = read_u16_le(bytes, cd_pos + 8).unwrap_or(0);
                    let cd_method = read_u16_le(bytes, cd_pos + 10).unwrap_or(0);
                    let cd_crc32 = read_u32_le(bytes, cd_pos + 16).unwrap_or(0);
                    let cd_comp_u32 = read_u32_le(bytes, cd_pos + 20).unwrap_or(u32::MAX);
                    let cd_uncomp_u32 = read_u32_le(bytes, cd_pos + 24).unwrap_or(u32::MAX);
                    let cd_fname_len = read_u16_le(bytes, cd_pos + 28).unwrap_or(0) as usize;
                    let cd_extra_len = read_u16_le(bytes, cd_pos + 30).unwrap_or(0) as usize;
                    let cd_comment_len = read_u16_le(bytes, cd_pos + 32).unwrap_or(0) as usize;
                    let cd_disk_start = read_u16_le(bytes, cd_pos + 34).unwrap_or(u16::MAX);
                    let cd_lh_offset_u32 = read_u32_le(bytes, cd_pos + 42).unwrap_or(u32::MAX);

                    let Some(name_start) = cd_pos.checked_add(46) else {
                        cd_aborted = true;
                        break;
                    };
                    let Some(name_end) = name_start.checked_add(cd_fname_len) else {
                        cd_aborted = true;
                        break;
                    };
                    let Some(next_cd_pos) = name_end
                        .checked_add(cd_extra_len)
                        .and_then(|v| v.checked_add(cd_comment_len))
                    else {
                        cd_aborted = true;
                        break;
                    };
                    if next_cd_pos > cd_end {
                        ctx.findings.push(model_finding(
                            "MODEL-006",
                            Severity::Critical,
                            "Truncated ZIP Central Directory entry fields",
                            artifact_name,
                        ));
                        cd_aborted = true;
                        break;
                    }

                    cd_count += 1;
                    let cd_name_bytes = &bytes[name_start..name_end];
                    let cd_name = String::from_utf8_lossy(cd_name_bytes);

                    if cd_disk_start != 0 {
                        ctx.findings.push(model_finding(
                            "MODEL-006",
                            Severity::Critical,
                            &format!(
                                "Multi-disk ZIP Central Directory entry not supported: '{cd_name}'"
                            ),
                            artifact_name,
                        ));
                    }
                    if is_path_traversal(&cd_name) {
                        ctx.findings.push(model_finding(
                            "MODEL-006",
                            Severity::Critical,
                            &format!("ZIP slip / path traversal entry detected in CD: '{cd_name}'"),
                            artifact_name,
                        ));
                    }
                    if (cd_flags & 0x0001) != 0 {
                        ctx.findings.push(model_finding(
                            "MODEL-006",
                            Severity::Critical,
                            &format!("Encrypted ZIP entry in CD cannot be inspected: '{cd_name}'"),
                            artifact_name,
                        ));
                    }
                    if cd_comp_u32 == u32::MAX
                        || cd_uncomp_u32 == u32::MAX
                        || cd_lh_offset_u32 == u32::MAX
                    {
                        ctx.findings.push(model_finding(
                            "MODEL-006",
                            Severity::Critical,
                            &format!(
                                "ZIP64 Central Directory entry '{cd_name}' not supported for static inspection"
                            ),
                            artifact_name,
                        ));
                        cd_pos = next_cd_pos;
                        continue;
                    }

                    let cd_comp = cd_comp_u32 as usize;
                    let cd_uncomp = cd_uncomp_u32 as usize;
                    let cd_lh_offset = cd_lh_offset_u32 as usize;

                    if (cd_flags & 0x0008) != 0 && cd_comp == 0 {
                        ctx.findings.push(model_finding(
                            "MODEL-006",
                            Severity::Critical,
                            &format!(
                                "ZIP CD entry '{cd_name}' uses streaming data descriptor with unknown size"
                            ),
                            artifact_name,
                        ));
                    }
                    if cd_method == 0 && cd_comp != cd_uncomp {
                        ctx.findings.push(model_finding(
                            "MODEL-006",
                            Severity::Critical,
                            &format!(
                                "STORED ZIP CD entry '{cd_name}' has mismatched compressed ({cd_comp}) and uncompressed ({cd_uncomp}) sizes"
                            ),
                            artifact_name,
                        ));
                    }
                    if !seen_cd_offsets.insert(cd_lh_offset) {
                        ctx.findings.push(model_finding(
                            "MODEL-006",
                            Severity::Critical,
                            &format!(
                                "Overlapping ZIP Central Directory entries reference offset {cd_lh_offset}"
                            ),
                            artifact_name,
                        ));
                    }

                    if let Some(lfh) = lfh_by_offset.get(&cd_lh_offset) {
                        matched_lfh_offsets.insert(cd_lh_offset);
                        let lfh_name_bytes = &bytes[lfh.name_start..lfh.name_end];
                        if cd_name_bytes != lfh_name_bytes
                            || cd_flags != lfh.flags
                            || cd_method != lfh.method
                            || cd_crc32 != lfh.crc32
                            || cd_comp != lfh.comp_size
                            || cd_uncomp != lfh.uncomp_size
                        {
                            ctx.findings.push(model_finding(
                                "MODEL-006",
                                Severity::Critical,
                                &format!(
                                    "ZIP Central Directory metadata mismatches Local File Header for '{cd_name}' at offset {cd_lh_offset}"
                                ),
                                artifact_name,
                            ));
                        }
                        if is_pickle_entry_name(&cd_name) {
                            ctx.scan_pickle_slice(
                                lfh.data_start,
                                lfh.data_end,
                                cd_method,
                                &cd_name,
                            );
                        }
                    } else {
                        ctx.findings.push(model_finding(
                            "MODEL-006",
                            Severity::Critical,
                            &format!(
                                "ZIP Central Directory entry '{cd_name}' references unindexed/embedded offset {cd_lh_offset}"
                            ),
                            artifact_name,
                        ));
                        // Still parse and scan the referenced LFH so hidden malicious pickles trigger MODEL-004
                        if let Ok(embedded) = parse_lfh_header(bytes, cd_lh_offset) {
                            let embedded_name = String::from_utf8_lossy(
                                &bytes[embedded.name_start..embedded.name_end],
                            );
                            if is_pickle_entry_name(&cd_name)
                                || is_pickle_entry_name(&embedded_name)
                            {
                                let eff_method = if cd_method != 0 {
                                    cd_method
                                } else {
                                    embedded.method
                                };
                                ctx.scan_pickle_slice(
                                    embedded.data_start,
                                    embedded.data_end,
                                    eff_method,
                                    &cd_name,
                                );
                                if let Some(cd_data_end) = embedded.data_start.checked_add(cd_comp)
                                {
                                    if cd_data_end != embedded.data_end {
                                        ctx.scan_pickle_slice(
                                            embedded.data_start,
                                            cd_data_end,
                                            cd_method,
                                            &cd_name,
                                        );
                                    }
                                }
                            }
                        }
                    }

                    cd_pos = next_cd_pos;
                }

                if !cd_aborted && (cd_count != total_entries as usize || cd_pos != cd_end) {
                    ctx.findings.push(model_finding(
                        "MODEL-006",
                        Severity::Critical,
                        &format!(
                            "ZIP Central Directory entry count mismatch (parsed {cd_count}, EOCD declares {total_entries})"
                        ),
                        artifact_name,
                    ));
                }
                if !lfh_aborted && matched_lfh_offsets.len() != lfh_by_offset.len() {
                    ctx.findings.push(model_finding(
                        "MODEL-006",
                        Severity::Critical,
                        &format!(
                            "ZIP archive contains {} unindexed Local File Header(s) absent from Central Directory",
                            lfh_by_offset.len().saturating_sub(matched_lfh_offsets.len())
                        ),
                        artifact_name,
                    ));
                }
            } else {
                ctx.findings.push(model_finding(
                    "MODEL-006",
                    Severity::Critical,
                    "ZIP Central Directory offset/size out of bounds",
                    artifact_name,
                ));
            }
        }
    } else {
        ctx.findings.push(model_finding(
            "MODEL-006",
            Severity::Critical,
            "Missing or corrupt ZIP End of Central Directory (EOCD) record",
            artifact_name,
        ));
    }

    let summary = ModelSummary {
        artifact: artifact_name.to_string(),
        format: "pytorch-zip".to_string(),
        sha256_blake3: hash,
        file_bytes: bytes.len() as u64,
        tensor_count: 0,
        zip_entries: entry_count.max(cd_count),
        dangerous_calls: ctx.dangerous_calls.into_iter().collect(),
    };

    (ctx.findings, summary)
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
                if let Some((maybe_s, next)) =
                    read_len_prefixed_str_bounded(bytes, pos, 4, MAX_PICKLE_STACK_STR_BYTES)
                {
                    if let Some(s) = maybe_s {
                        push_bounded(&mut str_stack, s);
                    }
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
                if let Some((maybe_s, next)) =
                    read_len_prefixed_str_bounded(bytes, pos, 4, MAX_PICKLE_STACK_STR_BYTES)
                {
                    if let Some(s) = maybe_s {
                        push_bounded(&mut str_stack, s);
                    }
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
                let next_usize = next as usize;
                if len <= MAX_PICKLE_STACK_STR_BYTES as u64 {
                    let s = String::from_utf8_lossy(&bytes[len_end..next_usize]).to_string();
                    push_bounded(&mut str_stack, s);
                }
                pos = next_usize;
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
            // STRING (b'S') / INT (b'I') / LONG (b'L') / FLOAT (b'F') / GET (b'g') / PUT (b'p') / UNICODE (b'V')
            b'S' | b'I' | b'L' | b'F' | b'g' | b'p' | b'V' => {
                let capture = op == b'S' || op == b'V';
                let max_capture = if capture {
                    MAX_PICKLE_STACK_STR_BYTES
                } else {
                    0
                };
                let Some((maybe_val, next)) = read_newline_str_bounded(bytes, pos, max_capture)
                else {
                    findings.push(model_finding(
                        "MODEL-005",
                        Severity::High,
                        "Truncated newline-terminated pickle arg",
                        artifact_name,
                    ));
                    break;
                };
                if capture {
                    if let Some(val) = maybe_val {
                        push_bounded(
                            &mut str_stack,
                            val.trim_matches(|c| c == '\'' || c == '"').to_string(),
                        );
                    }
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

fn read_newline_str_bounded(
    bytes: &[u8],
    start: usize,
    max_capture_bytes: usize,
) -> Option<(Option<String>, usize)> {
    let slice = bytes.get(start..)?;
    let rel_nl = slice.iter().position(|&b| b == b'\n')?;
    let captured = if rel_nl <= max_capture_bytes {
        Some(String::from_utf8_lossy(&slice[..rel_nl]).to_string())
    } else {
        None
    };
    Some((captured, start + rel_nl + 1))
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

fn read_len_prefixed_str_bounded(
    bytes: &[u8],
    start: usize,
    width: usize,
    max_capture_bytes: usize,
) -> Option<(Option<String>, usize)> {
    let len_end = start.checked_add(width)?;
    let len_bytes = bytes.get(start..len_end)?;
    let len = match width {
        1 => len_bytes[0] as usize,
        4 => u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize,
        _ => return None,
    };
    let payload_end = len_end.checked_add(len)?;
    let payload = bytes.get(len_end..payload_end)?;
    let captured = if len <= max_capture_bytes {
        Some(String::from_utf8_lossy(payload).to_string())
    } else {
        None
    };
    Some((captured, payload_end))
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

    #[test]
    fn pickle_v4_binunicode8_binbytes8_binstring_binbytes_stack_global_detected() {
        // BINUNICODE8 (0x8d): os.system + STACK_GLOBAL + STOP
        let pkl_u8 = b"\x80\x04\x8d\x02\x00\x00\x00\x00\x00\x00\x00os\x8d\x06\x00\x00\x00\x00\x00\x00\x00system\x93.";
        let (f1, s1) = scan_model_bytes(pkl_u8, "u8.pkl", &default_cfg());
        assert!(
            f1.iter().any(|f| f.rule_id == "MODEL-004"),
            "BINUNICODE8 os.system bypassed MODEL-004: {f1:?}"
        );
        assert!(s1.dangerous_calls.contains(&"os.system".to_string()));

        // BINBYTES8 (0x8e): subprocess.Popen + STACK_GLOBAL + STOP
        let pkl_b8 = b"\x80\x04\x8e\x0a\x00\x00\x00\x00\x00\x00\x00subprocess\x8e\x05\x00\x00\x00\x00\x00\x00\x00Popen\x93.";
        let (f2, s2) = scan_model_bytes(pkl_b8, "b8.pkl", &default_cfg());
        assert!(
            f2.iter().any(|f| f.rule_id == "MODEL-004"),
            "BINBYTES8 subprocess.Popen bypassed MODEL-004: {f2:?}"
        );
        assert!(s2.dangerous_calls.contains(&"subprocess.Popen".to_string()));

        // BINSTRING (0x54): os.system + STACK_GLOBAL + STOP
        let pkl_bs = b"\x80\x02\x54\x02\x00\x00\x00os\x54\x06\x00\x00\x00system\x93.";
        let (f3, s3) = scan_model_bytes(pkl_bs, "bs.pkl", &default_cfg());
        assert!(
            f3.iter().any(|f| f.rule_id == "MODEL-004"),
            "BINSTRING os.system bypassed MODEL-004: {f3:?}"
        );
        assert!(s3.dangerous_calls.contains(&"os.system".to_string()));

        // BINBYTES (0x42): subprocess.Popen + STACK_GLOBAL + STOP
        let pkl_bb = b"\x80\x04\x42\x0a\x00\x00\x00subprocess\x42\x05\x00\x00\x00Popen\x93.";
        let (f4, s4) = scan_model_bytes(pkl_bb, "bb.pkl", &default_cfg());
        assert!(
            f4.iter().any(|f| f.rule_id == "MODEL-004"),
            "BINBYTES subprocess.Popen bypassed MODEL-004: {f4:?}"
        );
        assert!(s4.dangerous_calls.contains(&"subprocess.Popen".to_string()));

        // Oversized (> 4096 bytes) BINBYTES8 payload is skipped without error or push
        let mut pkl_big = vec![0x80, 0x04, 0x8e];
        pkl_big.extend_from_slice(&(4097u64).to_le_bytes());
        pkl_big.resize(pkl_big.len() + 4097, b'A');
        pkl_big.push(b'.');
        let (f5, s5) = scan_model_bytes(&pkl_big, "big.pkl", &default_cfg());
        assert!(
            f5.is_empty(),
            "oversized BINBYTES8 produced findings: {f5:?}"
        );
        assert!(s5.dangerous_calls.is_empty());

        // BINUNICODE (0x58): os.system + STACK_GLOBAL + STOP still detected when <= 4096 bytes
        let pkl_u = b"\x80\x04\x58\x02\x00\x00\x00os\x58\x06\x00\x00\x00system\x93.";
        let (f6, s6) = scan_model_bytes(pkl_u, "u.pkl", &default_cfg());
        assert!(
            f6.iter().any(|f| f.rule_id == "MODEL-004"),
            "BINUNICODE os.system bypassed MODEL-004: {f6:?}"
        );
        assert!(s6.dangerous_calls.contains(&"os.system".to_string()));

        // STRING (S) and UNICODE (V): os.system + STACK_GLOBAL + STOP still detected when <= 4096 bytes
        let pkl_s = b"\x80\x04S'os'\nS'system'\n\x93.";
        let (f7, s7) = scan_model_bytes(pkl_s, "s.pkl", &default_cfg());
        assert!(
            f7.iter().any(|f| f.rule_id == "MODEL-004"),
            "STRING os.system bypassed MODEL-004: {f7:?}"
        );
        assert!(s7.dangerous_calls.contains(&"os.system".to_string()));

        let pkl_v = b"\x80\x04Vos\nVsystem\n\x93.";
        let (f8, s8) = scan_model_bytes(pkl_v, "v.pkl", &default_cfg());
        assert!(
            f8.iter().any(|f| f.rule_id == "MODEL-004"),
            "UNICODE os.system bypassed MODEL-004: {f8:?}"
        );
        assert!(s8.dangerous_calls.contains(&"os.system".to_string()));

        // Oversized (> 4096 bytes) BINUNICODE, STRING, and UNICODE payloads are skipped cleanly
        let mut pkl_big_u = vec![0x80, 0x04, 0x58];
        pkl_big_u.extend_from_slice(&(4097u32).to_le_bytes());
        pkl_big_u.resize(pkl_big_u.len() + 4097, b'A');
        pkl_big_u.push(b'.');
        let (f9, s9) = scan_model_bytes(&pkl_big_u, "big_u.pkl", &default_cfg());
        assert!(
            f9.is_empty(),
            "oversized BINUNICODE produced findings: {f9:?}"
        );
        assert!(s9.dangerous_calls.is_empty());

        for (op, name) in [(b'S', "big_s.pkl"), (b'V', "big_v.pkl")] {
            let mut pkl_big_nl = vec![0x80, 0x04, op];
            pkl_big_nl.resize(pkl_big_nl.len() + 4097, b'A');
            pkl_big_nl.push(b'\n');
            pkl_big_nl.push(b'.');
            let (f, s) = scan_model_bytes(&pkl_big_nl, name, &default_cfg());
            assert!(f.is_empty(), "oversized {name} produced findings: {f:?}");
            assert!(s.dangerous_calls.is_empty());
        }
    }

    #[test]
    fn safetensors_shape_overflow_and_negative_dim_trigger_model_002() {
        // u64 multiplication overflow: 4 * u64::MAX overflows
        let overflow_header =
            r#"{"w":{"dtype":"F32","shape":[18446744073709551615,2],"data_offsets":[0,0]}}"#;
        let buf_overflow = build_synthetic_safetensors(overflow_header, &[]);
        let (f_ov, _) = scan_model_bytes(&buf_overflow, "overflow.safetensors", &default_cfg());
        assert!(
            f_ov.iter().any(|f| f.rule_id == "MODEL-002"),
            "u64 shape overflow bypassed MODEL-002: {f_ov:?}"
        );

        // Negative dimension
        let neg_header = r#"{"w":{"dtype":"F32","shape":[-1,4],"data_offsets":[0,0]}}"#;
        let buf_neg = build_synthetic_safetensors(neg_header, &[]);
        let (f_neg, _) = scan_model_bytes(&buf_neg, "neg.safetensors", &default_cfg());
        assert!(
            f_neg.iter().any(|f| f.rule_id == "MODEL-002"),
            "negative shape dim bypassed MODEL-002: {f_neg:?}"
        );

        // Non-integer (float/string) dimension
        let bad_type_header = r#"{"w":{"dtype":"F32","shape":[2.5],"data_offsets":[0,0]}}"#;
        let buf_bad = build_synthetic_safetensors(bad_type_header, &[]);
        let (f_bad, _) = scan_model_bytes(&buf_bad, "float_dim.safetensors", &default_cfg());
        assert!(
            f_bad.iter().any(|f| f.rule_id == "MODEL-002"),
            "non-u64 shape dim bypassed MODEL-002: {f_bad:?}"
        );
    }

    #[test]
    fn safetensors_zero_length_interior_tensor_does_not_overlap() {
        let header = r#"{"a":{"dtype":"U8","shape":[16],"data_offsets":[0,16]},"empty":{"dtype":"F32","shape":[0],"data_offsets":[8,8]}}"#;
        let buf = build_synthetic_safetensors(header, &[0u8; 16]);
        let (findings, summary) = scan_model_bytes(&buf, "empty_mid.safetensors", &default_cfg());
        assert!(
            findings.is_empty(),
            "zero-length interior tensor falsely flagged: {findings:?}"
        );
        assert_eq!(summary.tensor_count, 2);
    }

    #[test]
    fn zip_lfh_cd_offset_differential_triggers_model_006_or_004() {
        let payload = b"\x80\x04\x8c\x02os\x8c\x06system\x93.";
        let inner_name = b"archive/data.pkl";
        let mut inner_lfh = Vec::new();
        inner_lfh.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        inner_lfh.extend_from_slice(&20u16.to_le_bytes());
        inner_lfh.extend_from_slice(&0u16.to_le_bytes());
        inner_lfh.extend_from_slice(&0u16.to_le_bytes());
        inner_lfh.extend_from_slice(&0u16.to_le_bytes());
        inner_lfh.extend_from_slice(&0u16.to_le_bytes());
        inner_lfh.extend_from_slice(&0u32.to_le_bytes());
        inner_lfh.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        inner_lfh.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        inner_lfh.extend_from_slice(&(inner_name.len() as u16).to_le_bytes());
        inner_lfh.extend_from_slice(&0u16.to_le_bytes());
        inner_lfh.extend_from_slice(inner_name);
        inner_lfh.extend_from_slice(payload);

        let outer_name = b"decoy.bin";
        let mut out = Vec::new();
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(inner_lfh.len() as u32).to_le_bytes());
        out.extend_from_slice(&(inner_lfh.len() as u32).to_le_bytes());
        out.extend_from_slice(&(outer_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(outer_name);
        let embedded_offset = out.len() as u32;
        out.extend_from_slice(&inner_lfh);

        let cd_offset = out.len() as u32;
        out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(inner_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&embedded_offset.to_le_bytes());
        out.extend_from_slice(inner_name);
        let cd_size = (out.len() as u32) - cd_offset;

        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());

        let (findings, _) = scan_model_bytes(&out, "polyglot.pt", &default_cfg());
        assert!(
            findings.iter().any(|f| f.rule_id == "MODEL-006"),
            "LFH/CD offset differential bypassed MODEL-006: {findings:?}"
        );
        assert!(
            findings.iter().any(|f| f.rule_id == "MODEL-004"),
            "embedded malicious pickle bypassed MODEL-004: {findings:?}"
        );
    }

    fn build_stored_zip_from_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut offsets = Vec::with_capacity(entries.len());
        for (name, content) in entries {
            offsets.push(out.len() as u32);
            let name_bytes = name.as_bytes();
            let size = content.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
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
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(content);
        }
        let cd_offset = out.len() as u32;
        for ((name, content), lfh_off) in entries.iter().zip(offsets.iter()) {
            let name_bytes = name.as_bytes();
            let size = content.len() as u32;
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
            out.extend_from_slice(&lfh_off.to_le_bytes());
            out.extend_from_slice(name_bytes);
        }
        let cd_size = (out.len() as u32) - cd_offset;
        let count = entries.len() as u16;
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn valid_multi_entry_and_empty_zip_pass_cd_validation() {
        let multi = build_stored_zip_from_entries(&[
            ("archive/version", b"3\n"),
            ("archive/data/0", &[1u8, 2, 3, 4]),
            ("archive/data.pkl", b"\x80\x04}\x94."),
        ]);
        let (findings, summary) = scan_model_bytes(&multi, "clean.pt", &default_cfg());
        assert!(
            findings.is_empty(),
            "valid multi-entry ZIP failed: {findings:?}"
        );
        assert_eq!(summary.zip_entries, 3);

        let empty = build_stored_zip_from_entries(&[]);
        let (empty_findings, empty_summary) = scan_model_bytes(&empty, "empty.pt", &default_cfg());
        assert!(
            empty_findings.is_empty(),
            "valid empty ZIP failed: {empty_findings:?}"
        );
        assert_eq!(empty_summary.zip_entries, 0);
    }

    #[test]
    fn zip_cd_name_mismatch_triggers_model_006_and_model_004() {
        let evil_pkl = b"\x80\x04\x8c\x02os\x8c\x06system\x93.";
        let lfh_name = b"decoy.bin";
        let cd_name = b"archive/data.pkl";
        let size = evil_pkl.len() as u32;

        let mut out = Vec::new();
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(lfh_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(lfh_name);
        out.extend_from_slice(evil_pkl);

        let cd_offset = out.len() as u32;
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
        out.extend_from_slice(&(cd_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(cd_name);
        let cd_size = (out.len() as u32) - cd_offset;

        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());

        let (findings, _) = scan_model_bytes(&out, "mismatch.pt", &default_cfg());
        assert!(findings.iter().any(|f| f.rule_id == "MODEL-006"));
        assert!(findings.iter().any(|f| f.rule_id == "MODEL-004"));
    }

    #[test]
    fn zip_missing_eocd_and_unindexed_lfh_and_duplicate_cd_trigger_model_006() {
        // Missing EOCD: truncate last 22 bytes
        let mut no_eocd = build_synthetic_stored_zip("archive/data.pkl", b"\x80\x04}\x94.");
        no_eocd.truncate(no_eocd.len() - 22);
        let (f1, _) = scan_model_bytes(&no_eocd, "no_eocd.pt", &default_cfg());
        assert!(f1.iter().any(|f| f.rule_id == "MODEL-006"));

        // Unindexed LFH: two LFHs, only first referenced in CD
        let mut unindexed = Vec::new();
        for (name, data) in [("a.bin", b"ok".as_slice()), ("b.bin", b"hidden".as_slice())] {
            let nb = name.as_bytes();
            let sz = data.len() as u32;
            unindexed.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            unindexed.extend_from_slice(&20u16.to_le_bytes());
            unindexed.extend_from_slice(&0u16.to_le_bytes());
            unindexed.extend_from_slice(&0u16.to_le_bytes());
            unindexed.extend_from_slice(&0u16.to_le_bytes());
            unindexed.extend_from_slice(&0u16.to_le_bytes());
            unindexed.extend_from_slice(&0u32.to_le_bytes());
            unindexed.extend_from_slice(&sz.to_le_bytes());
            unindexed.extend_from_slice(&sz.to_le_bytes());
            unindexed.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            unindexed.extend_from_slice(&0u16.to_le_bytes());
            unindexed.extend_from_slice(nb);
            unindexed.extend_from_slice(data);
        }
        let cd_off = unindexed.len() as u32;
        let nb = b"a.bin";
        let sz = 2u32;
        unindexed.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        unindexed.extend_from_slice(&20u16.to_le_bytes());
        unindexed.extend_from_slice(&20u16.to_le_bytes());
        unindexed.extend_from_slice(&0u16.to_le_bytes());
        unindexed.extend_from_slice(&0u16.to_le_bytes());
        unindexed.extend_from_slice(&0u16.to_le_bytes());
        unindexed.extend_from_slice(&0u16.to_le_bytes());
        unindexed.extend_from_slice(&0u32.to_le_bytes());
        unindexed.extend_from_slice(&sz.to_le_bytes());
        unindexed.extend_from_slice(&sz.to_le_bytes());
        unindexed.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        unindexed.extend_from_slice(&0u16.to_le_bytes());
        unindexed.extend_from_slice(&0u16.to_le_bytes());
        unindexed.extend_from_slice(&0u16.to_le_bytes());
        unindexed.extend_from_slice(&0u16.to_le_bytes());
        unindexed.extend_from_slice(&0u32.to_le_bytes());
        unindexed.extend_from_slice(&0u32.to_le_bytes());
        unindexed.extend_from_slice(nb);
        let cd_sz = (unindexed.len() as u32) - cd_off;
        unindexed.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        unindexed.extend_from_slice(&0u16.to_le_bytes());
        unindexed.extend_from_slice(&0u16.to_le_bytes());
        unindexed.extend_from_slice(&1u16.to_le_bytes());
        unindexed.extend_from_slice(&1u16.to_le_bytes());
        unindexed.extend_from_slice(&cd_sz.to_le_bytes());
        unindexed.extend_from_slice(&cd_off.to_le_bytes());
        unindexed.extend_from_slice(&0u16.to_le_bytes());
        let (f2, _) = scan_model_bytes(&unindexed, "unindexed.pt", &default_cfg());
        assert!(f2.iter().any(|f| f.rule_id == "MODEL-006"));

        // Duplicate CD entries pointing to same offset 0
        let mut dup = Vec::new();
        dup.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        dup.extend_from_slice(&20u16.to_le_bytes());
        dup.extend_from_slice(&0u16.to_le_bytes());
        dup.extend_from_slice(&0u16.to_le_bytes());
        dup.extend_from_slice(&0u16.to_le_bytes());
        dup.extend_from_slice(&0u16.to_le_bytes());
        dup.extend_from_slice(&0u32.to_le_bytes());
        dup.extend_from_slice(&sz.to_le_bytes());
        dup.extend_from_slice(&sz.to_le_bytes());
        dup.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        dup.extend_from_slice(&0u16.to_le_bytes());
        dup.extend_from_slice(nb);
        dup.extend_from_slice(b"ok");
        let dup_cd_off = dup.len() as u32;
        for _ in 0..2 {
            dup.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            dup.extend_from_slice(&20u16.to_le_bytes());
            dup.extend_from_slice(&20u16.to_le_bytes());
            dup.extend_from_slice(&0u16.to_le_bytes());
            dup.extend_from_slice(&0u16.to_le_bytes());
            dup.extend_from_slice(&0u16.to_le_bytes());
            dup.extend_from_slice(&0u16.to_le_bytes());
            dup.extend_from_slice(&0u32.to_le_bytes());
            dup.extend_from_slice(&sz.to_le_bytes());
            dup.extend_from_slice(&sz.to_le_bytes());
            dup.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            dup.extend_from_slice(&0u16.to_le_bytes());
            dup.extend_from_slice(&0u16.to_le_bytes());
            dup.extend_from_slice(&0u16.to_le_bytes());
            dup.extend_from_slice(&0u16.to_le_bytes());
            dup.extend_from_slice(&0u32.to_le_bytes());
            dup.extend_from_slice(&0u32.to_le_bytes());
            dup.extend_from_slice(nb);
        }
        let dup_cd_sz = (dup.len() as u32) - dup_cd_off;
        dup.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        dup.extend_from_slice(&0u16.to_le_bytes());
        dup.extend_from_slice(&0u16.to_le_bytes());
        dup.extend_from_slice(&2u16.to_le_bytes());
        dup.extend_from_slice(&2u16.to_le_bytes());
        dup.extend_from_slice(&dup_cd_sz.to_le_bytes());
        dup.extend_from_slice(&dup_cd_off.to_le_bytes());
        dup.extend_from_slice(&0u16.to_le_bytes());
        let (f3, _) = scan_model_bytes(&dup, "dup.pt", &default_cfg());
        assert!(f3.iter().any(|f| f.rule_id == "MODEL-006"));
    }

    #[test]
    fn zip_cd_size_mismatch_and_lfh_cd_gap_trigger_model_006() {
        let mut bad_size = build_synthetic_stored_zip("archive/data.pkl", b"\x80\x04}\x94.");
        let cd_pos = bad_size
            .windows(4)
            .position(|w| w == 0x0201_4b50u32.to_le_bytes())
            .expect("cd header present");
        // Corrupt CD compressed size
        bad_size[cd_pos + 20] ^= 0x01;
        let (f1, _) = scan_model_bytes(&bad_size, "bad_size.pt", &default_cfg());
        assert!(f1.iter().any(|f| f.rule_id == "MODEL-006"));

        // Gap between LFH end and CD start (valid EOCD points past 4-byte gap)
        let mut with_gap = build_synthetic_stored_zip("a.bin", b"ok");
        let gap_cd_pos = with_gap
            .windows(4)
            .position(|w| w == 0x0201_4b50u32.to_le_bytes())
            .expect("cd header present");
        with_gap.splice(gap_cd_pos..gap_cd_pos, [0xde, 0xad, 0xbe, 0xef]);
        let eocd_pos = with_gap.len() - 22;
        let new_cd_off = (gap_cd_pos + 4) as u32;
        with_gap[eocd_pos + 16..eocd_pos + 20].copy_from_slice(&new_cd_off.to_le_bytes());
        let (f2, _) = scan_model_bytes(&with_gap, "gap.pt", &default_cfg());
        assert!(f2.iter().any(|f| f.rule_id == "MODEL-006"));
    }
}
