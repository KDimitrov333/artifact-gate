use crate::error::GateError;
use crate::models::Severity;
use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub app: AppMeta,
    pub environment: String,
    pub policy: PolicyConfig,
    pub dockerfile: DockerfileConfig,
    pub sbom: SbomConfig,
    pub model: ModelConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppMeta {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub warn_only: bool,
    pub fail_on: Severity,
    pub max_critical_cves: usize,
    pub max_high_cves: usize,
    pub max_total_cves: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerfileConfig {
    pub require_multistage: bool,
    pub require_non_root: bool,
    pub forbid_latest: bool,
    pub require_distroless: bool,
    pub max_dockerfile_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SbomConfig {
    pub require_version: bool,
    pub max_sbom_bytes: u64,
    pub denied_licenses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelConfig {
    pub max_safetensors_header_bytes: u64,
    pub strict_safetensors_trailing: bool,
    pub max_zip_entries: usize,
    pub max_pickle_bytes: u64,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            app: AppMeta {
                name: "artifact-gate".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
            environment: "local".to_string(),
            policy: PolicyConfig {
                warn_only: false,
                fail_on: Severity::High,
                max_critical_cves: 0,
                max_high_cves: 0,
                max_total_cves: 10,
            },
            dockerfile: DockerfileConfig {
                require_multistage: true,
                require_non_root: true,
                forbid_latest: true,
                require_distroless: true,
                max_dockerfile_bytes: 2 * 1024 * 1024,
            },
            sbom: SbomConfig {
                require_version: true,
                max_sbom_bytes: 16 * 1024 * 1024,
                denied_licenses: vec![
                    "GPL-3.0".to_string(),
                    "AGPL-3.0".to_string(),
                    "SSPL-1.0".to_string(),
                ],
            },
            model: ModelConfig {
                max_safetensors_header_bytes: 8 * 1024 * 1024,
                strict_safetensors_trailing: true,
                max_zip_entries: 1024,
                max_pickle_bytes: 16 * 1024 * 1024,
            },
        }
    }
}

impl AppConfig {
    /// Merge base + where/<profile> + experiments/<overlay>... + CLI dotted overrides.
    pub fn load_layered(
        config_dir: &Path,
        where_profile: Option<&str>,
        overlays: &[String],
        overrides: &[String],
    ) -> Result<Self, GateError> {
        let base_path = config_dir.join("base.yaml");
        let mut merged = read_yaml_value(&base_path)?;

        if let Some(profile) = where_profile {
            validate_profile_name(profile)?;
            let profile_path = config_dir.join("where").join(format!("{profile}.yaml"));
            let layer = read_yaml_value(&profile_path)?;
            deep_merge(&mut merged, layer);
        }

        for overlay in overlays {
            validate_profile_name(overlay)?;
            let overlay_path = config_dir
                .join("experiments")
                .join(format!("{overlay}.yaml"));
            let layer = read_yaml_value(&overlay_path)?;
            deep_merge(&mut merged, layer);
        }

        for spec in overrides {
            apply_override(&mut merged, spec)?;
        }

        let cfg: AppConfig = serde_yaml::from_value(merged)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), GateError> {
        if self.dockerfile.max_dockerfile_bytes == 0 {
            return Err(GateError::Config(
                "dockerfile.max_dockerfile_bytes must be > 0".to_string(),
            ));
        }
        if self.sbom.max_sbom_bytes == 0 {
            return Err(GateError::Config(
                "sbom.max_sbom_bytes must be > 0".to_string(),
            ));
        }
        if self.model.max_safetensors_header_bytes == 0 {
            return Err(GateError::Config(
                "model.max_safetensors_header_bytes must be > 0".to_string(),
            ));
        }
        if self.model.max_zip_entries == 0 {
            return Err(GateError::Config(
                "model.max_zip_entries must be > 0".to_string(),
            ));
        }
        if self.model.max_pickle_bytes == 0 {
            return Err(GateError::Config(
                "model.max_pickle_bytes must be > 0".to_string(),
            ));
        }
        Ok(())
    }
}

fn validate_profile_name(name: &str) -> Result<(), GateError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(GateError::Config(format!(
            "Invalid config profile/overlay name: '{name}'"
        )));
    }
    Ok(())
}

fn read_yaml_value(path: &Path) -> Result<Value, GateError> {
    let text = fs::read_to_string(path).map_err(|source| GateError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let val: Value = serde_yaml::from_str(&text)?;
    Ok(val)
}

fn deep_merge(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Mapping(base_map), Value::Mapping(overlay_map)) => {
            for (k, v) in overlay_map {
                match base_map.get_mut(&k) {
                    Some(existing) => deep_merge(existing, v),
                    None => {
                        base_map.insert(k, v);
                    }
                }
            }
        }
        (base_slot, overlay_val) => {
            *base_slot = overlay_val;
        }
    }
}

fn apply_override(root: &mut Value, spec: &str) -> Result<(), GateError> {
    let Some((key_path, raw_val)) = spec.split_once('=') else {
        return Err(GateError::InvalidOverride(spec.to_string()));
    };
    let parts: Vec<&str> = key_path.split('.').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err(GateError::InvalidOverride(spec.to_string()));
    }

    let parsed_val: Value = serde_yaml::from_str(raw_val)?;
    let mut cursor = root;
    for (idx, part) in parts.iter().enumerate() {
        let is_last = idx + 1 == parts.len();
        let map = cursor
            .as_mapping_mut()
            .ok_or_else(|| GateError::InvalidOverride(spec.to_string()))?;
        let key = Value::String((*part).to_string());
        if is_last {
            map.insert(key, parsed_val);
            return Ok(());
        }
        cursor = map
            .entry(key)
            .or_insert_with(|| Value::Mapping(serde_yaml::Mapping::new()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal_profile_names() {
        assert!(validate_profile_name("../evil").is_err());
        assert!(validate_profile_name("a/b").is_err());
        assert!(validate_profile_name("strict_prod").is_ok());
    }

    #[test]
    fn rejects_unknown_yaml_fields() {
        let bad = "app:\n  name: x\n  version: '0.1.0'\nenvironment: local\nunknown_field: true\n";
        let parsed: Result<AppConfig, _> = serde_yaml::from_str(bad);
        assert!(parsed.is_err());
    }
}
