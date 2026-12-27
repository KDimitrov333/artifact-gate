use thiserror::Error;

#[derive(Debug, Error)]
pub enum GateError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_yaml::Error),

    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Input size limit exceeded for {context}: {actual} bytes > {limit} bytes")]
    SizeLimit {
        context: &'static str,
        actual: u64,
        limit: u64,
    },

    #[error("Invalid override '{0}': expected dotted.key=value")]
    InvalidOverride(String),

    #[error("Unsupported SBOM format: {0}")]
    UnsupportedSbom(String),

    #[error("Contract verification error: {0}")]
    Contract(String),
}
