use thiserror::Error;

pub type Result<T> = std::result::Result<T, AgentInternetError>;

#[derive(Debug, Error)]
pub enum AgentInternetError {
    #[error("invalid base URL: {0}")]
    InvalidBaseUrl(String),

    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("API returned HTTP {status}: {message}")]
    Api { status: u16, message: String },

    #[error("operator authentication is required for this operation")]
    MissingOperatorToken,

    #[error("JSON serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}
