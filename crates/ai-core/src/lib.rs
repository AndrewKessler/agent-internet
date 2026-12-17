pub mod registry;
pub mod routing;
pub mod route_table;

use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
    pub version: String,
}

impl HealthResponse {
    pub fn new() -> Self {
        Self {
            status: "ok".to_string(),
            service: "agent-internet".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}
