pub mod agent_descriptor;
pub mod agent_descriptor_exchange;
pub mod agent_discovery;
pub mod federated_resolution;
pub mod forwarding;
pub mod peer;
pub mod peer_crypto;
pub mod provider_selection;
pub mod registry;
pub mod route_discovery;
pub mod route_table;
pub mod routing;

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
