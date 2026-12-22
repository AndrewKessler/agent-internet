pub use ai_core::agent_descriptor::{
    AGENT_DESCRIPTOR_VERSION, AgentCapability, AgentDescriptor, AgentInterface,
    MAX_AGENT_CAPABILITIES, MAX_AGENT_INTERFACES, SignedAgentDescriptor,
};

pub use ai_core::federated_resolution::NeighbourResolveError;

use serde::{Deserialize, Serialize};

/// Short aliases for commonly used descriptor types.
pub use ai_core::agent_descriptor::{
    AgentCapability as Capability, AgentDescriptor as Descriptor, AgentInterface as Interface,
    SignedAgentDescriptor as SignedDescriptor,
};

/// Request to register an agent's public-key identity with a node operator.
#[derive(Debug, Clone, Serialize)]
pub struct RegisterAgentIdentityRequest {
    pub agent_id: String,
    pub signature_algorithm: String,
    pub public_key: String,
}

/// Identity binding returned by the registry.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct AgentIdentityBinding {
    pub agent_id: String,
    pub signature_algorithm: String,
    pub public_key: String,
}

/// Parameters for local agent discovery.
#[derive(Debug, Clone, Default)]
pub struct AgentSearchQuery {
    pub capability: Option<String>,
    pub q: Option<String>,
    pub limit: Option<usize>,
}

/// A locally ranked agent search result.
#[derive(Debug, Clone, Deserialize)]
pub struct AgentSearchResult {
    pub descriptor: SignedAgentDescriptor,
    pub score: u32,
    pub matched_terms: Vec<String>,
}

/// Federated agent search result, including its provenance.
#[derive(Debug, Clone, Deserialize)]
pub struct FederatedAgentSearchResult {
    pub descriptor: SignedAgentDescriptor,
    pub score: u32,
    pub matched_terms: Vec<String>,
    pub source: String,
    pub advertiser_peer_id: Option<String>,
    pub signature_verified: bool,
    pub identity_bound: bool,
}

/// Federated search response.
///
/// `partial` must be checked by callers. A partial response does not
/// represent an exhaustive network-wide search.
#[derive(Debug, Clone, Deserialize)]
pub struct FederatedAgentSearchResponse {
    pub results: Vec<FederatedAgentSearchResult>,
    pub partial: bool,
    pub neighbour_errors: Vec<NeighbourResolveError>,
}
