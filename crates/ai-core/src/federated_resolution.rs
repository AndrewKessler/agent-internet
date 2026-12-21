use crate::{forwarding::SignedRouteEnvelope, route_discovery::RouteDiscoveryQuery};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const FEDERATED_RESOLVE_PROTOCOL_VERSION: u16 = 1;
pub const FEDERATED_DISCOVERY_PROTOCOL_VERSION: u16 = 2;
pub const MAX_FEDERATED_RESOLVE_HOPS: u8 = 4;
pub const MAX_FEDERATED_RESOLVE_FANOUT: usize = 3;
pub const MAX_FEDERATED_RESOLVE_RESULTS: usize = 20;
pub const MAX_FEDERATED_RESOLVE_PATH: usize = MAX_FEDERATED_RESOLVE_HOPS as usize + 1;
pub const MAX_FEDERATED_RESOLVE_TTL_MS: i64 = 5_000;
pub const MAX_FEDERATED_RESOLVE_CLOCK_SKEW_MS: i64 = 1_000;
pub const MAX_FEDERATED_RESOLVE_ERRORS: usize = MAX_FEDERATED_RESOLVE_FANOUT;

/// Origin-created request forwarded over authenticated peer channels.
/// The deadline is absolute and must never be extended by a forwarding node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederatedResolveRequest {
    pub protocol_version: u16,
    pub request_id: Uuid,
    pub service_name: String,
    #[serde(default)]
    pub discovery_query: Option<RouteDiscoveryQuery>,
    pub requester_id: String,
    pub visited_nodes: Vec<String>,
    pub remaining_hops: u8,
    pub created_at_ms: i64,
    pub deadline_at_ms: i64,
    pub max_results: u8,
}

impl FederatedResolveRequest {
    pub fn new(
        service_name: String,
        requester_id: String,
        now_ms: i64,
        max_results: usize,
    ) -> Result<Self, String> {
        let request = Self {
            protocol_version: FEDERATED_RESOLVE_PROTOCOL_VERSION,
            request_id: Uuid::new_v4(),
            service_name,
            discovery_query: None,
            requester_id: requester_id.clone(),
            visited_nodes: vec![requester_id],
            remaining_hops: MAX_FEDERATED_RESOLVE_HOPS,
            created_at_ms: now_ms,
            deadline_at_ms: now_ms.saturating_add(MAX_FEDERATED_RESOLVE_TTL_MS),
            max_results: max_results.min(MAX_FEDERATED_RESOLVE_RESULTS) as u8,
        };
        request.validate_origin(now_ms)?;
        Ok(request)
    }

    /// Construct a federated capability/constraint discovery request.
    pub fn new_discovery(
        query: RouteDiscoveryQuery,
        requester_id: String,
        now_ms: i64,
        max_results: usize,
    ) -> Result<Self, String> {
        query.validate()?;
        let request = Self {
            protocol_version: FEDERATED_DISCOVERY_PROTOCOL_VERSION,
            request_id: Uuid::new_v4(),
            service_name: "__route_discovery_v2__".into(),
            discovery_query: Some(query),
            requester_id: requester_id.clone(),
            visited_nodes: vec![requester_id],
            remaining_hops: MAX_FEDERATED_RESOLVE_HOPS,
            created_at_ms: now_ms,
            deadline_at_ms: now_ms.saturating_add(MAX_FEDERATED_RESOLVE_TTL_MS),
            max_results: max_results.min(MAX_FEDERATED_RESOLVE_RESULTS) as u8,
        };
        request.validate_origin(now_ms)?;
        Ok(request)
    }

    pub fn validate_origin(&self, now_ms: i64) -> Result<(), String> {
        self.validate_common(now_ms)?;
        if self.visited_nodes.len() != 1 || self.visited_nodes[0] != self.requester_id {
            return Err("origin request path must contain only the requester".into());
        }
        if self.remaining_hops != MAX_FEDERATED_RESOLVE_HOPS {
            return Err("origin request must start with the maximum hop budget".into());
        }
        Ok(())
    }

    /// Validate a request before this node enters the path.
    pub fn validate_for_node(&self, local_node_id: &str, now_ms: i64) -> Result<(), String> {
        self.validate_common(now_ms)?;
        if self.visited_nodes.len() >= MAX_FEDERATED_RESOLVE_PATH {
            return Err("federated resolve path exceeds the maximum length".into());
        }
        if self.visited_nodes.iter().any(|node| node == local_node_id) {
            return Err("federated resolve request already visited this node".into());
        }
        if self.remaining_hops == 0 {
            return Err("federated resolve hop budget is exhausted".into());
        }
        Ok(())
    }

    /// Record this forwarding node and consume one hop before forwarding.
    pub fn enter_node(&self, local_node_id: &str, now_ms: i64) -> Result<Self, String> {
        self.validate_for_node(local_node_id, now_ms)?;
        if local_node_id.trim().is_empty() || local_node_id.len() > 128 {
            return Err("local node ID must contain 1 to 128 characters".into());
        }
        let mut next = self.clone();
        next.visited_nodes.push(local_node_id.to_string());
        next.remaining_hops -= 1;
        Ok(next)
    }

    fn validate_common(&self, now_ms: i64) -> Result<(), String> {
        if let Some(query) = &self.discovery_query {
            if self.protocol_version != FEDERATED_DISCOVERY_PROTOCOL_VERSION {
                return Err("unsupported federated discovery protocol version".into());
            }
            if self.service_name != "__route_discovery_v2__" {
                return Err("discovery request service marker is invalid".into());
            }
            query.validate()?;
        } else {
            if self.protocol_version != FEDERATED_RESOLVE_PROTOCOL_VERSION {
                return Err("unsupported federated resolve protocol version".into());
            }
            if self.service_name.trim().is_empty() || self.service_name.len() > 253 {
                return Err("service name must contain 1 to 253 characters".into());
            }
        }
        if self.requester_id.trim().is_empty() || self.requester_id.len() > 128 {
            return Err("requester ID must contain 1 to 128 characters".into());
        }
        if self.max_results == 0 || usize::from(self.max_results) > MAX_FEDERATED_RESOLVE_RESULTS {
            return Err("requested result count is outside the allowed range".into());
        }
        if self.visited_nodes.is_empty()
            || self.visited_nodes.len() > MAX_FEDERATED_RESOLVE_PATH
            || self.visited_nodes[0] != self.requester_id
        {
            return Err("federated resolve path is invalid".into());
        }
        let mut seen = std::collections::HashSet::new();
        for node in &self.visited_nodes {
            if node.trim().is_empty() || node.len() > 128 || !seen.insert(node) {
                return Err("federated resolve path contains an invalid or repeated node".into());
            }
        }
        if self.created_at_ms < 0
            || self.created_at_ms > now_ms.saturating_add(MAX_FEDERATED_RESOLVE_CLOCK_SKEW_MS)
        {
            return Err("federated resolve creation time is invalid".into());
        }
        if self.deadline_at_ms <= now_ms
            || self.deadline_at_ms <= self.created_at_ms
            || self.deadline_at_ms
                > self
                    .created_at_ms
                    .saturating_add(MAX_FEDERATED_RESOLVE_TTL_MS)
        {
            return Err(
                "federated resolve deadline is expired or exceeds the maximum lifetime".into(),
            );
        }
        if self.remaining_hops > MAX_FEDERATED_RESOLVE_HOPS {
            return Err("federated resolve hop budget exceeds the maximum".into());
        }
        if self.visited_nodes.len() + usize::from(self.remaining_hops) != MAX_FEDERATED_RESOLVE_PATH
        {
            return Err("federated resolve path and remaining hop budget are inconsistent".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NeighbourResolveError {
    pub peer_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedResolveResponse {
    pub protocol_version: u16,
    pub request_id: Uuid,
    pub responder_id: String,
    /// Request path as observed by this responder.
    pub response_path: Vec<String>,
    /// Origin-signed route records with their verifiable forwarding chains.
    pub routes: Vec<SignedRouteEnvelope>,
    /// True when one or more eligible neighbours could not be queried.
    pub partial: bool,
    pub neighbour_errors: Vec<NeighbourResolveError>,
}

impl FederatedResolveResponse {
    pub fn validate_for_request(
        &self,
        request: &FederatedResolveRequest,
        expected_responder_id: &str,
    ) -> Result<(), String> {
        if self.protocol_version != request.protocol_version
            || self.request_id != request.request_id
        {
            return Err("federated resolve response does not match the request".into());
        }
        if self.responder_id != expected_responder_id
            || self.responder_id.trim().is_empty()
            || self.responder_id.len() > 128
        {
            return Err("federated resolve responder identity does not match the peer".into());
        }
        if self.response_path.len() != request.visited_nodes.len() + 1
            || self.response_path.len() > MAX_FEDERATED_RESOLVE_PATH
            || !self.response_path.starts_with(&request.visited_nodes)
            || self.response_path.last() != Some(&self.responder_id)
        {
            return Err("federated resolve response path is invalid".into());
        }
        let mut seen = std::collections::HashSet::new();
        if self
            .response_path
            .iter()
            .any(|node| node.trim().is_empty() || node.len() > 128 || !seen.insert(node))
        {
            return Err("federated resolve response path contains a loop".into());
        }
        if self.routes.len() > usize::from(request.max_results)
            || self.neighbour_errors.len() > MAX_FEDERATED_RESOLVE_ERRORS
        {
            return Err("federated resolve response exceeds its result or error limit".into());
        }
        if self.neighbour_errors.iter().any(|error| {
            error.peer_id.trim().is_empty() || error.peer_id.len() > 128 || error.reason.len() > 256
        }) {
            return Err("federated resolve response contains an invalid neighbour error".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(now_ms: i64) -> FederatedResolveRequest {
        FederatedResolveRequest::new("weather.lookup".into(), "node-a".into(), now_ms, 20).unwrap()
    }

    #[test]
    fn discovery_request_carries_and_validates_the_complete_query() {
        let query = RouteDiscoveryQuery {
            capabilities: vec!["weather".into(), "forecasting".into()],
            constraints: Some(serde_json::json!({"region":"eu"})),
            q: Some("forecast".into()),
            ..RouteDiscoveryQuery::default()
        };
        let request =
            FederatedResolveRequest::new_discovery(query.clone(), "node-a".into(), 1_000, 10)
                .unwrap();
        assert_eq!(request.discovery_query, Some(query));
        assert_eq!(
            request.protocol_version,
            FEDERATED_DISCOVERY_PROTOCOL_VERSION
        );
        assert_eq!(request.service_name, "__route_discovery_v2__");
        request.validate_origin(1_000).unwrap();

        let mut invalid = request.clone();
        invalid
            .discovery_query
            .as_mut()
            .unwrap()
            .capabilities
            .clear();
        invalid.discovery_query.as_mut().unwrap().constraints = None;
        invalid.discovery_query.as_mut().unwrap().q = None;
        assert!(invalid.validate_origin(1_000).is_err());

        let mut unsupported = request;
        unsupported.protocol_version = FEDERATED_RESOLVE_PROTOCOL_VERSION;
        assert!(unsupported.validate_origin(1_000).is_err());
    }

    #[test]
    fn origin_request_is_bounded_and_clamps_result_count() {
        let request =
            FederatedResolveRequest::new("weather.lookup".into(), "node-a".into(), 1_000, 500)
                .unwrap();
        assert_eq!(request.max_results, MAX_FEDERATED_RESOLVE_RESULTS as u8);
        assert_eq!(request.remaining_hops, MAX_FEDERATED_RESOLVE_HOPS);
        assert_eq!(request.visited_nodes, vec!["node-a"]);
    }

    #[test]
    fn forwarding_consumes_hops_and_rejects_loops() {
        let origin = request(1_000);
        let at_b = origin.enter_node("node-b", 1_100).unwrap();
        let at_c = at_b.enter_node("node-c", 1_200).unwrap();
        assert_eq!(at_c.visited_nodes, vec!["node-a", "node-b", "node-c"]);
        assert_eq!(at_c.remaining_hops, MAX_FEDERATED_RESOLVE_HOPS - 2);
        assert!(at_c.enter_node("node-a", 1_300).is_err());
        assert!(at_c.enter_node("node-b", 1_300).is_err());
    }

    #[test]
    fn expired_and_overlong_deadlines_are_rejected() {
        let mut expired = request(1_000);
        expired.deadline_at_ms = 1_000;
        assert!(expired.validate_origin(1_000).is_err());

        let mut overlong = request(1_000);
        overlong.deadline_at_ms = 7_000;
        assert!(overlong.validate_origin(1_000).is_err());
    }

    #[test]
    fn exhausted_or_inconsistent_hop_budget_is_rejected() {
        let mut exhausted = request(1_000);
        exhausted.remaining_hops = 0;
        assert!(exhausted.validate_for_node("node-b", 1_100).is_err());

        let mut extended = request(1_000).enter_node("node-b", 1_100).unwrap();
        extended.remaining_hops = MAX_FEDERATED_RESOLVE_HOPS;
        assert!(extended.validate_for_node("node-c", 1_200).is_err());
    }

    #[test]
    fn response_must_preserve_the_request_path_prefix() {
        let mut request = request(1_000);
        request = request.enter_node("node-b", 1_100).unwrap();
        let response = FederatedResolveResponse {
            protocol_version: FEDERATED_RESOLVE_PROTOCOL_VERSION,
            request_id: request.request_id,
            responder_id: "node-c".into(),
            response_path: vec!["node-a".into(), "node-x".into(), "node-c".into()],
            routes: Vec::new(),
            partial: false,
            neighbour_errors: Vec::new(),
        };
        assert!(response.validate_for_request(&request, "node-c").is_err());
    }

    #[test]
    fn response_requires_matching_request_responder_and_loop_free_path() {
        let request = request(1_000);
        let response = FederatedResolveResponse {
            protocol_version: FEDERATED_RESOLVE_PROTOCOL_VERSION,
            request_id: request.request_id,
            responder_id: "node-c".into(),
            response_path: vec!["node-a".into(), "node-c".into()],
            routes: Vec::new(),
            partial: false,
            neighbour_errors: Vec::new(),
        };
        response.validate_for_request(&request, "node-c").unwrap();

        let mut overclaimed = response.clone();
        overclaimed.response_path = vec!["node-a".into(), "node-b".into(), "node-c".into()];
        assert!(
            overclaimed
                .validate_for_request(&request, "node-c")
                .is_err()
        );

        let mut looped = response;
        looped.response_path = vec!["node-a".into(), "node-b".into(), "node-b".into()];
        assert!(looped.validate_for_request(&request, "node-c").is_err());
    }
}
