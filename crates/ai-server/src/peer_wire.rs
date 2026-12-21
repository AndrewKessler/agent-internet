//! Versioned, explicitly tagged messages carried by authenticated peer channels.

use crate::{
    join_verification::{JoinVerificationChallenge, JoinVerificationProof},
    membership_store::{MembershipGossipAck, MembershipGossipRequest},
    route_exchange::{
        AgentFederatedSearchRequest, AgentFederatedSearchResponse, RouteExchangeAck,
        RouteExchangeBatch,
    },
};

use ai_core::{
    agent_descriptor_exchange::{AgentDescriptorExchangeAck, AgentDescriptorExchangeBatch},
    federated_resolution::{FederatedResolveRequest, FederatedResolveResponse},
};
use serde::{Deserialize, Serialize};

/// The outer discriminator prevents a peer from interpreting one protocol
/// operation as another as additional peer services are introduced.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "message_type", content = "payload", rename_all = "snake_case")]
pub enum PeerWireMessage {
    RouteSyncRequest(RouteExchangeBatch),
    RouteSyncResponse(RouteExchangeAck),
    FederatedResolveRequest(FederatedResolveRequest),
    FederatedResolveResponse(FederatedResolveResponse),
    MembershipGossipRequest(MembershipGossipRequest),
    MembershipGossipResponse(MembershipGossipAck),
    AgentDescriptorSyncRequest(AgentDescriptorExchangeBatch),
    AgentDescriptorSyncResponse(AgentDescriptorExchangeAck),
    AgentFederatedSearchRequest(AgentFederatedSearchRequest),
    AgentFederatedSearchResponse(AgentFederatedSearchResponse),
    JoinVerificationChallenge(JoinVerificationChallenge),
    JoinVerificationResponse(JoinVerificationProof),
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn route_sync_messages_have_explicit_discriminators() {
        let request = PeerWireMessage::RouteSyncRequest(RouteExchangeBatch {
            protocol_version: 1,
            announcements: Vec::new(),
            withdrawals: Vec::new(),
            next_cursor: None,
        });
        let value = serde_json::to_value(&request).unwrap();
        assert_eq!(value["message_type"], "route_sync_request");
        assert_eq!(value["payload"]["protocol_version"], 1);

        let response = PeerWireMessage::RouteSyncResponse(RouteExchangeAck {
            protocol_version: 1,
            next_cursor: None,
            accepted_announcements: 0,
            rejected_announcements: Vec::new(),
            accepted_withdrawals: 0,
            rejected_withdrawals: Vec::new(),
        });
        let value = serde_json::to_value(&response).unwrap();
        assert_eq!(value["message_type"], "route_sync_response");
    }

    #[test]
    fn membership_gossip_messages_have_explicit_discriminators() {
        let request = PeerWireMessage::MembershipGossipRequest(MembershipGossipRequest {
            protocol_version: crate::membership_store::MEMBERSHIP_GOSSIP_PROTOCOL_VERSION,
            candidates: Vec::new(),
        });
        let value = serde_json::to_value(request).unwrap();
        assert_eq!(value["message_type"], "membership_gossip_request");

        let response = PeerWireMessage::MembershipGossipResponse(MembershipGossipAck {
            protocol_version: crate::membership_store::MEMBERSHIP_GOSSIP_PROTOCOL_VERSION,
            accepted: 0,
            rejected: Vec::new(),
        });
        let value = serde_json::to_value(response).unwrap();
        assert_eq!(value["message_type"], "membership_gossip_response");
    }

    #[test]
    fn agent_descriptor_exchange_messages_have_explicit_discriminators() {
        let request = PeerWireMessage::AgentDescriptorSyncRequest(AgentDescriptorExchangeBatch {
            protocol_version:
                ai_core::agent_descriptor_exchange::AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION,
            descriptors: Vec::new(),
            next_cursor: None,
        });
        let value = serde_json::to_value(request).unwrap();
        assert_eq!(value["message_type"], "agent_descriptor_sync_request");
        assert_eq!(
            value["payload"]["protocol_version"],
            ai_core::agent_descriptor_exchange::AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION
        );

        let response = PeerWireMessage::AgentDescriptorSyncResponse(AgentDescriptorExchangeAck {
            protocol_version:
                ai_core::agent_descriptor_exchange::AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION,
            next_cursor: None,
            accepted: 0,
            rejected: Vec::new(),
        });
        let value = serde_json::to_value(response).unwrap();
        assert_eq!(value["message_type"], "agent_descriptor_sync_response");
    }

    #[test]
    fn federated_resolution_messages_have_distinct_discriminators() {
        let request = json!({
            "message_type": "federated_resolve_request",
            "payload": {
                "protocol_version": 1,
                "request_id": "00000000-0000-4000-8000-000000000001",
                "service_name": "weather.lookup",
                "requester_id": "node-a",
                "visited_nodes": ["node-a"],
                "remaining_hops": 4,
                "created_at_ms": 1000,
                "deadline_at_ms": 6000,
                "max_results": 20
            }
        });
        let decoded: PeerWireMessage = serde_json::from_value(request.clone()).unwrap();
        assert!(matches!(
            decoded,
            PeerWireMessage::FederatedResolveRequest(_)
        ));
        assert_eq!(
            serde_json::to_value(decoded).unwrap()["message_type"],
            "federated_resolve_request"
        );

        let unknown = json!({"message_type":"unknown","payload":{}});
        assert!(serde_json::from_value::<PeerWireMessage>(unknown).is_err());
    }
    #[test]
    fn federated_agent_search_messages_have_explicit_discriminators() {
        let request = PeerWireMessage::AgentFederatedSearchRequest(AgentFederatedSearchRequest {
            protocol_version: crate::route_exchange::AGENT_FEDERATED_SEARCH_PROTOCOL_VERSION,
            query: ai_core::agent_discovery::AgentDiscoveryQuery {
                capability: Some("market-analysis".into()),
                text: None,
            },
            limit: 10,
        });
        let value = serde_json::to_value(request).unwrap();
        assert_eq!(value["message_type"], "agent_federated_search_request");

        let response =
            PeerWireMessage::AgentFederatedSearchResponse(AgentFederatedSearchResponse {
                protocol_version: crate::route_exchange::AGENT_FEDERATED_SEARCH_PROTOCOL_VERSION,
                descriptors: Vec::new(),
                truncated: false,
            });
        let value = serde_json::to_value(response).unwrap();
        assert_eq!(value["message_type"], "agent_federated_search_response");
    }
}
