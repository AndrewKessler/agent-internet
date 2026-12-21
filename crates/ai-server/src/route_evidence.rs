//! Converts authenticated route records into provider-selection evidence.
//!
//! This adapter deliberately establishes route authenticity and admission
//! provenance only. It does not claim that the service endpoint is healthy.

use serde::Serialize;

use ai_core::{
    forwarding::SignedRouteEnvelope,
    peer::{PeerRecord, PeerStatus},
    provider_selection::ProviderCandidate,
};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub enum RouteProvenance {
    LocalOrigin,
    ApprovedPeer {
        advertiser_id: String,
        signature_algorithm: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteProviderEvidence {
    pub candidate: ProviderCandidate,
    pub route_id: String,
    pub service_name: String,
    pub origin_id: String,
    pub endpoint: String,
    pub provenance: RouteProvenance,
}

/// Build a candidate only when the route is current, cryptographically valid,
/// and its immediate advertiser is either this node or a currently approved
/// route-import peer whose configured identity matches the signed hop.
///
/// The trust score represents authenticated route provenance/admission only.
/// It is not a reputation or quality score for the service provider.
pub fn candidate_from_route(
    envelope: &SignedRouteEnvelope,
    local_node_id: Option<&str>,
    advertiser_peer: Option<&PeerRecord>,
    requested_service: &str,
    now: i64,
) -> Result<Option<RouteProviderEvidence>, String> {
    if requested_service.trim().is_empty() {
        return Err("requested service name must not be empty".into());
    }
    envelope.announcement.validate_at(now)?;
    envelope.verify()?;

    let route = &envelope.announcement.announcement;
    if route.service_name != requested_service {
        return Ok(None);
    }

    let (advertiser_id, advertiser_algorithm, advertiser_key) = envelope.immediate_advertiser();

    let provenance = if envelope.hops.is_empty()
        && local_node_id
            .is_some_and(|local_id| route.origin_id == local_id && advertiser_id == local_id)
    {
        RouteProvenance::LocalOrigin
    } else {
        let Some(peer) = advertiser_peer else {
            return Ok(None);
        };
        peer.validate()?;
        if peer.peer_id != advertiser_id
            || peer.signature_algorithm != advertiser_algorithm
            || peer.public_key != advertiser_key
            || peer.status != PeerStatus::Approved
            || !peer.permissions.import_routes
        {
            return Ok(None);
        }
        RouteProvenance::ApprovedPeer {
            advertiser_id: peer.peer_id.clone(),
            signature_algorithm: peer.signature_algorithm.clone(),
        }
    };

    Ok(Some(RouteProviderEvidence {
        candidate: ProviderCandidate {
            // Route IDs distinguish multiple routes announced by one origin.
            provider_id: format!("{}:{}", route.origin_id, route.route_id),
            relevance_score: 1_000,
            // This is authenticated provenance, not service reputation.
            trust_score: 1_000,
            availability_basis_points: None,
            price_microunits: None,
        },
        route_id: route.route_id.to_string(),
        service_name: route.service_name.clone(),
        origin_id: route.origin_id.clone(),
        endpoint: route.endpoint.clone(),
        provenance,
    }))
}

/// Apply a general route discovery query before constructing the same
/// cryptographic provenance evidence used by exact-name provider selection.
pub fn candidate_from_discovery_query(
    envelope: &SignedRouteEnvelope,
    local_node_id: Option<&str>,
    advertiser_peer: Option<&PeerRecord>,
    query: &ai_core::route_discovery::RouteDiscoveryQuery,
    now: i64,
) -> Result<
    Option<(
        RouteProviderEvidence,
        ai_core::route_discovery::RouteDiscoveryMatch,
    )>,
    String,
> {
    query.validate()?;
    envelope.announcement.validate_at(now)?;
    envelope.verify()?;
    let route = &envelope.announcement.announcement;
    let Some(route_match) =
        query.match_route(&route.service_name, &route.capabilities, &route.constraints)
    else {
        return Ok(None);
    };
    let Some(mut evidence) = candidate_from_route(
        envelope,
        local_node_id,
        advertiser_peer,
        &route.service_name,
        now,
    )?
    else {
        return Ok(None);
    };
    evidence.candidate.relevance_score = route_match.relevance_score;
    Ok(Some((evidence, route_match)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_core::{
        forwarding::SignedRouteEnvelope,
        peer::PeerPermissions,
        routing::{RouteAnnouncement, SignedRouteAnnouncement},
    };
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use uuid::Uuid;

    fn signed_route(origin_id: &str, key: &SigningKey, now: i64) -> SignedRouteEnvelope {
        let announcement = RouteAnnouncement {
            route_id: Uuid::from_u128(42),
            service_name: "weather.lookup".into(),
            endpoint: "https://weather.example.test/mcp".into(),
            capabilities: vec!["weather".into()],
            constraints: json!({}),
            origin_id: origin_id.into(),
            origin_signature_algorithm: "ed25519".into(),
            origin_public_key: hex::encode(key.verifying_key().to_bytes()),
            sequence: 1,
            issued_at: now,
            expires_at: now + 600,
        };
        SignedRouteEnvelope::from_origin(SignedRouteAnnouncement::sign(announcement, key).unwrap())
            .unwrap()
    }

    fn peer(peer_id: &str, key: &SigningKey, status: PeerStatus) -> PeerRecord {
        PeerRecord {
            peer_id: peer_id.into(),
            signature_algorithm: "ed25519".into(),
            public_key: hex::encode(key.verifying_key().to_bytes()),
            endpoint: format!("https://{peer_id}.example.test"),
            status,
            permissions: PeerPermissions {
                import_routes: true,
                export_routes: true,
                membership_gossip: false,
                import_agent_descriptors: false,
                export_agent_descriptors: false,
            },
            max_imported_routes: 100,
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn discovery_query_matches_capabilities_without_bypassing_provenance() {
        let key = SigningKey::from_bytes(&[37; 32]);
        let route = signed_route("local-node", &key, 1_800_000_000);
        let query = ai_core::route_discovery::RouteDiscoveryQuery {
            capabilities: vec!["weather".into()],
            ..Default::default()
        };
        let (evidence, matched) =
            candidate_from_discovery_query(&route, Some("local-node"), None, &query, 1_800_000_001)
                .unwrap()
                .unwrap();
        assert_eq!(evidence.provenance, RouteProvenance::LocalOrigin);
        assert_eq!(evidence.candidate.relevance_score, 1_000);
        assert_eq!(matched.matched_capabilities, vec!["weather"]);

        let denied = ai_core::route_discovery::RouteDiscoveryQuery {
            capabilities: vec!["payments".into()],
            ..Default::default()
        };
        assert!(
            candidate_from_discovery_query(
                &route,
                Some("local-node"),
                None,
                &denied,
                1_800_000_001,
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn local_signed_route_becomes_candidate_without_health_or_price_claims() {
        let key = SigningKey::from_bytes(&[31; 32]);
        let route = signed_route("local-node", &key, 1_800_000_000);
        let evidence = candidate_from_route(
            &route,
            Some("local-node"),
            None,
            "weather.lookup",
            1_800_000_001,
        )
        .unwrap()
        .unwrap();

        assert_eq!(evidence.provenance, RouteProvenance::LocalOrigin);
        assert_eq!(evidence.candidate.trust_score, 1_000);
        assert_eq!(evidence.candidate.availability_basis_points, None);
        assert_eq!(evidence.candidate.price_microunits, None);
    }

    #[test]
    fn approved_immediate_advertiser_provides_route_admission_evidence() {
        let key = SigningKey::from_bytes(&[32; 32]);
        let route = signed_route("remote-node", &key, 1_800_000_000);
        let peer = peer("remote-node", &key, PeerStatus::Approved);
        let evidence = candidate_from_route(
            &route,
            Some("local-node"),
            Some(&peer),
            "weather.lookup",
            1_800_000_001,
        )
        .unwrap()
        .unwrap();

        assert_eq!(
            evidence.provenance,
            RouteProvenance::ApprovedPeer {
                advertiser_id: "remote-node".into(),
                signature_algorithm: "ed25519".into(),
            }
        );
    }

    #[test]
    fn suspended_or_mismatched_advertiser_is_not_eligible() {
        let key = SigningKey::from_bytes(&[33; 32]);
        let other_key = SigningKey::from_bytes(&[34; 32]);
        let route = signed_route("remote-node", &key, 1_800_000_000);
        let suspended = peer("remote-node", &key, PeerStatus::Suspended);
        let mismatched = peer("remote-node", &other_key, PeerStatus::Approved);

        assert!(
            candidate_from_route(
                &route,
                Some("local-node"),
                Some(&suspended),
                "weather.lookup",
                1_800_000_001
            )
            .unwrap()
            .is_none()
        );
        assert!(
            candidate_from_route(
                &route,
                Some("local-node"),
                Some(&mismatched),
                "weather.lookup",
                1_800_000_001
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn approved_peer_without_import_permission_is_not_eligible() {
        let key = SigningKey::from_bytes(&[36; 32]);
        let route = signed_route("remote-node", &key, 1_800_000_000);
        let mut configured = peer("remote-node", &key, PeerStatus::Approved);
        configured.permissions.import_routes = false;

        assert!(
            candidate_from_route(
                &route,
                Some("local-node"),
                Some(&configured),
                "weather.lookup",
                1_800_000_001,
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn wrong_service_and_expired_route_are_not_candidates() {
        let key = SigningKey::from_bytes(&[35; 32]);
        let route = signed_route("local-node", &key, 1_800_000_000);
        assert!(
            candidate_from_route(
                &route,
                Some("local-node"),
                None,
                "other.service",
                1_800_000_001
            )
            .unwrap()
            .is_none()
        );
        assert!(
            candidate_from_route(
                &route,
                Some("local-node"),
                None,
                "weather.lookup",
                1_800_000_601
            )
            .is_err()
        );
    }
}
