//! Authenticated route exchange over hybrid TLS peer channels.

use crate::{
    agent_descriptor_store::AgentDescriptorStore,
    imported_agent_descriptor_store::ImportedAgentDescriptorStore,
    membership_store::{
        MAX_MEMBERSHIP_CANDIDATES_PER_BATCH, MEMBERSHIP_GOSSIP_PROTOCOL_VERSION,
        MembershipCandidateAdvertisement, MembershipGossipAck, MembershipGossipRequest,
        MembershipStore,
    },
    peer_sessions::PeerSessions,
    peer_store::PeerStore,
    peer_transport::{
        AuthenticatedPeerChannel, connect_and_authenticate_peer, read_peer_frame,
        read_peer_handshake_frame, respond_peer_handshake_with_challenge, tls_acceptor,
        write_peer_frame,
    },
    peer_wire::PeerWireMessage,
    route_store::RouteStore,
};
use ai_core::{
    agent_descriptor::SignedAgentDescriptor,
    agent_descriptor_exchange::{
        AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION, AgentDescriptorExchangeAck,
        AgentDescriptorExchangeBatch, MAX_AGENT_DESCRIPTORS_PER_BATCH,
    },
    agent_discovery::{AgentDiscoveryQuery, score_descriptor},
    forwarding::SignedRouteEnvelope,
    peer::{PeerRecord, PeerStatus},
    peer_crypto::{PeerCryptoRegistry, PeerSigningKey},
    routing::SignedRouteWithdrawal,
};
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::Semaphore,
    time::{Duration, interval},
};

pub const ROUTE_EXCHANGE_PROTOCOL_VERSION: u16 = 1;
pub const MAX_ROUTE_ITEMS_PER_BATCH: usize = 10;
pub const MAX_ROUTE_SYNC_OFFSET: usize = 10_000;
pub const MAX_CONCURRENT_INBOUND_PEERS: usize = 8;
pub const DEFAULT_SYNC_INTERVAL_SECS: u64 = 60;

pub const AGENT_FEDERATED_SEARCH_PROTOCOL_VERSION: u16 = 1;
pub const MAX_AGENT_FEDERATED_SEARCH_RESULTS: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentFederatedSearchRequest {
    pub protocol_version: u16,
    pub query: AgentDiscoveryQuery,
    pub limit: usize,
}

impl AgentFederatedSearchRequest {
    pub fn validate_bounds(&self) -> Result<(), String> {
        if self.protocol_version != AGENT_FEDERATED_SEARCH_PROTOCOL_VERSION {
            return Err("unsupported federated agent-search protocol version".into());
        }
        if !(1..=MAX_AGENT_FEDERATED_SEARCH_RESULTS).contains(&self.limit) {
            return Err("federated agent-search limit must be between 1 and 100".into());
        }
        let capability = self
            .query
            .capability
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let text = self
            .query
            .text
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        if capability.is_none() && text.is_none() {
            return Err("agent-search query must include a capability or text query".into());
        }
        if capability.is_some_and(|v| v.len() > 64) {
            return Err("agent-search capability must be 64 bytes or fewer".into());
        }
        if text.is_some_and(|v| v.len() > 256) {
            return Err("agent-search text must be 256 bytes or fewer".into());
        }
        if text.is_some_and(|v| !v.chars().any(|c| c.is_alphanumeric())) {
            return Err("agent-search text must contain searchable terms".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentFederatedSearchResponse {
    pub protocol_version: u16,
    pub descriptors: Vec<SignedAgentDescriptor>,
    pub truncated: bool,
}

impl AgentFederatedSearchResponse {
    pub fn validate_bounds(&self) -> Result<(), String> {
        if self.protocol_version != AGENT_FEDERATED_SEARCH_PROTOCOL_VERSION {
            return Err("unsupported federated agent-search response version".into());
        }
        if self.descriptors.len() > MAX_AGENT_FEDERATED_SEARCH_RESULTS {
            return Err("federated agent-search response exceeds the result limit".into());
        }
        let mut ids = std::collections::HashSet::new();
        for signed in &self.descriptors {
            signed.descriptor.validate()?;
            if !ids.insert(&signed.descriptor.agent_id) {
                return Err(
                    "federated agent-search response contains duplicate agent identities".into(),
                );
            }
        }
        let encoded = serde_json::to_vec(self).map_err(|error| error.to_string())?;
        if encoded.len() > crate::peer_transport::MAX_PEER_EXCHANGE_FRAME_BYTES {
            return Err("federated agent-search response exceeds the frame limit".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "offset", rename_all = "snake_case")]
pub enum RouteExchangeCursor {
    Announcements(usize),
    Withdrawals(usize),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteExchangeBatch {
    pub protocol_version: u16,
    pub announcements: Vec<SignedRouteEnvelope>,
    pub withdrawals: Vec<SignedRouteWithdrawal>,
    pub next_cursor: Option<RouteExchangeCursor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectedRouteItem {
    pub index: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteExchangeAck {
    pub protocol_version: u16,
    pub next_cursor: Option<RouteExchangeCursor>,
    pub accepted_announcements: usize,
    pub rejected_announcements: Vec<RejectedRouteItem>,
    pub accepted_withdrawals: usize,
    pub rejected_withdrawals: Vec<RejectedRouteItem>,
}

impl RouteExchangeBatch {
    pub fn validate_bounds(&self) -> Result<(), String> {
        if self.protocol_version != ROUTE_EXCHANGE_PROTOCOL_VERSION {
            return Err("unsupported route-exchange protocol version".into());
        }
        if self.announcements.len() + self.withdrawals.len() > MAX_ROUTE_ITEMS_PER_BATCH {
            return Err("route-exchange batch exceeds the item limit".into());
        }
        if matches!(
            &self.next_cursor,
            Some(RouteExchangeCursor::Announcements(offset) | RouteExchangeCursor::Withdrawals(offset))
                if *offset > MAX_ROUTE_SYNC_OFFSET
        ) {
            return Err("route-exchange cursor exceeds the configured bound".into());
        }
        Ok(())
    }
}

/// Build a bounded export batch for one approved peer. Routes learned from
/// that peer are excluded to avoid reflecting them straight back. Forwarded
/// routes acquire this node's signed hop before they are sent onward.
pub fn build_export_batch(
    peer: &PeerRecord,
    local_peer_id: &str,
    local_signer: &PeerSigningKey,
    route_store: &RouteStore,
    now: i64,
    cursor: Option<RouteExchangeCursor>,
) -> Result<RouteExchangeBatch, String> {
    if peer.status != PeerStatus::Approved || !peer.permissions.export_routes {
        return Err("peer is not approved to receive exported routes".into());
    }
    if local_peer_id.trim().is_empty() || local_peer_id == peer.peer_id {
        return Err("invalid local or remote peer identity".into());
    }

    let (stored_announcements, stored_withdrawals, next_cursor) =
        match cursor.unwrap_or(RouteExchangeCursor::Announcements(0)) {
            RouteExchangeCursor::Announcements(offset) => {
                let mut stored = route_store.all_candidate_envelopes_for_peer(
                    now,
                    MAX_ROUTE_ITEMS_PER_BATCH + 1,
                    &peer.peer_id,
                    offset,
                )?;
                let has_more = stored.len() > MAX_ROUTE_ITEMS_PER_BATCH;
                stored.truncate(MAX_ROUTE_ITEMS_PER_BATCH);
                let next = if has_more {
                    Some(RouteExchangeCursor::Announcements(offset + stored.len()))
                } else if !route_store
                    .local_withdrawals(local_peer_id, 1, 0)?
                    .is_empty()
                {
                    Some(RouteExchangeCursor::Withdrawals(0))
                } else {
                    None
                };
                (stored, Vec::new(), next)
            }
            RouteExchangeCursor::Withdrawals(offset) => {
                let mut withdrawals = route_store.local_withdrawals(
                    local_peer_id,
                    MAX_ROUTE_ITEMS_PER_BATCH + 1,
                    offset,
                )?;
                let has_more = withdrawals.len() > MAX_ROUTE_ITEMS_PER_BATCH;
                withdrawals.truncate(MAX_ROUTE_ITEMS_PER_BATCH);
                let next = has_more
                    .then_some(RouteExchangeCursor::Withdrawals(offset + withdrawals.len()));
                (Vec::new(), withdrawals, next)
            }
        };

    let mut announcements = Vec::with_capacity(stored_announcements.len());
    for envelope in stored_announcements {
        if envelope.announcement.announcement.origin_id == local_peer_id {
            if envelope.announcement.announcement.origin_public_key
                != local_signer.public_key_hex()?
                || envelope
                    .announcement
                    .announcement
                    .origin_signature_algorithm
                    != local_signer.algorithm()
            {
                return Err(
                    "locally originated route does not match the configured node key".into(),
                );
            }
            announcements.push(envelope);
        } else {
            announcements.push(envelope.append_hop_with(local_peer_id, local_signer)?);
        }
    }

    Ok(RouteExchangeBatch {
        protocol_version: ROUTE_EXCHANGE_PROTOCOL_VERSION,
        announcements,
        withdrawals: stored_withdrawals,
        next_cursor,
    })
}

/// Apply a batch from the peer authenticated on the live TLS connection.
/// Each item is independently committed and reported; malformed items do not
/// prevent valid items in the same bounded batch from being accepted.
pub fn apply_inbound_batch(
    authenticated_peer_id: &str,
    batch: &RouteExchangeBatch,
    peer_store: &PeerStore,
    route_store: &RouteStore,
    crypto_registry: &PeerCryptoRegistry,
    local_peer_id: &str,
    now: i64,
) -> Result<RouteExchangeAck, String> {
    batch.validate_bounds()?;
    let peer = peer_store
        .get(authenticated_peer_id)?
        .ok_or_else(|| "authenticated peer is no longer configured".to_string())?;
    if peer.status != PeerStatus::Approved || !peer.permissions.import_routes {
        return Err("authenticated peer is not approved to import routes".into());
    }

    let mut ack = RouteExchangeAck {
        protocol_version: ROUTE_EXCHANGE_PROTOCOL_VERSION,
        next_cursor: batch.next_cursor.clone(),
        accepted_announcements: 0,
        rejected_announcements: Vec::new(),
        accepted_withdrawals: 0,
        rejected_withdrawals: Vec::new(),
    };

    for (index, envelope) in batch.announcements.iter().enumerate() {
        match route_store.apply_envelope(envelope, &peer, local_peer_id, crypto_registry, now) {
            Ok(_) => ack.accepted_announcements += 1,
            Err(reason) => ack.rejected_announcements.push(RejectedRouteItem {
                index,
                reason: truncate_reason(reason),
            }),
        }
    }

    for (index, withdrawal) in batch.withdrawals.iter().enumerate() {
        match route_store.apply_withdrawal_from(withdrawal, &peer, now) {
            Ok(_) => ack.accepted_withdrawals += 1,
            Err(reason) => ack.rejected_withdrawals.push(RejectedRouteItem {
                index,
                reason: truncate_reason(reason),
            }),
        }
    }
    Ok(ack)
}

fn truncate_reason(reason: String) -> String {
    reason.chars().take(256).collect()
}

/// Build a deterministic, bounded page of locally published descriptors for an
/// approved peer. Imported descriptors are deliberately not re-exported here.
pub fn build_agent_descriptor_export_batch(
    peer: &PeerRecord,
    descriptor_store: &AgentDescriptorStore,
    now: i64,
    cursor: Option<usize>,
) -> Result<AgentDescriptorExchangeBatch, String> {
    if peer.status != PeerStatus::Approved || !peer.permissions.export_agent_descriptors {
        return Err("peer is not approved to receive exported agent descriptors".into());
    }
    let offset = cursor.unwrap_or(0);
    if offset > ai_core::agent_descriptor_exchange::MAX_AGENT_DESCRIPTOR_SYNC_OFFSET {
        return Err("agent-descriptor cursor exceeds the configured bound".into());
    }
    let descriptors = descriptor_store.list_descriptors()?;
    let active: Vec<SignedAgentDescriptor> = descriptors
        .into_iter()
        .filter(|signed| {
            !signed
                .descriptor
                .expires_at
                .is_some_and(|expiry| expiry <= now.max(0) as u64)
        })
        .collect();
    let page: Vec<_> = active
        .iter()
        .skip(offset)
        .take(MAX_AGENT_DESCRIPTORS_PER_BATCH)
        .cloned()
        .collect();
    let next_cursor = (offset + page.len() < active.len()).then_some(offset + page.len());
    let batch = AgentDescriptorExchangeBatch {
        protocol_version: AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION,
        descriptors: page,
        next_cursor,
    };
    batch.validate_bounds()?;
    Ok(batch)
}

/// Verify and persist each descriptor against the currently configured
/// authenticated advertiser. Invalid entries are rejected independently.
pub fn apply_inbound_agent_descriptor_batch(
    authenticated_peer_id: &str,
    batch: &AgentDescriptorExchangeBatch,
    peer_store: &PeerStore,
    imported_store: &ImportedAgentDescriptorStore,
    crypto_registry: &PeerCryptoRegistry,
    now: i64,
) -> Result<AgentDescriptorExchangeAck, String> {
    batch.validate_bounds()?;
    let peer = peer_store
        .get(authenticated_peer_id)?
        .ok_or_else(|| "authenticated descriptor advertiser is no longer configured".to_string())?;
    if peer.status != PeerStatus::Approved || !peer.permissions.import_agent_descriptors {
        return Err("authenticated peer is not approved to import agent descriptors".into());
    }
    let mut ack = AgentDescriptorExchangeAck {
        protocol_version: AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION,
        next_cursor: batch.next_cursor,
        accepted: 0,
        rejected: Vec::new(),
    };
    for (index, signed) in batch.descriptors.iter().enumerate() {
        match imported_store.import_descriptor(signed, &peer, crypto_registry, now) {
            Ok(()) => ack.accepted += 1,
            Err(reason) => ack.rejected.push(
                ai_core::agent_descriptor_exchange::RejectedAgentDescriptor {
                    index,
                    reason: truncate_reason(reason),
                },
            ),
        }
    }
    ack.validate_for_batch(batch.descriptors.len())?;
    Ok(ack)
}

pub async fn sync_agent_descriptors_with_peer(
    peer: &PeerRecord,
    local_peer_id: &str,
    local_signer: &PeerSigningKey,
    sessions: &PeerSessions,
    descriptor_store: &AgentDescriptorStore,
    crypto_registry: &PeerCryptoRegistry,
    client_config: Arc<rustls::ClientConfig>,
    now: i64,
    cursor: Option<usize>,
) -> Result<AgentDescriptorExchangeAck, String> {
    let batch = build_agent_descriptor_export_batch(peer, descriptor_store, now, cursor)?;
    let mut channel = connect_and_authenticate_peer(
        peer,
        local_peer_id,
        local_signer,
        sessions,
        crypto_registry,
        client_config,
        now,
    )
    .await?;
    write_peer_frame(
        channel.stream_mut(),
        &PeerWireMessage::AgentDescriptorSyncRequest(batch.clone()),
    )
    .await?;
    let message: PeerWireMessage = read_peer_frame(channel.stream_mut()).await?;
    let ack = match message {
        PeerWireMessage::AgentDescriptorSyncResponse(ack) => ack,
        _ => {
            return Err("peer returned an unexpected response to agent-descriptor exchange".into());
        }
    };
    ack.validate_for_batch(batch.descriptors.len())?;
    if ack.next_cursor != batch.next_cursor {
        return Err("agent-descriptor acknowledgement cursor does not match the request".into());
    }
    Ok(ack)
}

/// Apply candidate hints from an authenticated neighbour. Candidates are
/// retained separately from trusted peer configuration and require operator
/// review before they can become neighbours.
pub fn apply_membership_gossip(
    authenticated_peer_id: &str,
    request: &MembershipGossipRequest,
    peer_store: &PeerStore,
    membership_store: &MembershipStore,
    crypto_registry: &PeerCryptoRegistry,
    local_peer_id: &str,
    now: i64,
) -> Result<MembershipGossipAck, String> {
    request.validate_bounds()?;
    let advertiser = peer_store
        .get(authenticated_peer_id)?
        .ok_or_else(|| "membership advertiser is no longer configured".to_string())?;
    if advertiser.status != PeerStatus::Approved || !advertiser.permissions.membership_gossip {
        return Err("membership advertiser is not approved for membership gossip".into());
    }

    let mut ack = MembershipGossipAck {
        protocol_version: MEMBERSHIP_GOSSIP_PROTOCOL_VERSION,
        accepted: 0,
        rejected: Vec::new(),
    };
    for (index, candidate) in request.candidates.iter().enumerate() {
        let result = if candidate.peer_id == local_peer_id {
            Err("local node identity is not a membership candidate".to_string())
        } else if peer_store.get(&candidate.peer_id)?.is_some() {
            // Already configured peers are not duplicated in the candidate queue.
            Ok(())
        } else {
            membership_store.record(candidate, authenticated_peer_id, now, crypto_registry)
        };
        match result {
            Ok(()) => ack.accepted += 1,
            Err(reason) => {
                ack.rejected
                    .push(crate::membership_store::RejectedMembershipCandidate {
                        index,
                        reason: truncate_reason(reason),
                    })
            }
        }
    }
    Ok(ack)
}

pub async fn sync_membership_with_peer(
    peer: &PeerRecord,
    local_peer_id: &str,
    local_signer: &PeerSigningKey,
    sessions: &PeerSessions,
    peer_store: &PeerStore,
    crypto_registry: &PeerCryptoRegistry,
    client_config: Arc<rustls::ClientConfig>,
    now: i64,
) -> Result<MembershipGossipAck, String> {
    if peer.status != PeerStatus::Approved || !peer.permissions.membership_gossip {
        return Err("peer is not approved for membership gossip".into());
    }
    let candidates = peer_store
        .list()?
        .into_iter()
        .filter(|candidate| {
            candidate.peer_id != local_peer_id
                && candidate.peer_id != peer.peer_id
                && candidate.status == PeerStatus::Approved
        })
        .take(MAX_MEMBERSHIP_CANDIDATES_PER_BATCH)
        .map(|candidate| MembershipCandidateAdvertisement {
            peer_id: candidate.peer_id,
            signature_algorithm: candidate.signature_algorithm,
            public_key: candidate.public_key,
            endpoint: candidate.endpoint,
        })
        .collect();
    let request = MembershipGossipRequest {
        protocol_version: MEMBERSHIP_GOSSIP_PROTOCOL_VERSION,
        candidates,
    };
    request.validate_bounds()?;
    let mut channel = connect_and_authenticate_peer(
        peer,
        local_peer_id,
        local_signer,
        sessions,
        crypto_registry,
        client_config,
        now,
    )
    .await?;
    write_peer_frame(
        channel.stream_mut(),
        &PeerWireMessage::MembershipGossipRequest(request),
    )
    .await?;
    let message: PeerWireMessage = read_peer_frame(channel.stream_mut()).await?;
    let ack = match message {
        PeerWireMessage::MembershipGossipResponse(ack) => ack,
        _ => return Err("peer returned an unexpected response to membership gossip".into()),
    };
    if ack.protocol_version != MEMBERSHIP_GOSSIP_PROTOCOL_VERSION
        || ack.accepted + ack.rejected.len() > MAX_MEMBERSHIP_CANDIDATES_PER_BATCH
    {
        return Err("membership-gossip acknowledgement is invalid".into());
    }
    Ok(ack)
}

pub async fn handle_inbound_route_exchange<T>(
    mut channel: AuthenticatedPeerChannel<T>,
    peer_store: Arc<PeerStore>,
    route_store: Arc<RouteStore>,
    membership_store: Arc<MembershipStore>,
    agent_descriptor_store: Arc<AgentDescriptorStore>,
    imported_agent_descriptor_store: Arc<ImportedAgentDescriptorStore>,
    crypto_registry: Arc<PeerCryptoRegistry>,
    local_peer_id: &str,
    local_signer: Arc<PeerSigningKey>,
    neighbour_store: Arc<crate::neighbour_store::NeighbourStore>,
    sessions: Arc<PeerSessions>,
    client_config: Option<Arc<rustls::ClientConfig>>,
    coordinator: Arc<crate::federated_resolution::FederatedResolveCoordinator>,
) -> Result<(), String>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let message: PeerWireMessage = read_peer_frame(channel.stream_mut()).await?;
    match message {
        PeerWireMessage::RouteSyncRequest(batch) => {
            let ack = apply_inbound_batch(
                channel.peer_id(),
                &batch,
                &peer_store,
                &route_store,
                &crypto_registry,
                local_peer_id,
                unix_now(),
            )?;
            write_peer_frame(
                channel.stream_mut(),
                &PeerWireMessage::RouteSyncResponse(ack),
            )
            .await
        }
        PeerWireMessage::MembershipGossipRequest(request) => {
            let ack = apply_membership_gossip(
                channel.peer_id(),
                &request,
                &peer_store,
                &membership_store,
                &crypto_registry,
                local_peer_id,
                unix_now(),
            )?;
            write_peer_frame(
                channel.stream_mut(),
                &PeerWireMessage::MembershipGossipResponse(ack),
            )
            .await
        }
        PeerWireMessage::FederatedResolveRequest(request) => {
            crate::federated_peer::handle_inbound_resolve(
                channel,
                request,
                local_peer_id,
                local_signer,
                peer_store,
                route_store,
                neighbour_store,
                sessions,
                crypto_registry,
                client_config,
                coordinator,
            )
            .await
        }
        PeerWireMessage::RouteSyncResponse(_) => {
            Err("unexpected route-sync response on inbound peer channel".into())
        }
        PeerWireMessage::FederatedResolveResponse(_) => {
            Err("unexpected federated-resolution response on inbound peer channel".into())
        }
        PeerWireMessage::MembershipGossipResponse(_) => {
            Err("unexpected membership-gossip response on inbound peer channel".into())
        }
        PeerWireMessage::AgentDescriptorSyncRequest(batch) => {
            let ack = apply_inbound_agent_descriptor_batch(
                channel.peer_id(),
                &batch,
                &peer_store,
                &imported_agent_descriptor_store,
                &crypto_registry,
                unix_now(),
            )?;
            write_peer_frame(
                channel.stream_mut(),
                &PeerWireMessage::AgentDescriptorSyncResponse(ack),
            )
            .await
        }
        PeerWireMessage::AgentDescriptorSyncResponse(_) => {
            Err("unexpected agent-descriptor response on inbound peer channel".into())
        }
        PeerWireMessage::AgentFederatedSearchRequest(request) => {
            request.validate_bounds()?;
            let peer = peer_store
                .get(channel.peer_id())?
                .ok_or_else(|| "federated search peer is no longer configured".to_string())?;
            if peer.status != PeerStatus::Approved || !peer.permissions.export_agent_descriptors {
                return Err(
                    "authenticated peer is not approved to search exported agent descriptors"
                        .into(),
                );
            }
            let mut scored = Vec::new();
            for signed in agent_descriptor_store.list_descriptors()? {
                if signed
                    .descriptor
                    .expires_at
                    .is_some_and(|expiry| expiry <= unix_now().max(0) as u64)
                {
                    continue;
                }
                let Some(binding) = agent_descriptor_store.identity(&signed.descriptor.agent_id)?
                else {
                    continue;
                };
                if binding.signature_algorithm != signed.signature_algorithm
                    || binding.public_key != signed.public_key
                {
                    continue;
                }
                signed.verify(&crypto_registry)?;
                if let Some(score) = score_descriptor(&signed.descriptor, &request.query)? {
                    scored.push((score.score, signed.descriptor.agent_id.clone(), signed));
                }
            }
            scored.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
            let truncated = scored.len() > request.limit;
            let descriptors = scored
                .into_iter()
                .take(request.limit)
                .map(|(_, _, signed)| signed)
                .collect();
            let mut response = AgentFederatedSearchResponse {
                protocol_version: AGENT_FEDERATED_SEARCH_PROTOCOL_VERSION,
                descriptors,
                truncated,
            };
            while serde_json::to_vec(&response)
                .map_err(|error| error.to_string())?
                .len()
                > crate::peer_transport::MAX_PEER_EXCHANGE_FRAME_BYTES
            {
                if response.descriptors.pop().is_none() {
                    return Err(
                        "federated agent-search response cannot fit within the peer frame limit"
                            .into(),
                    );
                }
                response.truncated = true;
            }
            response.validate_bounds()?;
            write_peer_frame(
                channel.stream_mut(),
                &PeerWireMessage::AgentFederatedSearchResponse(response),
            )
            .await
        }
        PeerWireMessage::AgentFederatedSearchResponse(_) => {
            Err("unexpected federated agent-search response on inbound peer channel".into())
        }

        PeerWireMessage::JoinVerificationChallenge(_) => {
            Err("join-verification challenge is only valid as the first peer frame".into())
        }
        PeerWireMessage::JoinVerificationResponse(_) => {
            Err("unexpected join-verification response on an established peer channel".into())
        }
    }
}

pub async fn sync_with_peer(
    peer: &PeerRecord,
    local_peer_id: &str,
    local_signer: &PeerSigningKey,
    sessions: &PeerSessions,
    route_store: &RouteStore,
    crypto_registry: &PeerCryptoRegistry,
    client_config: Arc<rustls::ClientConfig>,
    now: i64,
    cursor: Option<RouteExchangeCursor>,
) -> Result<RouteExchangeAck, String> {
    if peer.status != PeerStatus::Approved || !peer.permissions.export_routes {
        return Err("peer is not approved to receive exported routes".into());
    }
    let batch = build_export_batch(peer, local_peer_id, local_signer, route_store, now, cursor)?;
    let mut channel = connect_and_authenticate_peer(
        peer,
        local_peer_id,
        local_signer,
        sessions,
        crypto_registry,
        client_config,
        now,
    )
    .await?;
    write_peer_frame(
        channel.stream_mut(),
        &PeerWireMessage::RouteSyncRequest(batch.clone()),
    )
    .await?;
    let message: PeerWireMessage = read_peer_frame(channel.stream_mut()).await?;
    let ack = match message {
        PeerWireMessage::RouteSyncResponse(ack) => ack,
        PeerWireMessage::RouteSyncRequest(_) => {
            return Err("received a route-sync request while awaiting its response".into());
        }
        PeerWireMessage::FederatedResolveRequest(_) => {
            return Err("received a federated-resolution request while awaiting route sync".into());
        }
        PeerWireMessage::FederatedResolveResponse(_) => {
            return Err(
                "received a federated-resolution response while awaiting route sync".into(),
            );
        }
        PeerWireMessage::MembershipGossipRequest(_) => {
            return Err("received a membership-gossip request while awaiting route sync".into());
        }
        PeerWireMessage::MembershipGossipResponse(_) => {
            return Err("received a membership-gossip response while awaiting route sync".into());
        }
        PeerWireMessage::AgentDescriptorSyncRequest(_) => {
            return Err("received an agent-descriptor request while awaiting route sync".into());
        }
        PeerWireMessage::AgentDescriptorSyncResponse(_) => {
            return Err("received an agent-descriptor response while awaiting route sync".into());
        }
        PeerWireMessage::AgentFederatedSearchRequest(_) => {
            return Err(
                "received a federated agent-search request while awaiting route sync".into(),
            );
        }
        PeerWireMessage::AgentFederatedSearchResponse(_) => {
            return Err(
                "received a federated agent-search response while awaiting route sync".into(),
            );
        }
        PeerWireMessage::JoinVerificationChallenge(_) => {
            return Err("received a join-verification challenge while awaiting route sync".into());
        }
        PeerWireMessage::JoinVerificationResponse(_) => {
            return Err("received a join-verification response while awaiting route sync".into());
        }
    };
    if ack.protocol_version != ROUTE_EXCHANGE_PROTOCOL_VERSION
        || ack.next_cursor != batch.next_cursor
    {
        return Err("route-exchange acknowledgement does not match the request".into());
    }
    Ok(ack)
}

/// Optional dedicated TLS listener. It is deliberately separate from the
/// existing Nginx-terminated registry HTTP listener.
pub async fn run_peer_listener(
    bind_address: SocketAddr,
    server_config: Arc<ServerConfig>,
    local_peer_id: String,
    local_signer: Arc<PeerSigningKey>,
    peer_store: Arc<PeerStore>,
    route_store: Arc<RouteStore>,
    membership_store: Arc<MembershipStore>,
    agent_descriptor_store: Arc<AgentDescriptorStore>,
    neighbour_store: Arc<crate::neighbour_store::NeighbourStore>,
    crypto_registry: Arc<PeerCryptoRegistry>,
    sessions: Arc<PeerSessions>,
    client_config: Option<Arc<rustls::ClientConfig>>,
    coordinator: Arc<crate::federated_resolution::FederatedResolveCoordinator>,
    imported_agent_descriptor_store: Arc<ImportedAgentDescriptorStore>,
) -> Result<(), String> {
    let listener = TcpListener::bind(bind_address)
        .await
        .map_err(|error| format!("could not bind peer listener: {error}"))?;
    let acceptor = tls_acceptor(server_config);
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_INBOUND_PEERS));
    loop {
        let (socket, remote) = listener
            .accept()
            .await
            .map_err(|error| format!("peer listener accept failed: {error}"))?;
        let permit = semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "peer listener semaphore closed".to_string())?;
        let acceptor = acceptor.clone();
        let local_peer_id = local_peer_id.clone();
        let local_signer = local_signer.clone();
        let peer_store = peer_store.clone();
        let route_store = route_store.clone();
        let membership_store = membership_store.clone();
        let neighbour_store = neighbour_store.clone();
        let crypto_registry = crypto_registry.clone();
        let sessions = sessions.clone();
        let client_config = client_config.clone();
        let coordinator = coordinator.clone();
        let agent_descriptor_store = agent_descriptor_store.clone();
        let imported_agent_descriptor_store = imported_agent_descriptor_store.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let result = async {
                let mut tls =
                    tokio::time::timeout(Duration::from_secs(10), acceptor.accept(socket))
                        .await
                        .map_err(|_| "inbound peer TLS handshake timed out".to_string())?
                        .map_err(|error| format!("inbound peer TLS handshake failed: {error}"))?;
                // The first frame selects either the established-peer handshake
                // or the deliberately unauthenticated first-contact join proof.
                let first: serde_json::Value = read_peer_handshake_frame(&mut tls).await?;
                if first
                    .get("message_type")
                    .and_then(serde_json::Value::as_str)
                    == Some("join_verification_challenge")
                {
                    let message: PeerWireMessage = serde_json::from_value(first)
                        .map_err(|error| format!("invalid join-verification frame: {error}"))?;
                    let challenge = match message {
                        PeerWireMessage::JoinVerificationChallenge(challenge) => challenge,
                        _ => return Err("unexpected first peer message".into()),
                    };
                    crate::join_verification::respond_on_channel(
                        tls,
                        challenge,
                        &local_peer_id,
                        &local_signer,
                        &crypto_registry,
                        unix_now(),
                    )
                    .await
                } else {
                    let challenge: ai_core::peer::PeerChallenge = serde_json::from_value(first)
                        .map_err(|error| format!("invalid peer challenge frame: {error}"))?;
                    let channel = respond_peer_handshake_with_challenge(
                        tls,
                        challenge,
                        &local_peer_id,
                        &local_signer,
                        &peer_store,
                        &crypto_registry,
                        unix_now(),
                    )
                    .await?;
                    let authenticated_peer_id = channel.peer_id().to_string();
                    // Successful mutual authentication proves the peer is
                    // reachable. Record that contact before processing its
                    // application frame. A malformed or unauthorized request
                    // is a protocol/policy error, not a liveness failure.
                    if let Err(error) =
                        neighbour_store.record_success(&authenticated_peer_id, unix_now())
                    {
                        eprintln!(
                            "Could not update authenticated peer contact for {authenticated_peer_id}: {error}"
                        );
                    }
                    handle_inbound_route_exchange(
                        channel,
                        peer_store,
                        route_store,
                        membership_store,
                        agent_descriptor_store,
                        imported_agent_descriptor_store,
                        crypto_registry,
                        &local_peer_id,
                        local_signer,
                        neighbour_store,
                        sessions,
                        client_config,
                        coordinator,
                    )
                    .await
                }
            }
            .await;
            if let Err(error) = result {
                eprintln!("Peer route exchange from {remote} failed: {error}");
            }
        });
    }
}

pub async fn run_peer_sync_loop(
    local_peer_id: String,
    local_signer: Arc<PeerSigningKey>,
    sessions: Arc<PeerSessions>,
    peer_store: Arc<PeerStore>,
    route_store: Arc<RouteStore>,
    agent_descriptor_store: Arc<AgentDescriptorStore>,
    neighbour_store: Arc<crate::neighbour_store::NeighbourStore>,
    crypto_registry: Arc<PeerCryptoRegistry>,
    client_config: Arc<rustls::ClientConfig>,
    sync_interval_secs: u64,
) {
    let mut ticker = interval(Duration::from_secs(sync_interval_secs.max(5)));
    let mut cursors: std::collections::HashMap<String, Option<RouteExchangeCursor>> =
        std::collections::HashMap::new();
    let mut descriptor_cursors: std::collections::HashMap<String, Option<usize>> =
        std::collections::HashMap::new();
    loop {
        ticker.tick().await;
        let peers = match peer_store.list() {
            Ok(peers) => peers,
            Err(error) => {
                eprintln!("Could not list peers for route sync: {error}");
                continue;
            }
        };
        let active_ids = match neighbour_store.refresh(&peers, &local_peer_id, unix_now()) {
            Ok(ids) => ids,
            Err(error) => {
                eprintln!("Could not refresh active neighbours: {error}");
                continue;
            }
        };
        for peer in peers.into_iter().filter(|peer| {
            active_ids.contains(&peer.peer_id)
                && peer.status == PeerStatus::Approved
                && (peer.permissions.export_routes
                    || peer.permissions.membership_gossip
                    || peer.permissions.export_agent_descriptors)
        }) {
            if peer.permissions.export_routes {
                let cursor = cursors.get(&peer.peer_id).cloned().unwrap_or(None);
                let result = sync_with_peer(
                    &peer,
                    &local_peer_id,
                    &local_signer,
                    &sessions,
                    &route_store,
                    &crypto_registry,
                    client_config.clone(),
                    unix_now(),
                    cursor,
                )
                .await;
                match result {
                    Ok(ack) => {
                        cursors.insert(peer.peer_id.clone(), ack.next_cursor.clone());
                        if let Err(error) =
                            neighbour_store.record_success(&peer.peer_id, unix_now())
                        {
                            eprintln!(
                                "Could not update neighbour success for {}: {error}",
                                peer.peer_id
                            );
                        }
                        if ack.rejected_announcements.len() + ack.rejected_withdrawals.len() > 0 {
                            eprintln!(
                                "Route sync with {} accepted {}/{} announcements and {}/{} withdrawals",
                                peer.peer_id,
                                ack.accepted_announcements,
                                ack.accepted_announcements + ack.rejected_announcements.len(),
                                ack.accepted_withdrawals,
                                ack.accepted_withdrawals + ack.rejected_withdrawals.len()
                            );
                        }
                    }
                    Err(error) => {
                        if let Err(store_error) =
                            neighbour_store.record_failure(&peer.peer_id, unix_now(), &error)
                        {
                            eprintln!("Could not update neighbour failure state: {store_error}");
                        }
                        eprintln!("Route sync with {} failed: {error}", peer.peer_id);
                    }
                }
            }
            if peer.permissions.export_agent_descriptors {
                let cursor = descriptor_cursors.get(&peer.peer_id).copied().flatten();
                match sync_agent_descriptors_with_peer(
                    &peer,
                    &local_peer_id,
                    &local_signer,
                    &sessions,
                    &agent_descriptor_store,
                    &crypto_registry,
                    client_config.clone(),
                    unix_now(),
                    cursor,
                )
                .await
                {
                    Ok(ack) => {
                        descriptor_cursors.insert(peer.peer_id.clone(), ack.next_cursor);
                        if !ack.rejected.is_empty() {
                            eprintln!(
                                "Agent descriptor sync with {} accepted {} and rejected {} descriptors",
                                peer.peer_id,
                                ack.accepted,
                                ack.rejected.len()
                            );
                        }
                    }
                    Err(error) => {
                        eprintln!(
                            "Agent descriptor sync with {} failed: {error}",
                            peer.peer_id
                        );
                    }
                }
            }
            if peer.permissions.membership_gossip {
                if let Err(error) = sync_membership_with_peer(
                    &peer,
                    &local_peer_id,
                    &local_signer,
                    &sessions,
                    &peer_store,
                    &crypto_registry,
                    client_config.clone(),
                    unix_now(),
                )
                .await
                {
                    eprintln!("Membership gossip with {} failed: {error}", peer.peer_id);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_core::{
        peer::PeerPermissions,
        routing::{RouteAnnouncement, SignedRouteAnnouncement},
    };
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use tempfile::tempdir;
    use uuid::Uuid;

    #[test]
    fn federated_agent_search_request_rejects_invalid_bounds_and_empty_queries() {
        let valid = AgentFederatedSearchRequest {
            protocol_version: AGENT_FEDERATED_SEARCH_PROTOCOL_VERSION,
            query: AgentDiscoveryQuery {
                capability: Some("market-analysis".into()),
                text: None,
            },
            limit: 20,
        };
        valid.validate_bounds().unwrap();

        let mut invalid = valid.clone();
        invalid.protocol_version += 1;
        assert!(invalid.validate_bounds().is_err());

        let mut invalid = valid.clone();
        invalid.limit = 101;
        assert!(invalid.validate_bounds().is_err());

        let mut invalid = valid;
        invalid.query.capability = None;
        assert!(invalid.validate_bounds().is_err());
    }

    fn peer_record(key: &SigningKey, peer_id: &str) -> PeerRecord {
        PeerRecord {
            peer_id: peer_id.into(),
            signature_algorithm: "ed25519".into(),
            public_key: hex::encode(key.verifying_key().to_bytes()),
            endpoint: format!("https://{peer_id}.example.test"),
            status: PeerStatus::Approved,
            permissions: PeerPermissions::default(),
            max_imported_routes: 10,
            created_at: 1,
            updated_at: 1,
        }
    }

    fn signed_route(
        key: &SigningKey,
        origin_id: &str,
        route_id: u128,
        now: i64,
    ) -> SignedRouteAnnouncement {
        let announcement = RouteAnnouncement {
            route_id: Uuid::from_u128(route_id),
            service_name: "weather.lookup".into(),
            endpoint: format!("https://{origin_id}.example.test/mcp"),
            capabilities: vec!["weather".into()],
            constraints: json!({"region":"global"}),
            origin_id: origin_id.into(),
            origin_signature_algorithm: "ed25519".into(),
            origin_public_key: hex::encode(key.verifying_key().to_bytes()),
            sequence: 1,
            issued_at: now,
            expires_at: now + 3600,
        };
        SignedRouteAnnouncement::sign(announcement, key).unwrap()
    }

    #[test]
    fn membership_gossip_records_candidates_without_trusting_them() {
        let directory = tempdir().unwrap();
        let database = directory.path().join("membership-node.sqlite3");
        let registry = PeerCryptoRegistry::with_ed25519();
        let advertiser_key = SigningKey::from_bytes(&[201u8; 32]);
        let mut advertiser = peer_record(&advertiser_key, "node-a");
        advertiser.permissions.membership_gossip = true;
        let peer_store = PeerStore::open(&database).unwrap();
        peer_store.insert(&advertiser).unwrap();
        let membership_store = MembershipStore::open(&database).unwrap();
        let candidate_key = SigningKey::from_bytes(&[202u8; 32]);
        let request = MembershipGossipRequest {
            protocol_version: MEMBERSHIP_GOSSIP_PROTOCOL_VERSION,
            candidates: vec![MembershipCandidateAdvertisement {
                peer_id: "node-c".into(),
                signature_algorithm: "ed25519".into(),
                public_key: hex::encode(candidate_key.verifying_key().to_bytes()),
                endpoint: "https://node-c.example.test:9443".into(),
            }],
        };

        let ack = apply_membership_gossip(
            "node-a",
            &request,
            &peer_store,
            &membership_store,
            &registry,
            "node-b",
            1_800_000_000,
        )
        .unwrap();
        assert_eq!(ack.accepted, 1);
        assert!(ack.rejected.is_empty());
        assert!(peer_store.get("node-c").unwrap().is_none());
        assert_eq!(membership_store.list(1_800_000_000).unwrap().len(), 1);
    }

    #[test]
    fn membership_gossip_requires_explicit_peer_permission() {
        let directory = tempdir().unwrap();
        let database = directory.path().join("membership-denied.sqlite3");
        let registry = PeerCryptoRegistry::with_ed25519();
        let advertiser_key = SigningKey::from_bytes(&[203u8; 32]);
        let advertiser = peer_record(&advertiser_key, "node-a");
        let peer_store = PeerStore::open(&database).unwrap();
        peer_store.insert(&advertiser).unwrap();
        let membership_store = MembershipStore::open(&database).unwrap();
        let request = MembershipGossipRequest {
            protocol_version: MEMBERSHIP_GOSSIP_PROTOCOL_VERSION,
            candidates: Vec::new(),
        };
        assert!(
            apply_membership_gossip(
                "node-a",
                &request,
                &peer_store,
                &membership_store,
                &registry,
                "node-b",
                1_800_000_000,
            )
            .unwrap_err()
            .contains("not approved for membership gossip")
        );
    }

    #[test]
    fn inbound_batch_checks_peer_and_imports_signed_envelopes() {
        let directory = tempdir().unwrap();
        let database = directory.path().join("node-b.sqlite3");
        let peer_key = SigningKey::from_bytes(&[181u8; 32]);
        let peer = peer_record(&peer_key, "node-a");
        let peer_store = PeerStore::open(&database).unwrap();
        peer_store.insert(&peer).unwrap();
        let route_store = RouteStore::open(&database).unwrap();
        let registry = PeerCryptoRegistry::with_ed25519();
        let now = 1_800_000_000;
        let envelope =
            SignedRouteEnvelope::from_origin(signed_route(&peer_key, "node-a", 181, now)).unwrap();
        let batch = RouteExchangeBatch {
            protocol_version: ROUTE_EXCHANGE_PROTOCOL_VERSION,
            announcements: vec![envelope],
            withdrawals: Vec::new(),
            next_cursor: None,
        };

        let ack = apply_inbound_batch(
            "node-a",
            &batch,
            &peer_store,
            &route_store,
            &registry,
            "node-b",
            now,
        )
        .unwrap();
        assert_eq!(ack.accepted_announcements, 1);
        assert!(ack.rejected_announcements.is_empty());
        assert_eq!(
            route_store.candidates("weather.lookup", now).unwrap().len(),
            1
        );
    }

    #[test]
    fn inbound_route_lifecycle_updates_withdraws_and_rejects_stale_announcement() {
        let directory = tempdir().unwrap();
        let database = directory.path().join("route-lifecycle.sqlite3");
        let peer_key = SigningKey::from_bytes(&[187u8; 32]);
        let peer = peer_record(&peer_key, "node-a");
        let peer_store = PeerStore::open(&database).unwrap();
        peer_store.insert(&peer).unwrap();
        let route_store = RouteStore::open(&database).unwrap();
        let registry = PeerCryptoRegistry::with_ed25519();
        let now = 1_800_000_000;

        let original = signed_route(&peer_key, "node-a", 187, now);
        let original_envelope = SignedRouteEnvelope::from_origin(original.clone()).unwrap();
        let first = apply_inbound_batch(
            "node-a",
            &RouteExchangeBatch {
                protocol_version: ROUTE_EXCHANGE_PROTOCOL_VERSION,
                announcements: vec![original_envelope.clone()],
                withdrawals: Vec::new(),
                next_cursor: None,
            },
            &peer_store,
            &route_store,
            &registry,
            "node-b",
            now,
        )
        .unwrap();
        assert_eq!(first.accepted_announcements, 1);
        assert_eq!(
            route_store.candidates("weather.lookup", now).unwrap().len(),
            1
        );

        let mut updated_route = original.announcement.clone();
        updated_route.sequence = 2;
        updated_route.issued_at = now + 1;
        updated_route.endpoint = "https://node-a.example.test/mcp-v2".into();
        let updated = SignedRouteAnnouncement::sign(updated_route, &peer_key).unwrap();
        let second = apply_inbound_batch(
            "node-a",
            &RouteExchangeBatch {
                protocol_version: ROUTE_EXCHANGE_PROTOCOL_VERSION,
                announcements: vec![SignedRouteEnvelope::from_origin(updated).unwrap()],
                withdrawals: Vec::new(),
                next_cursor: None,
            },
            &peer_store,
            &route_store,
            &registry,
            "node-b",
            now + 1,
        )
        .unwrap();
        assert_eq!(second.accepted_announcements, 1);
        assert_eq!(
            route_store.candidates("weather.lookup", now + 1).unwrap()[0]
                .announcement
                .endpoint,
            "https://node-a.example.test/mcp-v2"
        );

        let withdrawal = SignedRouteWithdrawal::sign(
            ai_core::routing::RouteWithdrawal {
                route_id: original.announcement.route_id,
                service_name: original.announcement.service_name.clone(),
                origin_id: "node-a".into(),
                origin_signature_algorithm: "ed25519".into(),
                origin_public_key: hex::encode(peer_key.verifying_key().to_bytes()),
                sequence: 3,
                withdrawn_at: now + 2,
            },
            &peer_key,
        )
        .unwrap();
        let third = apply_inbound_batch(
            "node-a",
            &RouteExchangeBatch {
                protocol_version: ROUTE_EXCHANGE_PROTOCOL_VERSION,
                announcements: Vec::new(),
                withdrawals: vec![withdrawal],
                next_cursor: None,
            },
            &peer_store,
            &route_store,
            &registry,
            "node-b",
            now + 2,
        )
        .unwrap();
        assert_eq!(third.accepted_withdrawals, 1);
        assert!(
            route_store
                .candidates("weather.lookup", now + 2)
                .unwrap()
                .is_empty()
        );

        let stale = apply_inbound_batch(
            "node-a",
            &RouteExchangeBatch {
                protocol_version: ROUTE_EXCHANGE_PROTOCOL_VERSION,
                announcements: vec![original_envelope],
                withdrawals: Vec::new(),
                next_cursor: None,
            },
            &peer_store,
            &route_store,
            &registry,
            "node-b",
            now + 3,
        )
        .unwrap();
        assert_eq!(stale.accepted_announcements, 0);
        assert_eq!(stale.rejected_announcements.len(), 1);
        assert!(
            route_store
                .candidates("weather.lookup", now + 3)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn export_adds_local_forwarding_hop_and_does_not_reflect_to_source() {
        let directory = tempdir().unwrap();
        let database = directory.path().join("node-b.sqlite3");
        let origin_key = SigningKey::from_bytes(&[182u8; 32]);
        let local_registry = PeerCryptoRegistry::with_ed25519();
        let local_signer =
            PeerSigningKey::from_secret(&local_registry, "ed25519", vec![0x62; 32]).unwrap();
        let source_peer = peer_record(&origin_key, "node-a");
        let route_store = RouteStore::open(&database).unwrap();
        let envelope = SignedRouteEnvelope::from_origin(signed_route(
            &origin_key,
            "node-a",
            182,
            1_800_000_000,
        ))
        .unwrap();
        route_store
            .apply_envelope(
                &envelope,
                &source_peer,
                "node-b",
                &local_registry,
                1_800_000_000,
            )
            .unwrap();

        let destination_key = SigningKey::from_bytes(&[183u8; 32]);
        let destination = peer_record(&destination_key, "node-c");
        let batch = build_export_batch(
            &destination,
            "node-b",
            &local_signer,
            &route_store,
            1_800_000_000,
            None,
        )
        .unwrap();
        assert_eq!(batch.announcements.len(), 1);
        assert_eq!(batch.announcements[0].immediate_advertiser().0, "node-b");
        batch.announcements[0].verify().unwrap();

        let reflected = build_export_batch(
            &source_peer,
            "node-b",
            &local_signer,
            &route_store,
            1_800_000_000,
            None,
        )
        .unwrap();
        assert!(reflected.announcements.is_empty());
    }

    #[test]
    fn export_cursor_pages_through_all_local_routes() {
        let directory = tempdir().unwrap();
        let route_store = RouteStore::open(&directory.path().join("node-b.sqlite3")).unwrap();
        let local_key = SigningKey::from_bytes(&[185u8; 32]);
        let registry = PeerCryptoRegistry::with_ed25519();
        let local_signer =
            PeerSigningKey::from_secret(&registry, "ed25519", local_key.to_bytes().to_vec())
                .unwrap();
        let destination_key = SigningKey::from_bytes(&[186u8; 32]);
        let destination = peer_record(&destination_key, "node-c");
        let now = 1_800_000_000;

        for route_id in 1..=12 {
            let route = signed_route(&local_key, "node-b", 1_000 + route_id, now);
            route_store.apply_announcement(&route, now).unwrap();
        }

        let first = build_export_batch(
            &destination,
            "node-b",
            &local_signer,
            &route_store,
            now,
            None,
        )
        .unwrap();
        assert_eq!(first.announcements.len(), MAX_ROUTE_ITEMS_PER_BATCH);
        assert_eq!(
            first.next_cursor,
            Some(RouteExchangeCursor::Announcements(
                MAX_ROUTE_ITEMS_PER_BATCH
            ))
        );

        let second = build_export_batch(
            &destination,
            "node-b",
            &local_signer,
            &route_store,
            now,
            first.next_cursor,
        )
        .unwrap();
        assert_eq!(second.announcements.len(), 2);
        assert!(second.next_cursor.is_none());
    }

    #[test]
    fn route_batch_limits_and_export_permissions_are_enforced() {
        let oversized = RouteExchangeBatch {
            protocol_version: ROUTE_EXCHANGE_PROTOCOL_VERSION,
            announcements: Vec::new(),
            withdrawals: vec![
                SignedRouteWithdrawal {
                    withdrawal: ai_core::routing::RouteWithdrawal {
                        route_id: Uuid::new_v4(),
                        service_name: "s".into(),
                        origin_id: "n".into(),
                        origin_signature_algorithm: "ed25519".into(),
                        origin_public_key: "00".into(),
                        sequence: 1,
                        withdrawn_at: 1,
                    },
                    signature: "00".into(),
                };
                MAX_ROUTE_ITEMS_PER_BATCH + 1
            ],
            next_cursor: None,
        };
        assert!(oversized.validate_bounds().is_err());

        let directory = tempdir().unwrap();
        let route_store = RouteStore::open(&directory.path().join("empty.sqlite3")).unwrap();
        let key = SigningKey::from_bytes(&[184u8; 32]);
        let mut peer = peer_record(&key, "node-c");
        peer.permissions.export_routes = false;
        let registry = PeerCryptoRegistry::with_ed25519();
        let signer = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x63; 32]).unwrap();
        assert!(
            build_export_batch(&peer, "node-b", &signer, &route_store, 1_800_000_000, None,)
                .is_err()
        );
    }
    fn signed_agent_descriptor(
        registry: &PeerCryptoRegistry,
        agent_id: &str,
    ) -> ai_core::agent_descriptor::SignedAgentDescriptor {
        use ai_core::agent_descriptor::{
            AGENT_DESCRIPTOR_VERSION, AgentCapability, AgentDescriptor, AgentInterface,
        };
        let descriptor = AgentDescriptor {
            protocol_version: AGENT_DESCRIPTOR_VERSION,
            agent_id: agent_id.into(),
            name: format!("Agent {agent_id}"),
            description: None,
            capabilities: vec![AgentCapability {
                name: "market-analysis".into(),
                description: None,
            }],
            interfaces: vec![AgentInterface {
                protocol: "mcp".into(),
                endpoint: "https://agent.example.test/mcp".into(),
            }],
            metadata: json!({}),
            expires_at: Some(2_000_000_000),
        };
        let signer = PeerSigningKey::from_secret(registry, "ed25519", vec![0x61; 32]).unwrap();
        ai_core::agent_descriptor::SignedAgentDescriptor::sign(descriptor, &signer).unwrap()
    }

    #[test]
    fn authenticated_descriptor_batch_is_verified_and_persisted_with_provenance() {
        let directory = tempdir().unwrap();
        let database = directory.path().join("descriptor-sync.sqlite3");
        let registry = PeerCryptoRegistry::with_ed25519();
        let advertiser_key = SigningKey::from_bytes(&[211u8; 32]);
        let mut advertiser = peer_record(&advertiser_key, "node-a");
        advertiser.permissions.import_agent_descriptors = true;
        let peers = PeerStore::open(&database).unwrap();
        peers.insert(&advertiser).unwrap();
        let imported = ImportedAgentDescriptorStore::open(&database).unwrap();
        let signed = signed_agent_descriptor(&registry, "agent:remote:sync");
        let batch = AgentDescriptorExchangeBatch {
            protocol_version: AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION,
            descriptors: vec![signed.clone()],
            next_cursor: None,
        };

        let ack = apply_inbound_agent_descriptor_batch(
            "node-a",
            &batch,
            &peers,
            &imported,
            &registry,
            1_900_000_000,
        )
        .unwrap();
        assert_eq!(ack.accepted, 1);
        assert!(ack.rejected.is_empty());
        let records = imported
            .list_eligible(&[advertiser], &registry, 1_900_000_001)
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].advertiser_peer_id, "node-a");
        assert_eq!(records[0].signed_descriptor, signed);
    }

    #[test]
    fn descriptor_export_requires_permission_and_uses_bounded_pages() {
        let directory = tempdir().unwrap();
        let database = directory.path().join("descriptor-export.sqlite3");
        let registry = PeerCryptoRegistry::with_ed25519();
        let store = AgentDescriptorStore::open(&database).unwrap();

        let mut expected_ids = Vec::new();

        // Create 33 locally published descriptors.
        for index in 0..33 {
            let agent_id = format!("agent:local:export:{index:02}");
            let signed = signed_agent_descriptor(&registry, &agent_id);

            store
                .register_identity(&crate::agent_descriptor_store::AgentIdentityBinding {
                    agent_id: signed.descriptor.agent_id.clone(),
                    signature_algorithm: signed.signature_algorithm.clone(),
                    public_key: signed.public_key.clone(),
                })
                .unwrap();

            store.put_descriptor(&agent_id, &signed).unwrap();
            expected_ids.push(agent_id);
        }

        let peer_key = SigningKey::from_bytes(&[212u8; 32]);
        let mut peer = peer_record(&peer_key, "node-b");

        // Export must be denied without explicit permission.
        peer.permissions.export_agent_descriptors = false;
        assert!(
            build_agent_descriptor_export_batch(&peer, &store, 1_900_000_000, None)
                .unwrap_err()
                .contains("not approved")
        );

        peer.permissions.export_agent_descriptors = true;

        // Page 1: descriptors 0–15.
        let first =
            build_agent_descriptor_export_batch(&peer, &store, 1_900_000_000, None).unwrap();

        assert_eq!(first.descriptors.len(), 16);
        assert_eq!(first.next_cursor, Some(16));

        // Page 2: descriptors 16–31.
        let second =
            build_agent_descriptor_export_batch(&peer, &store, 1_900_000_000, first.next_cursor)
                .unwrap();

        assert_eq!(second.descriptors.len(), 16);
        assert_eq!(second.next_cursor, Some(32));

        // Page 3: final descriptor.
        let third =
            build_agent_descriptor_export_batch(&peer, &store, 1_900_000_000, second.next_cursor)
                .unwrap();

        assert_eq!(third.descriptors.len(), 1);
        assert_eq!(third.next_cursor, None);

        // Confirm all descriptors were exported in order, exactly once.
        let exported_ids: Vec<String> = first
            .descriptors
            .iter()
            .chain(second.descriptors.iter())
            .chain(third.descriptors.iter())
            .map(|signed| signed.descriptor.agent_id.clone())
            .collect();

        assert_eq!(exported_ids, expected_ids);

        let unique_ids: std::collections::HashSet<_> = exported_ids.iter().collect();

        assert_eq!(unique_ids.len(), 33);
    }
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}
