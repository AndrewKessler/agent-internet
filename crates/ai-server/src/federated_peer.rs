//! Bounded recursive federated route resolution over authenticated peer channels.

use crate::{
    federated_resolution::{BeginResult, CoordinatorError, FederatedResolveCoordinator, WaitError},
    imported_agent_descriptor_store::ImportedAgentDescriptorStore,
    neighbour_store::NeighbourStore,
    peer_sessions::PeerSessions,
    peer_store::PeerStore,
    peer_transport::{
        AuthenticatedPeerChannel, connect_and_authenticate_peer, read_peer_frame, write_peer_frame,
    },
    peer_wire::PeerWireMessage,
    route_exchange::{
        AGENT_FEDERATED_SEARCH_PROTOCOL_VERSION, AgentFederatedSearchRequest,
        AgentFederatedSearchResponse,
    },
    route_store::RouteStore,
};
use ai_core::{
    federated_resolution::{
        FederatedResolveRequest, FederatedResolveResponse, MAX_FEDERATED_RESOLVE_ERRORS,
        MAX_FEDERATED_RESOLVE_FANOUT, NeighbourResolveError,
    },
    peer::{PeerRecord, PeerStatus},
    peer_crypto::{PeerCryptoRegistry, PeerSigningKey},
};
use rustls::ClientConfig;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::JoinSet,
    time::timeout,
};

const MAX_FEDERATED_NEIGHBOUR_TIMEOUT_MS: u64 = 2_000;

/// Execute a federated lookup initiated by this node's HTTP API. The coordinator
/// applies the same in-flight bound and request-ID deduplication as inbound work.
pub async fn resolve_from_origin(
    service_name: String,
    max_results: usize,
    query_neighbours: bool,
    local_peer_id: &str,
    local_signer: Arc<PeerSigningKey>,
    peer_store: Arc<PeerStore>,
    route_store: Arc<RouteStore>,
    neighbour_store: Arc<NeighbourStore>,
    sessions: Arc<PeerSessions>,
    crypto_registry: Arc<PeerCryptoRegistry>,
    client_config: Arc<ClientConfig>,
    coordinator: Arc<FederatedResolveCoordinator>,
) -> Result<FederatedResolveResponse, String> {
    let request = FederatedResolveRequest::new(
        service_name,
        local_peer_id.to_string(),
        unix_now_ms(),
        max_results,
    )?;

    match coordinator
        .begin(request.clone(), unix_now_ms())
        .map_err(coordinator_error)?
    {
        BeginResult::Cached(response) => Ok((*response).clone()),
        BeginResult::Waiter(waiter) => waiter
            .wait()
            .await
            .map(|response| (*response).clone())
            .map_err(wait_error),
        BeginResult::Leader(lease) => {
            let response = resolve_origin_leader(
                &request,
                query_neighbours,
                local_peer_id,
                local_signer,
                peer_store,
                route_store,
                neighbour_store,
                sessions,
                crypto_registry,
                client_config,
            )
            .await?;
            lease
                .complete(response.clone(), unix_now_ms())
                .map_err(coordinator_error)?;
            Ok(response)
        }
    }
}

/// Execute a capability/constraint discovery query across active peers.
pub async fn resolve_discovery_from_origin(
    query: ai_core::route_discovery::RouteDiscoveryQuery,
    max_results: usize,
    local_peer_id: &str,
    local_signer: Arc<PeerSigningKey>,
    peer_store: Arc<PeerStore>,
    route_store: Arc<RouteStore>,
    neighbour_store: Arc<NeighbourStore>,
    sessions: Arc<PeerSessions>,
    crypto_registry: Arc<PeerCryptoRegistry>,
    client_config: Arc<ClientConfig>,
    coordinator: Arc<FederatedResolveCoordinator>,
) -> Result<FederatedResolveResponse, String> {
    let request = FederatedResolveRequest::new_discovery(
        query,
        local_peer_id.to_string(),
        unix_now_ms(),
        max_results,
    )?;
    match coordinator
        .begin(request.clone(), unix_now_ms())
        .map_err(coordinator_error)?
    {
        BeginResult::Cached(response) => Ok((*response).clone()),
        BeginResult::Waiter(waiter) => waiter
            .wait()
            .await
            .map(|response| (*response).clone())
            .map_err(wait_error),
        BeginResult::Leader(lease) => {
            let response = resolve_origin_leader(
                &request,
                true,
                local_peer_id,
                local_signer,
                peer_store,
                route_store,
                neighbour_store,
                sessions,
                crypto_registry,
                client_config,
            )
            .await?;
            lease
                .complete(response.clone(), unix_now_ms())
                .map_err(coordinator_error)?;
            Ok(response)
        }
    }
}

async fn resolve_origin_leader(
    request: &FederatedResolveRequest,
    query_neighbours: bool,
    local_peer_id: &str,
    local_signer: Arc<PeerSigningKey>,
    peer_store: Arc<PeerStore>,
    route_store: Arc<RouteStore>,
    neighbour_store: Arc<NeighbourStore>,
    sessions: Arc<PeerSessions>,
    crypto_registry: Arc<PeerCryptoRegistry>,
    client_config: Arc<ClientConfig>,
) -> Result<FederatedResolveResponse, String> {
    let (mut routes, scan_limited) =
        candidate_routes_for_request(&route_store, request, unix_now_secs())?;
    let mut partial = scan_limited;
    let mut neighbour_errors = Vec::new();

    if routes.is_empty() || query_neighbours {
        let peers = peer_store.list()?;
        neighbour_store.refresh(&peers, local_peer_id, unix_now_secs())?;
        let active_ids = neighbour_store
            .list()?
            .into_iter()
            .filter(|record| record.active)
            .map(|record| record.peer_id)
            .collect::<std::collections::HashSet<_>>();
        let mut eligible = peers
            .into_iter()
            .filter(|peer| {
                peer.status == PeerStatus::Approved
                    && peer.permissions.import_routes
                    && active_ids.contains(&peer.peer_id)
            })
            .collect::<Vec<_>>();
        eligible.sort_by(|left, right| left.peer_id.cmp(&right.peer_id));
        if eligible.len() > MAX_FEDERATED_RESOLVE_FANOUT {
            partial = true;
        }
        eligible.truncate(MAX_FEDERATED_RESOLVE_FANOUT);

        let mut pending = JoinSet::new();
        for peer in eligible {
            let local_id = local_peer_id.to_string();
            let signer = local_signer.clone();
            let peer_sessions = sessions.clone();
            let registry = crypto_registry.clone();
            let config = client_config.clone();
            let forwarded_request = request.clone();
            pending.spawn(async move {
                let peer_id = peer.peer_id.clone();
                let result = query_neighbour(
                    peer,
                    &local_id,
                    signer,
                    peer_sessions,
                    registry,
                    config,
                    forwarded_request,
                )
                .await;
                (peer_id, result)
            });
        }

        while let Some(joined) = pending.join_next().await {
            let (peer_id, result) =
                joined.map_err(|error| format!("federated neighbour task failed: {error}"))?;
            match result {
                Ok(response) => {
                    let Some(current_peer) = peer_store.get(&peer_id)? else {
                        partial = true;
                        push_error(
                            &mut neighbour_errors,
                            &peer_id,
                            "peer was removed during query",
                        );
                        continue;
                    };
                    if current_peer.status != PeerStatus::Approved
                        || !current_peer.permissions.import_routes
                    {
                        partial = true;
                        push_error(
                            &mut neighbour_errors,
                            &peer_id,
                            "peer approval or import permission changed during query",
                        );
                        continue;
                    }
                    partial |= response.partial;
                    for child_error in response.neighbour_errors {
                        partial = true;
                        push_error(
                            &mut neighbour_errors,
                            &child_error.peer_id,
                            &child_error.reason,
                        );
                    }
                    for envelope in &response.routes {
                        match route_store.apply_envelope(
                            envelope,
                            &current_peer,
                            local_peer_id,
                            &crypto_registry,
                            unix_now_secs(),
                        ) {
                            Ok(_) => {}
                            Err(reason) => {
                                partial = true;
                                push_error(&mut neighbour_errors, &peer_id, &reason);
                            }
                        }
                    }
                    if let Err(error) = neighbour_store.record_success(&peer_id, unix_now_secs()) {
                        eprintln!(
                            "Could not update federated neighbour success for {peer_id}: {error}"
                        );
                    }
                }
                Err(reason) => {
                    partial = true;
                    push_error(&mut neighbour_errors, &peer_id, &reason);
                    if let Err(store_error) =
                        neighbour_store.record_failure(&peer_id, unix_now_secs(), &reason)
                    {
                        eprintln!(
                            "Could not update federated neighbour failure for {peer_id}: {store_error}"
                        );
                    }
                }
            }
        }

        let (updated_routes, scan_limited) =
            candidate_routes_for_request(&route_store, request, unix_now_secs())?;
        routes = updated_routes;
        partial |= scan_limited;
    }

    routes.sort_by(|left, right| {
        left.announcement
            .announcement
            .origin_id
            .cmp(&right.announcement.announcement.origin_id)
            .then_with(|| {
                left.announcement
                    .announcement
                    .route_id
                    .cmp(&right.announcement.announcement.route_id)
            })
    });
    routes.dedup_by(|left, right| {
        left.announcement.announcement.route_id == right.announcement.announcement.route_id
            && left.announcement.announcement.origin_id == right.announcement.announcement.origin_id
    });
    routes.truncate(usize::from(request.max_results));

    let mut forwarded_routes = Vec::with_capacity(routes.len());
    for envelope in routes {
        if envelope.announcement.announcement.origin_id == local_peer_id {
            if envelope.announcement.announcement.origin_public_key
                != local_signer.public_key_hex()?
                || envelope
                    .announcement
                    .announcement
                    .origin_signature_algorithm
                    != local_signer.algorithm()
            {
                partial = true;
                continue;
            }
            forwarded_routes.push(envelope);
        } else {
            match envelope.append_hop_with(local_peer_id, &local_signer) {
                Ok(forwarded) => forwarded_routes.push(forwarded),
                Err(reason) => {
                    partial = true;
                    push_error(&mut neighbour_errors, local_peer_id, &reason);
                }
            }
        }
    }

    let mut response = FederatedResolveResponse {
        protocol_version: request.protocol_version,
        request_id: request.request_id,
        responder_id: local_peer_id.to_string(),
        response_path: request.visited_nodes.clone(),
        routes: forwarded_routes,
        partial: partial || !neighbour_errors.is_empty(),
        neighbour_errors,
    };
    enforce_response_frame_limit(&mut response)?;
    Ok(response)
}

pub async fn handle_inbound_resolve<T>(
    mut channel: AuthenticatedPeerChannel<T>,
    request: FederatedResolveRequest,
    local_peer_id: &str,
    local_signer: Arc<PeerSigningKey>,
    peer_store: Arc<PeerStore>,
    route_store: Arc<RouteStore>,
    neighbour_store: Arc<NeighbourStore>,
    sessions: Arc<PeerSessions>,
    crypto_registry: Arc<PeerCryptoRegistry>,
    client_config: Option<Arc<ClientConfig>>,
    coordinator: Arc<FederatedResolveCoordinator>,
) -> Result<(), String>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let authenticated_peer_id = channel.peer_id().to_string();
    let response = resolve_inbound_request(
        &authenticated_peer_id,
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
    .await?;
    write_peer_frame(
        channel.stream_mut(),
        &PeerWireMessage::FederatedResolveResponse((*response).clone()),
    )
    .await
}

async fn resolve_inbound_request(
    authenticated_peer_id: &str,
    request: FederatedResolveRequest,
    local_peer_id: &str,
    local_signer: Arc<PeerSigningKey>,
    peer_store: Arc<PeerStore>,
    route_store: Arc<RouteStore>,
    neighbour_store: Arc<NeighbourStore>,
    sessions: Arc<PeerSessions>,
    crypto_registry: Arc<PeerCryptoRegistry>,
    client_config: Option<Arc<ClientConfig>>,
    coordinator: Arc<FederatedResolveCoordinator>,
) -> Result<Arc<FederatedResolveResponse>, String> {
    let now_ms = unix_now_ms();
    request.validate_for_node(local_peer_id, now_ms)?;
    if request.visited_nodes.last().map(String::as_str) != Some(authenticated_peer_id) {
        return Err("federated resolve sender does not match the last visited node".into());
    }

    let requester = peer_store
        .get(authenticated_peer_id)?
        .ok_or_else(|| "federated resolve requester is no longer configured".to_string())?;
    if requester.status != PeerStatus::Approved || !requester.permissions.export_routes {
        return Err("federated resolve requester is not approved to receive routes".into());
    }
    let configured_peers = peer_store.list()?;
    neighbour_store.refresh(&configured_peers, local_peer_id, unix_now_secs())?;
    if !neighbour_store
        .get(authenticated_peer_id)?
        .is_some_and(|record| record.active)
    {
        return Err("federated resolve requester is not an active neighbour".into());
    }
    if !coordinator
        .allow_peer_request(authenticated_peer_id, now_ms)
        .map_err(coordinator_error)?
    {
        return Err("federated resolve rate limit exceeded".into());
    }

    match coordinator
        .begin(request.clone(), now_ms)
        .map_err(coordinator_error)?
    {
        BeginResult::Cached(response) => Ok(response),
        BeginResult::Waiter(waiter) => waiter.wait().await.map_err(wait_error),
        BeginResult::Leader(lease) => {
            let response = execute_request(
                &request,
                local_peer_id,
                authenticated_peer_id,
                local_signer,
                peer_store,
                route_store,
                neighbour_store,
                sessions,
                crypto_registry,
                client_config,
            )
            .await?;
            response.validate_for_request(&request, local_peer_id)?;
            lease
                .complete(response.clone(), unix_now_ms())
                .map_err(coordinator_error)?;
            Ok(Arc::new(response))
        }
    }
}

async fn execute_request(
    request: &FederatedResolveRequest,
    local_peer_id: &str,
    upstream_peer_id: &str,
    local_signer: Arc<PeerSigningKey>,
    peer_store: Arc<PeerStore>,
    route_store: Arc<RouteStore>,
    neighbour_store: Arc<NeighbourStore>,
    sessions: Arc<PeerSessions>,
    crypto_registry: Arc<PeerCryptoRegistry>,
    client_config: Option<Arc<ClientConfig>>,
) -> Result<FederatedResolveResponse, String> {
    let now_secs = unix_now_secs();
    let forwarded = request.enter_node(local_peer_id, unix_now_ms())?;
    let mut partial = forwarded.remaining_hops == 0;
    let mut neighbour_errors = Vec::new();

    // A route learned from the requester is not reflected straight back to it.
    let (mut local_candidates, scan_limited) =
        candidate_routes_for_request(&route_store, request, now_secs)?;
    local_candidates.retain(|route| route.immediate_advertiser().0 != upstream_peer_id);
    partial |= scan_limited;

    if (local_candidates.is_empty() || request.discovery_query.is_some())
        && forwarded.remaining_hops > 0
    {
        if let Some(client_config) = client_config {
            let configured_peers = peer_store.list()?;
            neighbour_store.refresh(&configured_peers, local_peer_id, unix_now_secs())?;
            let active_ids = neighbour_store
                .list()?
                .into_iter()
                .filter(|record| record.active)
                .map(|record| record.peer_id)
                .collect::<std::collections::HashSet<_>>();
            let mut peers = peer_store
                .list()?
                .into_iter()
                .filter(|peer| {
                    peer.status == PeerStatus::Approved
                        && peer.permissions.import_routes
                        && active_ids.contains(&peer.peer_id)
                        && !forwarded.visited_nodes.contains(&peer.peer_id)
                })
                .collect::<Vec<_>>();
            peers.sort_by(|left, right| left.peer_id.cmp(&right.peer_id));
            if peers.len() > MAX_FEDERATED_RESOLVE_FANOUT {
                partial = true;
            }
            peers.truncate(MAX_FEDERATED_RESOLVE_FANOUT);

            let mut pending = JoinSet::new();
            for peer in peers {
                let local_id = local_peer_id.to_string();
                let signer = local_signer.clone();
                let sessions = sessions.clone();
                let registry = crypto_registry.clone();
                let config = client_config.clone();
                let request = forwarded.clone();
                pending.spawn(async move {
                    let peer_id = peer.peer_id.clone();
                    let result = query_neighbour(
                        peer, &local_id, signer, sessions, registry, config, request,
                    )
                    .await;
                    (peer_id, result)
                });
            }

            while let Some(joined) = pending.join_next().await {
                let (peer_id, result) =
                    joined.map_err(|error| format!("federated neighbour task failed: {error}"))?;
                match result {
                    Ok(response) => {
                        let Some(current_peer) = peer_store.get(&peer_id)? else {
                            partial = true;
                            push_error(
                                &mut neighbour_errors,
                                &peer_id,
                                "peer was removed during query",
                            );
                            continue;
                        };
                        if current_peer.status != PeerStatus::Approved
                            || !current_peer.permissions.import_routes
                        {
                            partial = true;
                            push_error(
                                &mut neighbour_errors,
                                &peer_id,
                                "peer approval or import permission changed during query",
                            );
                            continue;
                        }
                        if response.partial {
                            partial = true;
                        }
                        for child_error in response.neighbour_errors {
                            partial = true;
                            push_error(
                                &mut neighbour_errors,
                                &child_error.peer_id,
                                &child_error.reason,
                            );
                        }
                        for envelope in &response.routes {
                            if let Err(reason) = route_store.apply_envelope(
                                envelope,
                                &current_peer,
                                local_peer_id,
                                &crypto_registry,
                                unix_now_secs(),
                            ) {
                                partial = true;
                                push_error(&mut neighbour_errors, &peer_id, &reason);
                            }
                        }
                        if let Err(error) =
                            neighbour_store.record_success(&peer_id, unix_now_secs())
                        {
                            eprintln!(
                                "Could not update federated neighbour success for {peer_id}: {error}"
                            );
                        }
                    }
                    Err(reason) => {
                        partial = true;
                        push_error(&mut neighbour_errors, &peer_id, &reason);
                        if let Err(store_error) =
                            neighbour_store.record_failure(&peer_id, unix_now_secs(), &reason)
                        {
                            eprintln!(
                                "Could not update federated neighbour failure for {peer_id}: {store_error}"
                            );
                        }
                    }
                }
            }
        }
    }

    let (mut routes, scan_limited) =
        candidate_routes_for_request(&route_store, request, unix_now_secs())?;
    routes.retain(|route| route.immediate_advertiser().0 != upstream_peer_id);
    partial |= scan_limited;
    routes.sort_by(|left, right| {
        left.announcement
            .announcement
            .origin_id
            .cmp(&right.announcement.announcement.origin_id)
            .then_with(|| {
                left.announcement
                    .announcement
                    .route_id
                    .cmp(&right.announcement.announcement.route_id)
            })
    });
    routes.dedup_by(|left, right| {
        left.announcement.announcement.route_id == right.announcement.announcement.route_id
            && left.announcement.announcement.origin_id == right.announcement.announcement.origin_id
    });
    routes.truncate(usize::from(request.max_results));

    let mut forwarded_routes = Vec::with_capacity(routes.len());
    for envelope in routes {
        if envelope.announcement.announcement.origin_id == local_peer_id {
            if envelope.announcement.announcement.origin_public_key
                != local_signer.public_key_hex()?
                || envelope
                    .announcement
                    .announcement
                    .origin_signature_algorithm
                    != local_signer.algorithm()
            {
                partial = true;
                continue;
            }
            forwarded_routes.push(envelope);
        } else {
            match envelope.append_hop_with(local_peer_id, &local_signer) {
                Ok(forwarded) => forwarded_routes.push(forwarded),
                Err(reason) => {
                    partial = true;
                    push_error(&mut neighbour_errors, local_peer_id, &reason);
                }
            }
        }
    }

    let mut response = FederatedResolveResponse {
        protocol_version: request.protocol_version,
        request_id: request.request_id,
        responder_id: local_peer_id.to_string(),
        response_path: forwarded.visited_nodes,
        routes: forwarded_routes,
        partial: partial || !neighbour_errors.is_empty(),
        neighbour_errors,
    };
    enforce_response_frame_limit(&mut response)?;
    Ok(response)
}

/// Fetch a bounded route set and apply the carried query on the evaluating node.
fn candidate_routes_for_request(
    route_store: &RouteStore,
    request: &FederatedResolveRequest,
    now: i64,
) -> Result<(Vec<ai_core::forwarding::SignedRouteEnvelope>, bool), String> {
    if let Some(query) = &request.discovery_query {
        const MAX_DISCOVERY_SCAN: usize = 1_000;
        let routes = route_store.all_candidate_envelopes(now, MAX_DISCOVERY_SCAN)?;
        let scan_limited = routes.len() == MAX_DISCOVERY_SCAN;
        let matched = routes
            .into_iter()
            .filter(|envelope| {
                let route = &envelope.announcement.announcement;
                query
                    .match_route(&route.service_name, &route.capabilities, &route.constraints)
                    .is_some()
            })
            .collect();
        Ok((matched, scan_limited))
    } else {
        Ok((
            route_store.candidate_envelopes(&request.service_name, now)?,
            false,
        ))
    }
}

async fn query_neighbour(
    peer: PeerRecord,
    local_peer_id: &str,
    local_signer: Arc<PeerSigningKey>,
    sessions: Arc<PeerSessions>,
    crypto_registry: Arc<PeerCryptoRegistry>,
    client_config: Arc<ClientConfig>,
    request: ai_core::federated_resolution::FederatedResolveRequest,
) -> Result<FederatedResolveResponse, String> {
    timeout(
        Duration::from_millis(MAX_FEDERATED_NEIGHBOUR_TIMEOUT_MS),
        async {
            let mut channel = connect_and_authenticate_peer(
                &peer,
                local_peer_id,
                &local_signer,
                &sessions,
                &crypto_registry,
                client_config,
                unix_now_secs(),
            )
            .await?;
            write_peer_frame(
                channel.stream_mut(),
                &PeerWireMessage::FederatedResolveRequest(request.clone()),
            )
            .await?;
            let message = read_peer_frame(channel.stream_mut()).await?;
            let PeerWireMessage::FederatedResolveResponse(response) = message else {
                return Err("peer returned an unexpected federated response".into());
            };
            response.validate_for_request(&request, &peer.peer_id)?;
            Ok(response)
        },
    )
    .await
    .map_err(|_| "federated neighbour query timed out".to_string())?
}

/// Query active approved neighbours for their locally published agent descriptors.
/// Responses are signature-verified and persisted with the immediate advertiser as provenance.
pub async fn search_agent_descriptors_from_neighbours(
    query: ai_core::agent_discovery::AgentDiscoveryQuery,
    limit: usize,
    local_peer_id: &str,
    local_signer: Arc<PeerSigningKey>,
    peer_store: Arc<PeerStore>,
    imported_store: Arc<ImportedAgentDescriptorStore>,
    neighbour_store: Arc<NeighbourStore>,
    sessions: Arc<PeerSessions>,
    crypto_registry: Arc<PeerCryptoRegistry>,
    client_config: Arc<ClientConfig>,
) -> Result<(bool, Vec<NeighbourResolveError>), String> {
    let request = AgentFederatedSearchRequest {
        protocol_version: AGENT_FEDERATED_SEARCH_PROTOCOL_VERSION,
        query,
        limit,
    };
    request.validate_bounds()?;

    let peers = peer_store.list()?;
    neighbour_store.refresh(&peers, local_peer_id, unix_now_secs())?;
    let active_ids = neighbour_store
        .list()?
        .into_iter()
        .filter(|record| record.active)
        .map(|record| record.peer_id)
        .collect::<std::collections::HashSet<_>>();
    let mut eligible = peers
        .into_iter()
        .filter(|peer| {
            peer.status == PeerStatus::Approved
                && peer.permissions.import_agent_descriptors
                && active_ids.contains(&peer.peer_id)
        })
        .collect::<Vec<_>>();
    eligible.sort_by(|left, right| left.peer_id.cmp(&right.peer_id));
    let mut partial = eligible.len() > MAX_FEDERATED_RESOLVE_FANOUT;
    eligible.truncate(MAX_FEDERATED_RESOLVE_FANOUT);

    let mut pending = JoinSet::new();
    for peer in eligible {
        let peer_id = peer.peer_id.clone();
        let request = request.clone();
        let local_id = local_peer_id.to_string();
        let signer = local_signer.clone();
        let peer_sessions = sessions.clone();
        let registry = crypto_registry.clone();
        let config = client_config.clone();
        pending.spawn(async move {
            let result = timeout(
                Duration::from_millis(MAX_FEDERATED_NEIGHBOUR_TIMEOUT_MS),
                async move {
                    let mut channel = connect_and_authenticate_peer(
                        &peer,
                        &local_id,
                        &signer,
                        &peer_sessions,
                        &registry,
                        config,
                        unix_now_secs(),
                    )
                    .await?;
                    write_peer_frame(
                        channel.stream_mut(),
                        &PeerWireMessage::AgentFederatedSearchRequest(request),
                    )
                    .await?;
                    let message: PeerWireMessage = read_peer_frame(channel.stream_mut()).await?;
                    match message {
                        PeerWireMessage::AgentFederatedSearchResponse(response) => {
                            response.validate_bounds()?;
                            Ok::<AgentFederatedSearchResponse, String>(response)
                        }
                        _ => Err(
                            "peer returned an unexpected response to federated agent search".into(),
                        ),
                    }
                },
            )
            .await
            .map_err(|_| "federated agent-search neighbour timed out".to_string())
            .and_then(|result| result);
            (peer_id, result)
        });
    }

    let mut errors = Vec::new();
    while let Some(joined) = pending.join_next().await {
        let (peer_id, result) =
            joined.map_err(|error| format!("federated agent-search task failed: {error}"))?;
        match result {
            Ok(response) => {
                let Some(current_peer) = peer_store.get(&peer_id)? else {
                    partial = true;
                    push_error(
                        &mut errors,
                        &peer_id,
                        "peer was removed during agent search",
                    );
                    continue;
                };
                if current_peer.status != PeerStatus::Approved
                    || !current_peer.permissions.import_agent_descriptors
                {
                    partial = true;
                    push_error(
                        &mut errors,
                        &peer_id,
                        "peer approval or import permission changed during agent search",
                    );
                    continue;
                }
                if response.truncated {
                    partial = true;
                    push_error(
                        &mut errors,
                        &peer_id,
                        "peer returned a bounded, truncated result set",
                    );
                }
                let mut rejected = false;
                for signed in response.descriptors {
                    if let Err(reason) = imported_store.import_descriptor(
                        &signed,
                        &current_peer,
                        &crypto_registry,
                        unix_now_secs(),
                    ) {
                        rejected = true;
                        push_error(&mut errors, &peer_id, &reason);
                    }
                }
                if rejected {
                    partial = true;
                }
            }
            Err(reason) => {
                partial = true;
                push_error(&mut errors, &peer_id, &reason);
            }
        }
    }
    Ok((partial, errors))
}

fn push_error(errors: &mut Vec<NeighbourResolveError>, peer_id: &str, reason: &str) {
    if errors.len() >= MAX_FEDERATED_RESOLVE_ERRORS {
        return;
    }
    let reason = reason.chars().take(256).collect::<String>();
    errors.push(NeighbourResolveError {
        peer_id: peer_id.chars().take(128).collect(),
        reason,
    });
}

fn enforce_response_frame_limit(response: &mut FederatedResolveResponse) -> Result<(), String> {
    while serde_json::to_vec(&PeerWireMessage::FederatedResolveResponse(response.clone()))
        .map_err(|error| error.to_string())?
        .len()
        > crate::peer_transport::MAX_PEER_EXCHANGE_FRAME_BYTES
    {
        if response.routes.pop().is_none() {
            return Err("federated response metadata exceeds the peer frame limit".into());
        }
        response.partial = true;
    }
    Ok(())
}

fn coordinator_error(error: CoordinatorError) -> String {
    match error {
        CoordinatorError::Expired => "federated request expired".into(),
        CoordinatorError::ConflictingRequestId => "conflicting federated request ID".into(),
        CoordinatorError::CapacityExceeded => "federated request capacity exceeded".into(),
        CoordinatorError::WaiterCapacityExceeded => {
            "federated request waiter limit exceeded".into()
        }
        CoordinatorError::LockPoisoned => "federated request coordinator lock poisoned".into(),
    }
}

fn wait_error(error: WaitError) -> String {
    match error {
        WaitError::Expired => "federated request expired while waiting".into(),
        WaitError::LeaderAbandoned => "federated request leader abandoned execution".into(),
    }
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod network_tests {
    use super::*;
    use crate::{
        federated_resolution::FederatedResolveCoordinator,
        imported_agent_descriptor_store::ImportedAgentDescriptorStore,
        membership_store::MembershipStore,
        neighbour_store::NeighbourStore,
        peer_sessions::PeerSessions,
        peer_store::PeerStore,
        peer_transport::{hybrid_crypto_provider, respond_peer_handshake, tls_acceptor},
        route_exchange::handle_inbound_route_exchange,
        route_store::RouteStore,
    };
    use ai_core::{
        peer::{PeerPermissions, PeerRecord, PeerStatus},
        peer_crypto::{PeerCryptoRegistry, PeerSigningKey},
        routing::{RouteAnnouncement, SignedRouteAnnouncement},
    };
    use rcgen::generate_simple_self_signed;
    use rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::PrivateKeyDer};
    use std::{
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    };
    use tempfile::tempdir;
    use tokio::net::TcpListener;
    use uuid::Uuid;

    fn now_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }

    fn peer_record(peer_id: &str, key: &PeerSigningKey, endpoint: String) -> PeerRecord {
        PeerRecord {
            peer_id: peer_id.into(),
            signature_algorithm: key.algorithm().into(),
            public_key: key.public_key_hex().unwrap(),
            endpoint,
            status: PeerStatus::Approved,
            permissions: PeerPermissions::default(),
            max_imported_routes: 100,
            created_at: 1,
            updated_at: 1,
        }
    }

    fn test_tls_configs() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
        let certified = generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let certificate = certified.cert.der().clone();
        let private_key = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();

        let server = ServerConfig::builder_with_provider(hybrid_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private_key)
            .unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let client = ClientConfig::builder_with_provider(hybrid_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        (Arc::new(server), Arc::new(client))
    }

    /// Exercises a real TCP + hybrid TLS + mutual peer-authentication exchange.
    /// Node A has a local route that fails the requested region constraint.
    /// It must still query node B and return B's capability match.
    #[tokio::test]
    async fn two_node_federation_discovers_remote_capability_with_local_nonmatch() {
        let directory = tempdir().unwrap();
        let now = now_secs();
        let registry = Arc::new(PeerCryptoRegistry::with_ed25519());
        let signer_a =
            Arc::new(PeerSigningKey::from_secret(&registry, "ed25519", vec![0x41; 32]).unwrap());
        let signer_b =
            Arc::new(PeerSigningKey::from_secret(&registry, "ed25519", vec![0x42; 32]).unwrap());
        let signer_c =
            Arc::new(PeerSigningKey::from_secret(&registry, "ed25519", vec![0x43; 32]).unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_address = listener.local_addr().unwrap();
        let peer_b = peer_record(
            "node-b",
            &signer_b,
            format!("https://127.0.0.1:{}", peer_address.port()),
        );
        let peer_a = peer_record("node-a", &signer_a, "https://localhost:1".into());
        // A second approved neighbour is deliberately unreachable. Its failure
        // must be reported as partial while the healthy neighbour's route survives.
        let peer_c = peer_record("node-c", &signer_c, "https://127.0.0.1:1".into());
        let signer_d =
            Arc::new(PeerSigningKey::from_secret(&registry, "ed25519", vec![0x44; 32]).unwrap());
        let signer_e =
            Arc::new(PeerSigningKey::from_secret(&registry, "ed25519", vec![0x45; 32]).unwrap());
        let peer_d = peer_record("node-d", &signer_d, "https://127.0.0.1:2".into());
        let peer_e = peer_record("node-e", &signer_e, "https://127.0.0.1:3".into());

        let peer_store_a =
            Arc::new(PeerStore::open(&directory.path().join("node-a-peers.sqlite3")).unwrap());
        let peer_store_b =
            Arc::new(PeerStore::open(&directory.path().join("node-b-peers.sqlite3")).unwrap());
        peer_store_a.insert(&peer_b).unwrap();
        peer_store_a.insert(&peer_c).unwrap();
        peer_store_a.insert(&peer_d).unwrap();
        peer_store_a.insert(&peer_e).unwrap();
        peer_store_b.insert(&peer_a).unwrap();

        let route_store_a =
            Arc::new(RouteStore::open(&directory.path().join("node-a-routes.sqlite3")).unwrap());
        let route_store_b =
            Arc::new(RouteStore::open(&directory.path().join("node-b-routes.sqlite3")).unwrap());
        let neighbour_store_a = Arc::new(
            NeighbourStore::open(&directory.path().join("node-a-neighbours.sqlite3")).unwrap(),
        );
        let neighbour_store_b = Arc::new(
            NeighbourStore::open(&directory.path().join("node-b-neighbours.sqlite3")).unwrap(),
        );
        let membership_store_b = Arc::new(
            MembershipStore::open(&directory.path().join("node-b-membership.sqlite3")).unwrap(),
        );
        neighbour_store_a
            .refresh(&[peer_b.clone(), peer_c, peer_d, peer_e], "node-a", now)
            .unwrap();
        neighbour_store_b
            .refresh(std::slice::from_ref(&peer_a), "node-b", now)
            .unwrap();

        let announcement = RouteAnnouncement {
            route_id: Uuid::new_v4(),
            service_name: "weather.lookup".into(),
            endpoint: "https://weather.example.test/mcp".into(),
            capabilities: vec!["weather".into()],
            constraints: serde_json::json!({"region":"global"}),
            origin_id: "node-b".into(),
            origin_signature_algorithm: signer_b.algorithm().into(),
            origin_public_key: signer_b.public_key_hex().unwrap(),
            sequence: 1,
            issued_at: now,
            expires_at: now + 3600,
        };
        let signed = SignedRouteAnnouncement::sign_with(announcement, &signer_b).unwrap();
        route_store_b.apply_announcement(&signed, now).unwrap();

        let local_announcement = RouteAnnouncement {
            route_id: Uuid::new_v4(),
            service_name: "weather.lookup".into(),
            endpoint: "https://local-weather.example.test/mcp".into(),
            capabilities: vec!["weather".into()],
            constraints: serde_json::json!({"region":"local"}),
            origin_id: "node-a".into(),
            origin_signature_algorithm: signer_a.algorithm().into(),
            origin_public_key: signer_a.public_key_hex().unwrap(),
            sequence: 1,
            issued_at: now,
            expires_at: now + 3600,
        };
        let local_signed =
            SignedRouteAnnouncement::sign_with(local_announcement, &signer_a).unwrap();
        route_store_a
            .apply_announcement(&local_signed, now)
            .unwrap();
        assert_eq!(
            route_store_a
                .candidate_envelopes("weather.lookup", now)
                .unwrap()
                .len(),
            1,
            "origin node should begin with its own local route"
        );

        let (server_config, client_config) = test_tls_configs();
        let sessions_b = Arc::new(PeerSessions::new());
        let coordinator_b = Arc::new(FederatedResolveCoordinator::new());
        let server_peer_store = peer_store_b.clone();
        let server_route_store = route_store_b.clone();
        let server_membership_store = membership_store_b.clone();
        let server_neighbour_store = neighbour_store_b.clone();
        let server_registry = registry.clone();
        let server_signer = signer_b.clone();
        let server_sessions = sessions_b.clone();
        let server_coordinator = coordinator_b.clone();

        let server_client_config = client_config.clone();
        let server_agent_descriptor_store = Arc::new(
            crate::agent_descriptor_store::AgentDescriptorStore::open(
                &directory.path().join("server-b-agent-descriptors.sqlite3"),
            )
            .unwrap(),
        );
        let server_imported_agent_store = Arc::new(
            ImportedAgentDescriptorStore::open(
                &directory.path().join("node-b-imported-agents.sqlite3"),
            )
            .unwrap(),
        );
        let server_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = tls_acceptor(server_config).accept(socket).await.unwrap();
            let channel = respond_peer_handshake(
                tls,
                "node-b",
                &server_signer,
                &server_peer_store,
                &server_registry,
                unix_now_secs(),
            )
            .await
            .unwrap();
            handle_inbound_route_exchange(
                channel,
                server_peer_store,
                server_route_store,
                server_membership_store,
                server_agent_descriptor_store,
                server_imported_agent_store,
                server_registry,
                "node-b",
                server_signer,
                server_neighbour_store,
                server_sessions,
                Some(server_client_config),
                server_coordinator,
            )
            .await
            .unwrap();
        });

        let response = resolve_discovery_from_origin(
            ai_core::route_discovery::RouteDiscoveryQuery {
                capabilities: vec!["weather".into()],
                constraints: Some(serde_json::json!({"region":"global"})),
                q: Some("weather".into()),
                ..Default::default()
            },
            10,
            "node-a",
            signer_a,
            peer_store_a,
            route_store_a.clone(),
            neighbour_store_a,
            Arc::new(PeerSessions::new()),
            registry.clone(),
            client_config,
            Arc::new(FederatedResolveCoordinator::new()),
        )
        .await
        .unwrap();

        server_task.await.unwrap();

        assert_eq!(
            response.routes.len(),
            1,
            "federated discovery should return only the remote capability/constraint match; partial={}, neighbour_errors={:?}",
            response.partial,
            response.neighbour_errors
        );
        let origins: Vec<&str> = response
            .routes
            .iter()
            .map(|route| route.announcement.announcement.origin_id.as_str())
            .collect();
        assert!(!origins.contains(&"node-a"));
        assert!(origins.contains(&"node-b"));
        assert!(
            response
                .routes
                .iter()
                .all(|route| route.announcement.announcement.service_name == "weather.lookup")
        );
        assert!(
            response.partial,
            "failed neighbour must mark response partial"
        );
        assert!(
            response
                .neighbour_errors
                .iter()
                .any(|error| error.peer_id == "node-c"),
            "failed neighbour must be represented in the response errors"
        );
        assert!(
            response
                .neighbour_errors
                .iter()
                .all(|error| error.peer_id != "node-e"),
            "fan-out limit must prevent querying neighbours beyond the configured bound"
        );
        assert!(
            response.neighbour_errors.len()
                <= ai_core::federated_resolution::MAX_FEDERATED_RESOLVE_FANOUT,
            "neighbour errors must remain bounded by the fan-out limit"
        );
        for route in &response.routes {
            route.verify().unwrap();
        }

        let imported = route_store_a
            .candidate_envelopes("weather.lookup", now_secs())
            .unwrap();
        assert_eq!(imported.len(), 2);
        assert!(
            imported
                .iter()
                .any(|route| route.announcement.announcement.origin_id == "node-a")
        );
        assert!(
            imported
                .iter()
                .any(|route| route.announcement.announcement.origin_id == "node-b")
        );
    }

    /// Exercises recursive federation across A -> B -> C. The matching route
    /// exists only on C; B must query C, validate/import the signed route, and
    /// return a forwarding envelope to A over the authenticated A-B channel.
    #[tokio::test]
    async fn three_node_federation_resolves_a_route_from_a_transitive_peer() {
        let directory = tempdir().unwrap();
        let now = now_secs();
        let registry = Arc::new(PeerCryptoRegistry::with_ed25519());
        let signer_a =
            Arc::new(PeerSigningKey::from_secret(&registry, "ed25519", vec![0x51; 32]).unwrap());
        let signer_b =
            Arc::new(PeerSigningKey::from_secret(&registry, "ed25519", vec![0x52; 32]).unwrap());
        let signer_c =
            Arc::new(PeerSigningKey::from_secret(&registry, "ed25519", vec![0x53; 32]).unwrap());

        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address_b = listener_b.local_addr().unwrap();
        let listener_c = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address_c = listener_c.local_addr().unwrap();

        let peer_a_at_b = peer_record("node-a", &signer_a, "https://127.0.0.1:1".into());
        let peer_b_at_a = peer_record(
            "node-b",
            &signer_b,
            format!("https://127.0.0.1:{}", address_b.port()),
        );
        let peer_c_at_b = peer_record(
            "node-c",
            &signer_c,
            format!("https://127.0.0.1:{}", address_c.port()),
        );
        let peer_b_at_c = peer_record("node-b", &signer_b, "https://127.0.0.1:2".into());

        let peer_store_a =
            Arc::new(PeerStore::open(&directory.path().join("three-a-peers.sqlite3")).unwrap());
        let peer_store_b =
            Arc::new(PeerStore::open(&directory.path().join("three-b-peers.sqlite3")).unwrap());
        let peer_store_c =
            Arc::new(PeerStore::open(&directory.path().join("three-c-peers.sqlite3")).unwrap());
        peer_store_a.insert(&peer_b_at_a).unwrap();
        peer_store_b.insert(&peer_a_at_b).unwrap();
        peer_store_b.insert(&peer_c_at_b).unwrap();
        peer_store_c.insert(&peer_b_at_c).unwrap();

        let route_store_a =
            Arc::new(RouteStore::open(&directory.path().join("three-a-routes.sqlite3")).unwrap());
        let route_store_b =
            Arc::new(RouteStore::open(&directory.path().join("three-b-routes.sqlite3")).unwrap());
        let route_store_c =
            Arc::new(RouteStore::open(&directory.path().join("three-c-routes.sqlite3")).unwrap());

        let neighbour_store_a = Arc::new(
            NeighbourStore::open(&directory.path().join("three-a-neighbours.sqlite3")).unwrap(),
        );
        let neighbour_store_b = Arc::new(
            NeighbourStore::open(&directory.path().join("three-b-neighbours.sqlite3")).unwrap(),
        );
        let membership_store_b = Arc::new(
            MembershipStore::open(&directory.path().join("three-b-membership.sqlite3")).unwrap(),
        );
        let neighbour_store_c = Arc::new(
            NeighbourStore::open(&directory.path().join("three-c-neighbours.sqlite3")).unwrap(),
        );
        neighbour_store_a
            .refresh(std::slice::from_ref(&peer_b_at_a), "node-a", now)
            .unwrap();
        neighbour_store_b
            .refresh(&[peer_a_at_b.clone(), peer_c_at_b.clone()], "node-b", now)
            .unwrap();
        neighbour_store_c
            .refresh(std::slice::from_ref(&peer_b_at_c), "node-c", now)
            .unwrap();

        let announcement = RouteAnnouncement {
            route_id: Uuid::new_v4(),
            service_name: "weather.lookup".into(),
            endpoint: "https://weather.example.test/mcp".into(),
            capabilities: vec!["weather".into()],
            constraints: serde_json::json!({"region":"global"}),
            origin_id: "node-c".into(),
            origin_signature_algorithm: signer_c.algorithm().into(),
            origin_public_key: signer_c.public_key_hex().unwrap(),
            sequence: 1,
            issued_at: now,
            expires_at: now + 3600,
        };
        let signed = SignedRouteAnnouncement::sign_with(announcement, &signer_c).unwrap();
        route_store_c.apply_announcement(&signed, now).unwrap();

        assert!(
            route_store_a
                .candidate_envelopes("weather.lookup", now)
                .unwrap()
                .is_empty()
        );
        assert!(
            route_store_b
                .candidate_envelopes("weather.lookup", now)
                .unwrap()
                .is_empty()
        );

        let (server_config, client_config) = test_tls_configs();
        let sessions_b = Arc::new(PeerSessions::new());
        let sessions_c = Arc::new(PeerSessions::new());
        let coordinator_b = Arc::new(FederatedResolveCoordinator::new());
        let coordinator_c = Arc::new(FederatedResolveCoordinator::new());

        let c_membership_store = Arc::new(
            MembershipStore::open(&directory.path().join("node-c-membership.sqlite3")).unwrap(),
        );
        let c_peer_store = peer_store_c.clone();
        let c_route_store = route_store_c.clone();
        let c_membership_store_task = c_membership_store.clone();
        let c_neighbour_store = neighbour_store_c.clone();
        let c_registry = registry.clone();
        let c_signer = signer_c.clone();
        let c_sessions = sessions_c.clone();
        let c_coordinator = coordinator_c.clone();
        let c_server_config = server_config.clone();
        let c_client_config = client_config.clone();
        let c_agent_descriptor_store = Arc::new(
            crate::agent_descriptor_store::AgentDescriptorStore::open(
                &directory.path().join("node-c-agent-descriptors.sqlite3"),
            )
            .unwrap(),
        );
        let c_imported_agent_store = Arc::new(
            ImportedAgentDescriptorStore::open(
                &directory.path().join("three-c-imported-agents.sqlite3"),
            )
            .unwrap(),
        );
        let c_task = tokio::spawn(async move {
            let (socket, _) = listener_c.accept().await.unwrap();
            let tls = tls_acceptor(c_server_config).accept(socket).await.unwrap();
            let channel = respond_peer_handshake(
                tls,
                "node-c",
                &c_signer,
                &c_peer_store,
                &c_registry,
                unix_now_secs(),
            )
            .await
            .unwrap();
            handle_inbound_route_exchange(
                channel,
                c_peer_store,
                c_route_store,
                c_membership_store_task,
                c_agent_descriptor_store,
                c_imported_agent_store,
                c_registry,
                "node-c",
                c_signer,
                c_neighbour_store,
                c_sessions,
                Some(c_client_config),
                c_coordinator,
            )
            .await
            .unwrap();
        });

        let b_peer_store = peer_store_b.clone();
        let b_route_store = route_store_b.clone();
        let b_membership_store = membership_store_b.clone();
        let b_neighbour_store = neighbour_store_b.clone();
        let b_registry = registry.clone();
        let b_signer = signer_b.clone();
        let b_sessions = sessions_b.clone();
        let b_coordinator = coordinator_b.clone();
        let b_server_config = server_config.clone();
        let b_client_config = client_config.clone();
        let b_agent_descriptor_store = Arc::new(
            crate::agent_descriptor_store::AgentDescriptorStore::open(
                &directory.path().join("node-b-agent-descriptors.sqlite3"),
            )
            .unwrap(),
        );
        let b_imported_agent_store = Arc::new(
            ImportedAgentDescriptorStore::open(
                &directory.path().join("three-b-imported-agents.sqlite3"),
            )
            .unwrap(),
        );
        let b_task = tokio::spawn(async move {
            let (socket, _) = listener_b.accept().await.unwrap();
            let tls = tls_acceptor(b_server_config).accept(socket).await.unwrap();
            let channel = respond_peer_handshake(
                tls,
                "node-b",
                &b_signer,
                &b_peer_store,
                &b_registry,
                unix_now_secs(),
            )
            .await
            .unwrap();
            handle_inbound_route_exchange(
                channel,
                b_peer_store,
                b_route_store,
                b_membership_store,
                b_agent_descriptor_store,
                b_imported_agent_store,
                b_registry,
                "node-b",
                b_signer,
                b_neighbour_store,
                b_sessions,
                Some(b_client_config),
                b_coordinator,
            )
            .await
            .unwrap();
        });

        let response = resolve_discovery_from_origin(
            ai_core::route_discovery::RouteDiscoveryQuery {
                capabilities: vec!["weather".into()],
                constraints: Some(serde_json::json!({"region":"global"})),
                q: Some("weather".into()),
                ..Default::default()
            },
            10,
            "node-a",
            signer_a,
            peer_store_a,
            route_store_a.clone(),
            neighbour_store_a,
            Arc::new(PeerSessions::new()),
            registry,
            client_config,
            Arc::new(FederatedResolveCoordinator::new()),
        )
        .await
        .unwrap();

        b_task.await.unwrap();
        c_task.await.unwrap();

        assert_eq!(response.routes.len(), 1);
        let envelope = &response.routes[0];
        assert_eq!(envelope.announcement.announcement.origin_id, "node-c");
        assert_eq!(
            envelope.announcement.announcement.service_name,
            "weather.lookup"
        );
        envelope.verify().unwrap();

        let imported = route_store_a
            .candidate_envelopes("weather.lookup", now_secs())
            .unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].announcement.announcement.origin_id, "node-c");
        imported[0].verify().unwrap();

        let node_b_imported = route_store_b
            .candidate_envelopes("weather.lookup", now_secs())
            .unwrap();
        assert_eq!(node_b_imported.len(), 1);
        assert_eq!(
            node_b_imported[0].announcement.announcement.origin_id,
            "node-c"
        );
    }

    /// Exercises agent-descriptor search over real TCP, hybrid TLS and mutual peer authentication.
    /// The matching agent exists only as a locally published descriptor on node B.
    #[tokio::test]
    async fn two_node_agent_federated_search_imports_remote_descriptor_with_provenance() {
        use ai_core::agent_descriptor::{
            AGENT_DESCRIPTOR_VERSION, AgentCapability, AgentDescriptor, AgentInterface,
            SignedAgentDescriptor,
        };

        let directory = tempdir().unwrap();
        let now = now_secs();
        let registry = Arc::new(PeerCryptoRegistry::with_ed25519());
        let signer_a =
            Arc::new(PeerSigningKey::from_secret(&registry, "ed25519", vec![0x61; 32]).unwrap());
        let signer_b =
            Arc::new(PeerSigningKey::from_secret(&registry, "ed25519", vec![0x62; 32]).unwrap());
        let agent_signer =
            PeerSigningKey::from_secret(&registry, "ed25519", vec![0x63; 32]).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_address = listener.local_addr().unwrap();

        let mut peer_b_at_a = peer_record(
            "node-b",
            &signer_b,
            format!("https://127.0.0.1:{}", peer_address.port()),
        );
        peer_b_at_a.permissions.import_agent_descriptors = true;

        let signer_c =
            Arc::new(PeerSigningKey::from_secret(&registry, "ed25519", vec![0x64; 32]).unwrap());
        let mut unavailable_peer = peer_record("node-c", &signer_c, "https://127.0.0.1:1".into());
        unavailable_peer.permissions.import_agent_descriptors = true;

        let mut peer_a_at_b = peer_record("node-a", &signer_a, "https://localhost:1".into());
        peer_a_at_b.permissions.export_agent_descriptors = true;

        let peer_store_a =
            Arc::new(PeerStore::open(&directory.path().join("agent-a-peers.sqlite3")).unwrap());
        let peer_store_b =
            Arc::new(PeerStore::open(&directory.path().join("agent-b-peers.sqlite3")).unwrap());
        peer_store_a.insert(&peer_b_at_a).unwrap();
        peer_store_a.insert(&unavailable_peer).unwrap();
        peer_store_b.insert(&peer_a_at_b).unwrap();

        let route_store_b =
            Arc::new(RouteStore::open(&directory.path().join("agent-b-routes.sqlite3")).unwrap());
        let neighbour_store_a = Arc::new(
            NeighbourStore::open(&directory.path().join("agent-a-neighbours.sqlite3")).unwrap(),
        );
        let neighbour_store_b = Arc::new(
            NeighbourStore::open(&directory.path().join("agent-b-neighbours.sqlite3")).unwrap(),
        );
        let membership_store_b = Arc::new(
            MembershipStore::open(&directory.path().join("agent-b-membership.sqlite3")).unwrap(),
        );
        neighbour_store_a
            .refresh(
                &[peer_b_at_a.clone(), unavailable_peer.clone()],
                "node-a",
                now,
            )
            .unwrap();

        let agent_descriptor_store_b = Arc::new(
            crate::agent_descriptor_store::AgentDescriptorStore::open(
                &directory.path().join("agent-b-local-descriptors.sqlite3"),
            )
            .unwrap(),
        );
        let descriptor = AgentDescriptor {
            protocol_version: AGENT_DESCRIPTOR_VERSION,
            agent_id: "agent:remote:market-research".into(),
            name: "Remote Market Research Agent".into(),
            description: Some("Researches commodity markets and pricing".into()),
            capabilities: vec![AgentCapability {
                name: "market-research".into(),
                description: Some("Researches markets".into()),
            }],
            interfaces: vec![AgentInterface {
                protocol: "mcp".into(),
                endpoint: "https://agent.example.test/mcp".into(),
            }],
            metadata: serde_json::json!({"node":"node-b"}),
            expires_at: Some((now + 3600) as u64),
        };
        let signed = SignedAgentDescriptor::sign(descriptor, &agent_signer).unwrap();
        agent_descriptor_store_b
            .register_identity(&crate::agent_descriptor_store::AgentIdentityBinding {
                agent_id: signed.descriptor.agent_id.clone(),
                signature_algorithm: signed.signature_algorithm.clone(),
                public_key: signed.public_key.clone(),
            })
            .unwrap();
        agent_descriptor_store_b
            .put_descriptor(&signed.descriptor.agent_id, &signed)
            .unwrap();

        let imported_agent_store_a = Arc::new(
            ImportedAgentDescriptorStore::open(
                &directory
                    .path()
                    .join("agent-a-imported-descriptors.sqlite3"),
            )
            .unwrap(),
        );
        let imported_agent_store_b = Arc::new(
            ImportedAgentDescriptorStore::open(
                &directory
                    .path()
                    .join("agent-b-imported-descriptors.sqlite3"),
            )
            .unwrap(),
        );

        let (server_config, client_config) = test_tls_configs();
        let server_peer_store = peer_store_b.clone();
        let server_route_store = route_store_b;
        let server_membership_store = membership_store_b;
        let server_neighbour_store = neighbour_store_b;
        let server_registry = registry.clone();
        let server_signer = signer_b.clone();
        let server_agent_store = agent_descriptor_store_b;
        let server_imported_store = imported_agent_store_b;
        let server_client_config = client_config.clone();

        let server_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = tls_acceptor(server_config).accept(socket).await.unwrap();
            let channel = respond_peer_handshake(
                tls,
                "node-b",
                &server_signer,
                &server_peer_store,
                &server_registry,
                unix_now_secs(),
            )
            .await
            .unwrap();
            handle_inbound_route_exchange(
                channel,
                server_peer_store,
                server_route_store,
                server_membership_store,
                server_agent_store,
                server_imported_store,
                server_registry,
                "node-b",
                server_signer,
                server_neighbour_store,
                Arc::new(PeerSessions::new()),
                Some(server_client_config),
                Arc::new(FederatedResolveCoordinator::new()),
            )
            .await
            .unwrap();
        });

        let (partial, errors) = search_agent_descriptors_from_neighbours(
            ai_core::agent_discovery::AgentDiscoveryQuery {
                capability: Some("market-research".into()),
                text: Some("commodity".into()),
            },
            20,
            "node-a",
            signer_a,
            peer_store_a,
            imported_agent_store_a.clone(),
            neighbour_store_a,
            Arc::new(PeerSessions::new()),
            registry.clone(),
            client_config,
        )
        .await
        .unwrap();

        server_task.await.unwrap();

        assert!(partial, "unavailable neighbour must mark results partial");
        assert!(
            errors.iter().any(|error| error.peer_id == "node-c"),
            "unavailable neighbour must be identified in the error metadata: {errors:?}"
        );
        let eligible = imported_agent_store_a
            .list_eligible(&[peer_b_at_a, unavailable_peer], &registry, now_secs())
            .unwrap();
        assert_eq!(eligible.len(), 1);
        assert_eq!(
            eligible[0].signed_descriptor.descriptor.agent_id,
            "agent:remote:market-research"
        );
        assert_eq!(eligible[0].advertiser_peer_id, "node-b");
        eligible[0].signed_descriptor.verify(&registry).unwrap();
    }
}
