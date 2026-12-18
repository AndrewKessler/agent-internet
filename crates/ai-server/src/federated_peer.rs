//! Bounded recursive federated route resolution over authenticated peer channels.

use crate::{
    federated_resolution::{BeginResult, CoordinatorError, FederatedResolveCoordinator, WaitError},
    neighbour_store::NeighbourStore,
    peer_sessions::PeerSessions,
    peer_store::PeerStore,
    peer_transport::{
        AuthenticatedPeerChannel, connect_and_authenticate_peer, read_peer_frame, write_peer_frame,
    },
    peer_wire::PeerWireMessage,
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
    local_peer_id: &str,
    local_signer: Arc<PeerSigningKey>,
    peer_store: Arc<PeerStore>,
    route_store: Arc<RouteStore>,
    neighbour_store: Arc<NeighbourStore>,
    sessions: Arc<PeerSessions>,
    crypto_registry: Arc<PeerCryptoRegistry>,
    client_config: Arc<ClientConfig>,
) -> Result<FederatedResolveResponse, String> {
    let mut routes = route_store.candidate_envelopes(&request.service_name, unix_now_secs())?;
    let mut partial = false;
    let mut neighbour_errors = Vec::new();

    if routes.is_empty() {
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

        routes = route_store.candidate_envelopes(&request.service_name, unix_now_secs())?;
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
        protocol_version: ai_core::federated_resolution::FEDERATED_RESOLVE_PROTOCOL_VERSION,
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
    let local_candidates = route_store
        .candidate_envelopes(&request.service_name, now_secs)?
        .into_iter()
        .filter(|route| route.immediate_advertiser().0 != upstream_peer_id)
        .collect::<Vec<_>>();

    if local_candidates.is_empty() && forwarded.remaining_hops > 0 {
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
                    }
                }
            }
        } else {
            partial = true;
        }
    }

    let mut candidates = if local_candidates.is_empty() {
        route_store
            .candidate_envelopes(&request.service_name, unix_now_secs())?
            .into_iter()
            .filter(|route| route.immediate_advertiser().0 != upstream_peer_id)
            .collect::<Vec<_>>()
    } else {
        local_candidates
    };
    candidates.sort_by(|left, right| {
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
    candidates.dedup_by(|left, right| {
        left.announcement.announcement.route_id == right.announcement.announcement.route_id
            && left.announcement.announcement.origin_id == right.announcement.announcement.origin_id
    });
    candidates.truncate(usize::from(request.max_results));

    let mut routes = Vec::with_capacity(candidates.len());
    for envelope in candidates {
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
            routes.push(envelope);
        } else {
            match envelope.append_hop_with(local_peer_id, &local_signer) {
                Ok(forwarded_envelope) => routes.push(forwarded_envelope),
                Err(_) => partial = true,
            }
        }
    }

    let mut response = FederatedResolveResponse {
        protocol_version: ai_core::federated_resolution::FEDERATED_RESOLVE_PROTOCOL_VERSION,
        request_id: request.request_id,
        responder_id: local_peer_id.to_string(),
        response_path: forwarded.visited_nodes,
        routes,
        partial: partial || !neighbour_errors.is_empty(),
        neighbour_errors,
    };
    enforce_response_frame_limit(&mut response)?;
    Ok(response)
}

async fn query_neighbour(
    peer: PeerRecord,
    local_peer_id: &str,
    local_signer: Arc<PeerSigningKey>,
    sessions: Arc<PeerSessions>,
    crypto_registry: Arc<PeerCryptoRegistry>,
    client_config: Arc<ClientConfig>,
    request: FederatedResolveRequest,
) -> Result<FederatedResolveResponse, String> {
    let remaining_ms = request.deadline_at_ms.saturating_sub(unix_now_ms());
    if remaining_ms <= 0 {
        return Err("federated request deadline expired".into());
    }
    let timeout_ms = remaining_ms.min(MAX_FEDERATED_NEIGHBOUR_TIMEOUT_MS as i64) as u64;
    timeout(Duration::from_millis(timeout_ms), async {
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
        let message: PeerWireMessage = read_peer_frame(channel.stream_mut()).await?;
        let response = match message {
            PeerWireMessage::FederatedResolveResponse(response) => response,
            _ => {
                return Err("peer returned the wrong message type for federated resolution".into());
            }
        };
        response.validate_for_request(&request, &peer.peer_id)?;
        Ok(response)
    })
    .await
    .map_err(|_| "federated neighbour query timed out".to_string())?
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
