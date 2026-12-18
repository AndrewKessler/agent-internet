//! Authenticated route exchange over hybrid TLS peer channels.

use crate::{
    peer_sessions::PeerSessions,
    peer_store::PeerStore,
    peer_transport::{
        AuthenticatedPeerChannel, connect_and_authenticate_peer, read_peer_frame,
        respond_peer_handshake, tls_acceptor, write_peer_frame,
    },
    route_store::RouteStore,
};
use ai_core::{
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
pub const MAX_CONCURRENT_INBOUND_PEERS: usize = 8;
pub const DEFAULT_SYNC_INTERVAL_SECS: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteExchangeBatch {
    pub protocol_version: u16,
    pub announcements: Vec<SignedRouteEnvelope>,
    pub withdrawals: Vec<SignedRouteWithdrawal>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectedRouteItem {
    pub index: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteExchangeAck {
    pub protocol_version: u16,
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
) -> Result<RouteExchangeBatch, String> {
    if peer.status != PeerStatus::Approved || !peer.permissions.export_routes {
        return Err("peer is not approved to receive exported routes".into());
    }
    if local_peer_id.trim().is_empty() || local_peer_id == peer.peer_id {
        return Err("invalid local or remote peer identity".into());
    }

    let stored = route_store.all_candidate_envelopes_for_peer(
        now,
        MAX_ROUTE_ITEMS_PER_BATCH,
        &peer.peer_id,
    )?;
    let mut announcements = Vec::with_capacity(stored.len());
    for envelope in stored {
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

    let remaining = MAX_ROUTE_ITEMS_PER_BATCH.saturating_sub(announcements.len());
    let withdrawals = route_store.local_withdrawals(local_peer_id, remaining)?;
    Ok(RouteExchangeBatch {
        protocol_version: ROUTE_EXCHANGE_PROTOCOL_VERSION,
        announcements,
        withdrawals,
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

pub async fn handle_inbound_route_exchange<T>(
    mut channel: AuthenticatedPeerChannel<T>,
    peer_store: &PeerStore,
    route_store: &RouteStore,
    crypto_registry: &PeerCryptoRegistry,
    local_peer_id: &str,
) -> Result<(), String>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let batch: RouteExchangeBatch = read_peer_frame(channel.stream_mut()).await?;
    let ack = apply_inbound_batch(
        channel.peer_id(),
        &batch,
        peer_store,
        route_store,
        crypto_registry,
        local_peer_id,
        unix_now(),
    )?;
    write_peer_frame(channel.stream_mut(), &ack).await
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
) -> Result<RouteExchangeAck, String> {
    if peer.status != PeerStatus::Approved || !peer.permissions.export_routes {
        return Err("peer is not approved to receive exported routes".into());
    }
    let batch = build_export_batch(peer, local_peer_id, local_signer, route_store, now)?;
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
    write_peer_frame(channel.stream_mut(), &batch).await?;
    let ack: RouteExchangeAck = read_peer_frame(channel.stream_mut()).await?;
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
    crypto_registry: Arc<PeerCryptoRegistry>,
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
        let crypto_registry = crypto_registry.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let result = async {
                let tls = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(socket))
                    .await
                    .map_err(|_| "inbound peer TLS handshake timed out".to_string())?
                    .map_err(|error| format!("inbound peer TLS handshake failed: {error}"))?;
                let channel = respond_peer_handshake(
                    tls,
                    &local_peer_id,
                    &local_signer,
                    &peer_store,
                    &crypto_registry,
                    unix_now(),
                )
                .await?;
                handle_inbound_route_exchange(
                    channel,
                    &peer_store,
                    &route_store,
                    &crypto_registry,
                    &local_peer_id,
                )
                .await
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
    crypto_registry: Arc<PeerCryptoRegistry>,
    client_config: Arc<rustls::ClientConfig>,
    sync_interval_secs: u64,
) {
    let mut ticker = interval(Duration::from_secs(sync_interval_secs.max(5)));
    loop {
        ticker.tick().await;
        let peers = match peer_store.list() {
            Ok(peers) => peers,
            Err(error) => {
                eprintln!("Could not list peers for route sync: {error}");
                continue;
            }
        };
        for peer in peers
            .into_iter()
            .filter(|peer| peer.status == PeerStatus::Approved && peer.permissions.export_routes)
        {
            let result = sync_with_peer(
                &peer,
                &local_peer_id,
                &local_signer,
                &sessions,
                &route_store,
                &crypto_registry,
                client_config.clone(),
                unix_now(),
            )
            .await;
            match result {
                Ok(ack) => {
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
                Err(error) => eprintln!("Route sync with {} failed: {error}", peer.peer_id),
            }
        }
    }
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}
