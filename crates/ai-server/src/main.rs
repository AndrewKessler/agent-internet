mod agent_descriptor_store;
mod bootstrap;
mod endpoint_health_store;
mod endpoint_probe;
mod federated_peer;
mod federated_resolution;
mod imported_agent_descriptor_store;
mod join_verification;
mod membership_store;
mod neighbour_store;
mod network_observability;
mod peer_audit_store;
mod peer_sessions;
mod peer_store;
mod peer_transport;
mod peer_wire;
mod route_evidence;
mod route_exchange;
mod route_store;

use ai_core::HealthResponse;
use ai_core::agent_descriptor::SignedAgentDescriptor;
use ai_core::agent_discovery::{AgentDiscoveryQuery, score_descriptor};
use ai_core::peer_crypto::{PeerCryptoRegistry, PeerSigningKey};
use ai_core::provider_selection::{
    ProviderScoreBreakdown, ProviderSelectionPolicy, rank_providers,
};
use ai_core::registry::{
    RegistryEntry, Revocation, ServiceRecord, SignedRevocation, SignedServiceRecord,
};
use ai_core::routing::{
    MAX_ROUTE_TTL_SECS, RouteAnnouncement, RouteWithdrawal, SignedRouteAnnouncement,
    SignedRouteWithdrawal,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post, put},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    env,
    net::{IpAddr, SocketAddr},
    path::Path as FsPath,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use url::Url;
use uuid::Uuid;

#[derive(Clone)]
struct AppState {
    db: Arc<Mutex<Connection>>,
    peer_store: Arc<peer_store::PeerStore>,
    route_store: Arc<route_store::RouteStore>,
    neighbour_store: Arc<neighbour_store::NeighbourStore>,
    membership_store: Arc<membership_store::MembershipStore>,
    peer_audit_store: Arc<peer_audit_store::PeerAuditStore>,
    observability_store: Arc<network_observability::NetworkObservabilityStore>,
    agent_descriptor_store: Arc<agent_descriptor_store::AgentDescriptorStore>,
    imported_agent_descriptor_store:
        Arc<imported_agent_descriptor_store::ImportedAgentDescriptorStore>,
    endpoint_health_store: Arc<endpoint_health_store::EndpointHealthStore>,
    federated_coordinator: Arc<federated_resolution::FederatedResolveCoordinator>,
    peer_client_config: Option<Arc<rustls::ClientConfig>>,
    peer_sessions: Arc<peer_sessions::PeerSessions>,
    crypto_registry: Arc<PeerCryptoRegistry>,
    local_signer: Option<Arc<PeerSigningKey>>,
    node_id: Option<String>,
    admin_token: Option<Arc<Vec<u8>>>,
}

impl AppState {
    fn open(path: &FsPath) -> rusqlite::Result<Self> {
        Self::open_with_admin_token(path, None)
    }

    fn open_with_admin_token(path: &FsPath, admin_token: Option<String>) -> rusqlite::Result<Self> {
        Self::open_with_identity(path, admin_token, None)
    }

    fn open_with_identity(
        path: &FsPath,
        admin_token: Option<String>,
        node_id: Option<String>,
    ) -> rusqlite::Result<Self> {
        Self::open_with_peer_crypto(
            path,
            admin_token,
            node_id,
            None,
            PeerCryptoRegistry::with_builtin_providers(),
        )
    }

    fn open_with_peer_crypto(
        path: &FsPath,
        admin_token: Option<String>,
        node_id: Option<String>,
        local_signer: Option<PeerSigningKey>,
        crypto_registry: PeerCryptoRegistry,
    ) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
            }
        }
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS registry (
                 id TEXT PRIMARY KEY NOT NULL,
                 name TEXT NOT NULL,
                 revoked_at INTEGER,
                 payload TEXT NOT NULL
             );
             CREATE UNIQUE INDEX IF NOT EXISTS registry_active_name
                 ON registry(name) WHERE revoked_at IS NULL;",
        )?;
        let peer_store = peer_store::PeerStore::open(path)?;
        let route_store = route_store::RouteStore::open(path)?;
        let neighbour_store = neighbour_store::NeighbourStore::open(path)?;
        let membership_store = membership_store::MembershipStore::open(path)?;
        let peer_audit_store = peer_audit_store::PeerAuditStore::open(path)?;
        let observability_store = network_observability::NetworkObservabilityStore::open(path)?;
        let agent_descriptor_store = agent_descriptor_store::AgentDescriptorStore::open(path)?;
        let imported_agent_descriptor_store =
            imported_agent_descriptor_store::ImportedAgentDescriptorStore::open(path)?;
        let endpoint_health_store = endpoint_health_store::EndpointHealthStore::open(path)?;
        Ok(Self {
            db: Arc::new(Mutex::new(db)),
            peer_store: Arc::new(peer_store),
            route_store: Arc::new(route_store),
            neighbour_store: Arc::new(neighbour_store),
            membership_store: Arc::new(membership_store),
            peer_audit_store: Arc::new(peer_audit_store),
            observability_store: Arc::new(observability_store),
            agent_descriptor_store: Arc::new(agent_descriptor_store),
            imported_agent_descriptor_store: Arc::new(imported_agent_descriptor_store),
            endpoint_health_store: Arc::new(endpoint_health_store),
            federated_coordinator: Arc::new(
                federated_resolution::FederatedResolveCoordinator::new(),
            ),
            peer_client_config: None,
            peer_sessions: Arc::new(peer_sessions::PeerSessions::new()),
            crypto_registry: Arc::new(crypto_registry),
            local_signer: local_signer.map(Arc::new),
            node_id,
            admin_token: admin_token.map(|token| Arc::new(token.into_bytes())),
        })
    }

    fn lock(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Connection>, (StatusCode, Json<ErrorResponse>)> {
        self.db
            .lock()
            .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned"))
    }

    fn insert(&self, entry: &RegistryEntry) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
        let payload = serde_json::to_string(entry).map_err(internal_error)?;
        self.lock()?
            .execute(
                "INSERT INTO registry (id, name, revoked_at, payload) VALUES (?1, ?2, NULL, ?3)",
                params![
                    entry.signed_record.record.id.to_string(),
                    &entry.signed_record.record.name,
                    payload
                ],
            )
            .map_err(|e| {
                if is_constraint_violation(&e) {
                    error(
                        StatusCode::CONFLICT,
                        "record ID or active service name already exists",
                    )
                } else {
                    internal_error(e)
                }
            })?;
        Ok(())
    }

    fn get(
        &self,
        id: Uuid,
        active_only: bool,
    ) -> Result<Option<RegistryEntry>, (StatusCode, Json<ErrorResponse>)> {
        let db = self.lock()?;
        let sql = if active_only {
            "SELECT payload FROM registry WHERE id = ?1 AND revoked_at IS NULL"
        } else {
            "SELECT payload FROM registry WHERE id = ?1"
        };
        let raw: Option<String> = db
            .query_row(sql, [id.to_string()], |row| row.get(0))
            .optional()
            .map_err(internal_error)?;
        raw.map(|s| serde_json::from_str(&s).map_err(internal_error))
            .transpose()
    }

    fn by_name(
        &self,
        name: &str,
    ) -> Result<Option<RegistryEntry>, (StatusCode, Json<ErrorResponse>)> {
        let db = self.lock()?;
        let raw: Option<String> = db
            .query_row(
                "SELECT payload FROM registry WHERE name = ?1 AND revoked_at IS NULL",
                [name],
                |row| row.get(0),
            )
            .optional()
            .map_err(internal_error)?;
        raw.map(|s| serde_json::from_str(&s).map_err(internal_error))
            .transpose()
    }

    fn active_entries(&self) -> Result<Vec<RegistryEntry>, (StatusCode, Json<ErrorResponse>)> {
        let db = self.lock()?;
        let mut statement = db
            .prepare("SELECT payload FROM registry WHERE revoked_at IS NULL")
            .map_err(internal_error)?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(internal_error)?;
        rows.map(|row| {
            let raw = row.map_err(internal_error)?;
            serde_json::from_str(&raw).map_err(internal_error)
        })
        .collect()
    }

    /// Save only if the stored row still matches the version originally read.
    ///
    /// This compare-and-swap prevents a stale update from overwriting a
    /// concurrent revocation or another update.
    fn save(
        &self,
        entry: &RegistryEntry,
        expected: &RegistryEntry,
    ) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
        let payload = serde_json::to_string(entry).map_err(internal_error)?;
        let expected_payload = serde_json::to_string(expected).map_err(internal_error)?;
        let changed = self
            .lock()?
            .execute(
                "UPDATE registry
                 SET name = ?2, revoked_at = ?3, payload = ?4
                 WHERE id = ?1 AND payload = ?5 AND revoked_at IS NULL",
                params![
                    entry.signed_record.record.id.to_string(),
                    &entry.signed_record.record.name,
                    entry.revoked_at,
                    payload,
                    expected_payload
                ],
            )
            .map_err(|e| {
                if is_constraint_violation(&e) {
                    error(
                        StatusCode::CONFLICT,
                        "an active record already uses this name",
                    )
                } else {
                    internal_error(e)
                }
            })?;
        if changed == 0 {
            return Err(error(
                StatusCode::CONFLICT,
                "record changed concurrently or has been revoked; retry the request",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Debug, Deserialize)]
struct ResolveQuery {
    name: String,
}

#[derive(Debug, Deserialize)]
struct DiscoverQuery {
    capability: Option<String>,
    /// A JSON object whose key/value pairs must be present in record.constraints.
    constraints: Option<String>,
}

fn is_constraint_violation(cause: &rusqlite::Error) -> bool {
    matches!(
        cause,
        rusqlite::Error::SqliteFailure(code, _)
            if code.code == rusqlite::ErrorCode::ConstraintViolation
    )
}

fn error(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<ErrorResponse>) {
    (
        status,
        Json(ErrorResponse {
            error: message.into(),
        }),
    )
}

fn internal_error(cause: impl std::fmt::Display) -> (StatusCode, Json<ErrorResponse>) {
    error(StatusCode::INTERNAL_SERVER_ERROR, cause.to_string())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn validate_record(record: &ServiceRecord) -> Result<(), String> {
    if record.name.trim().is_empty() {
        return Err("name must not be empty".into());
    }
    if record.name.len() > 253 {
        return Err("name must be 253 characters or fewer".into());
    }
    let endpoint = Url::parse(&record.endpoint).map_err(|_| "endpoint must be a valid URL")?;
    if !matches!(endpoint.scheme(), "https" | "http") || endpoint.host_str().is_none() {
        return Err("endpoint must be an http or https URL with a host".into());
    }
    if record
        .capabilities
        .iter()
        .any(|value| value.trim().is_empty())
    {
        return Err("capabilities must not contain empty values".into());
    }
    if !record.constraints.is_object() {
        return Err("constraints must be a JSON object".into());
    }
    Ok(())
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse::new())
}

async fn register(
    State(state): State<AppState>,
    Json(signed): Json<SignedServiceRecord>,
) -> Result<(StatusCode, Json<RegistryEntry>), (StatusCode, Json<ErrorResponse>)> {
    signed
        .verify()
        .map_err(|message| error(StatusCode::UNAUTHORIZED, message))?;
    validate_record(&signed.record)
        .map_err(|message| error(StatusCode::UNPROCESSABLE_ENTITY, message))?;
    let timestamp = now();
    let entry = RegistryEntry {
        signed_record: signed,
        registered_at: timestamp,
        updated_at: timestamp,
        revoked_at: None,
    };
    state.insert(&entry)?;
    Ok((StatusCode::CREATED, Json(entry)))
}

async fn update(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(signed): Json<SignedServiceRecord>,
) -> Result<Json<RegistryEntry>, (StatusCode, Json<ErrorResponse>)> {
    signed
        .verify()
        .map_err(|message| error(StatusCode::UNAUTHORIZED, message))?;
    validate_record(&signed.record)
        .map_err(|message| error(StatusCode::UNPROCESSABLE_ENTITY, message))?;
    if signed.record.id != id {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "path ID must match record ID",
        ));
    }
    let mut entry = state
        .get(id, false)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "record not found"))?;
    if entry.revoked_at.is_some() {
        return Err(error(StatusCode::GONE, "record has been revoked"));
    }
    let expected = entry.clone();
    if entry.signed_record.record.public_key != signed.record.public_key {
        return Err(error(
            StatusCode::FORBIDDEN,
            "record signing key cannot be changed",
        ));
    }
    entry.signed_record = signed;
    entry.updated_at = now();
    state.save(&entry, &expected)?;
    Ok(Json(entry))
}

async fn revoke(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(signed): Json<SignedRevocation>,
) -> Result<Json<RegistryEntry>, (StatusCode, Json<ErrorResponse>)> {
    signed
        .verify()
        .map_err(|message| error(StatusCode::UNAUTHORIZED, message))?;
    if signed.revocation.id != id {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "path ID must match revocation ID",
        ));
    }
    let mut entry = state
        .get(id, false)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "record not found"))?;
    let expected = entry.clone();
    if entry.signed_record.record.public_key != signed.revocation.public_key {
        return Err(error(
            StatusCode::FORBIDDEN,
            "revocation key does not own this record",
        ));
    }
    if entry.revoked_at.is_none() {
        entry.revoked_at = Some(signed.revocation.revoked_at);
        entry.updated_at = now();
        state.save(&entry, &expected)?;
    }
    Ok(Json(entry))
}

async fn resolve_by_id(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<RegistryEntry>, (StatusCode, Json<ErrorResponse>)> {
    state
        .get(id, true)?
        .map(Json)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "active record not found"))
}

async fn resolve_by_name(
    State(state): State<AppState>,
    Query(query): Query<ResolveQuery>,
) -> Result<Json<RegistryEntry>, (StatusCode, Json<ErrorResponse>)> {
    state
        .by_name(&query.name)?
        .map(Json)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "active record not found"))
}

fn contains_constraints(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(actual), Value::Object(expected)) => expected.iter().all(|(key, value)| {
            actual
                .get(key)
                .is_some_and(|actual_value| contains_constraints(actual_value, value))
        }),
        (Value::Array(actual), Value::Array(expected)) => {
            expected.iter().all(|value| actual.contains(value))
        }
        _ => actual == expected,
    }
}

async fn discover(
    State(state): State<AppState>,
    Query(query): Query<DiscoverQuery>,
) -> Result<Json<Vec<RegistryEntry>>, (StatusCode, Json<ErrorResponse>)> {
    let constraints = match query.constraints {
        Some(raw) => {
            let value: Value = serde_json::from_str(&raw)
                .map_err(|_| error(StatusCode::BAD_REQUEST, "constraints must be valid JSON"))?;
            if !value.is_object() {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "constraints must be a JSON object",
                ));
            }
            Some(value)
        }
        None => None,
    };
    let matches = state
        .active_entries()?
        .into_iter()
        .filter(|entry| {
            let record = &entry.signed_record.record;
            query
                .capability
                .as_ref()
                .is_none_or(|cap| record.capabilities.contains(cap))
                && constraints
                    .as_ref()
                    .is_none_or(|expected| contains_constraints(&record.constraints, expected))
        })
        .collect();
    Ok(Json(matches))
}

#[derive(Debug, Deserialize)]
struct RegisterAgentIdentityRequest {
    agent_id: String,
    signature_algorithm: String,
    public_key: String,
}

async fn register_agent_identity(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RegisterAgentIdentityRequest>,
) -> Result<
    (
        StatusCode,
        Json<agent_descriptor_store::AgentIdentityBinding>,
    ),
    (StatusCode, Json<ErrorResponse>),
> {
    authorize_operator(&state, &headers)?;
    if request.agent_id.trim().is_empty() || request.agent_id.len() > 253 {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "agent_id must contain 1 to 253 characters",
        ));
    }
    state
        .crypto_registry
        .provider(&request.signature_algorithm)
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    let public_key = hex::decode(&request.public_key)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "public_key must be hexadecimal"))?;
    if public_key.is_empty() || public_key.len() > 4096 {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "public_key has an invalid length",
        ));
    }
    let binding = agent_descriptor_store::AgentIdentityBinding {
        agent_id: request.agent_id,
        signature_algorithm: request.signature_algorithm,
        public_key: hex::encode(public_key),
    };
    state
        .agent_descriptor_store
        .register_identity(&binding)
        .map_err(|message| error(StatusCode::CONFLICT, message))?;
    Ok((StatusCode::CREATED, Json(binding)))
}

async fn publish_agent_descriptor(
    State(state): State<AppState>,
    Json(signed): Json<SignedAgentDescriptor>,
) -> Result<(StatusCode, Json<SignedAgentDescriptor>), (StatusCode, Json<ErrorResponse>)> {
    let agent_id = signed.descriptor.agent_id.clone();
    let binding = state
        .agent_descriptor_store
        .identity(&agent_id)
        .map_err(internal_error)?
        .ok_or_else(|| error(StatusCode::FORBIDDEN, "agent identity is not registered"))?;
    let expected_key = hex::decode(&binding.public_key).map_err(|_| {
        error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "stored agent identity key is invalid",
        )
    })?;
    signed
        .verify_identity(
            &state.crypto_registry,
            &binding.signature_algorithm,
            &expected_key,
        )
        .map_err(|message| error(StatusCode::UNAUTHORIZED, message))?;
    if signed
        .descriptor
        .expires_at
        .is_some_and(|expiry| expiry <= now().max(0) as u64)
    {
        return Err(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "agent descriptor has expired",
        ));
    }
    state
        .agent_descriptor_store
        .put_descriptor(&agent_id, &signed)
        .map_err(|message| error(StatusCode::CONFLICT, message))?;
    Ok((StatusCode::OK, Json(signed)))
}

async fn get_agent_descriptor(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
) -> Result<Json<SignedAgentDescriptor>, (StatusCode, Json<ErrorResponse>)> {
    let signed = state
        .agent_descriptor_store
        .descriptor(&agent_id)
        .map_err(internal_error)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "active agent descriptor not found"))?;
    if signed
        .descriptor
        .expires_at
        .is_some_and(|expiry| expiry <= now().max(0) as u64)
    {
        return Err(error(
            StatusCode::NOT_FOUND,
            "active agent descriptor not found",
        ));
    }
    Ok(Json(signed))
}

#[derive(Debug, Deserialize)]
struct AgentDiscoverQuery {
    capability: Option<String>,
}

async fn discover_agents(
    State(state): State<AppState>,
    Query(query): Query<AgentDiscoverQuery>,
) -> Result<Json<Vec<SignedAgentDescriptor>>, (StatusCode, Json<ErrorResponse>)> {
    let descriptors = state
        .agent_descriptor_store
        .list_descriptors()
        .map_err(internal_error)?
        .into_iter()
        .filter(|signed| {
            !signed
                .descriptor
                .expires_at
                .is_some_and(|expiry| expiry <= now().max(0) as u64)
                && query.capability.as_ref().is_none_or(|capability| {
                    signed
                        .descriptor
                        .capabilities
                        .iter()
                        .any(|item| &item.name == capability)
                })
        })
        .collect();
    Ok(Json(descriptors))
}

#[derive(Debug, Deserialize)]
struct AgentSearchQuery {
    capability: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Serialize)]
struct AgentSearchResult {
    descriptor: SignedAgentDescriptor,
    score: u32,
    matched_terms: Vec<String>,
}

async fn search_agents(
    State(state): State<AppState>,
    Query(query): Query<AgentSearchQuery>,
) -> Result<Json<Vec<AgentSearchResult>>, (StatusCode, Json<ErrorResponse>)> {
    let limit = query.limit.unwrap_or(20);
    if !(1..=100).contains(&limit) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 100",
        ));
    }
    let discovery_query = AgentDiscoveryQuery {
        capability: query.capability,
        text: query.q,
    };
    let descriptors = state
        .agent_descriptor_store
        .list_descriptors()
        .map_err(internal_error)?;
    let mut results = Vec::new();
    for signed in descriptors {
        if signed
            .descriptor
            .expires_at
            .is_some_and(|expiry| expiry <= now().max(0) as u64)
        {
            continue;
        }
        if let Some(scored) = score_descriptor(&signed.descriptor, &discovery_query)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?
        {
            results.push(AgentSearchResult {
                descriptor: signed,
                score: scored.score,
                matched_terms: scored.matched_terms,
            });
        }
    }
    results.sort_by(|left, right| {
        right.score.cmp(&left.score).then_with(|| {
            left.descriptor
                .descriptor
                .agent_id
                .cmp(&right.descriptor.descriptor.agent_id)
        })
    });
    results.truncate(limit);
    Ok(Json(results))
}

#[derive(Debug, Serialize)]
struct FederatedAgentSearchResult {
    descriptor: SignedAgentDescriptor,
    score: u32,
    matched_terms: Vec<String>,
    source: String,
    advertiser_peer_id: Option<String>,
    signature_verified: bool,
    identity_bound: bool,
}

#[derive(Debug, Serialize)]
struct FederatedAgentSearchResponse {
    results: Vec<FederatedAgentSearchResult>,
    partial: bool,
    neighbour_errors: Vec<ai_core::federated_resolution::NeighbourResolveError>,
}

async fn search_agents_federated(
    State(state): State<AppState>,
    Query(query): Query<AgentSearchQuery>,
) -> Result<Json<FederatedAgentSearchResponse>, (StatusCode, Json<ErrorResponse>)> {
    let limit = query.limit.unwrap_or(20);
    if !(1..=100).contains(&limit) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 100",
        ));
    }
    let discovery_query = AgentDiscoveryQuery {
        capability: query.capability,
        text: query.q,
    };
    // Validate query before any network work.
    route_exchange::AgentFederatedSearchRequest {
        protocol_version: route_exchange::AGENT_FEDERATED_SEARCH_PROTOCOL_VERSION,
        query: discovery_query.clone(),
        limit,
    }
    .validate_bounds()
    .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;

    let local_peer_id = state.node_id.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "federated agent search requires NODE_ID",
        )
    })?;
    let local_signer = state.local_signer.clone().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "federated agent search requires NODE_PRIVATE_KEY_PATH",
        )
    })?;
    let client_config = state.peer_client_config.clone().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "federated agent search requires PEER_TLS_TRUST_ROOTS_PATH",
        )
    })?;
    let (partial, neighbour_errors) = federated_peer::search_agent_descriptors_from_neighbours(
        discovery_query.clone(),
        limit,
        local_peer_id,
        local_signer,
        state.peer_store.clone(),
        state.imported_agent_descriptor_store.clone(),
        state.neighbour_store.clone(),
        state.peer_sessions.clone(),
        state.crypto_registry.clone(),
        client_config,
    )
    .await
    .map_err(|message| error(StatusCode::BAD_GATEWAY, message))?;

    let timestamp = now().max(0) as u64;
    let peers = state.peer_store.list().map_err(internal_error)?;
    let local_descriptors = state
        .agent_descriptor_store
        .list_descriptors()
        .map_err(internal_error)?;
    let mut local_ids = std::collections::HashSet::new();
    let mut results = Vec::new();

    for signed in local_descriptors {
        if signed
            .descriptor
            .expires_at
            .is_some_and(|expiry| expiry <= timestamp)
        {
            continue;
        }
        let agent_id = signed.descriptor.agent_id.clone();
        // A local descriptor always takes precedence over remote advertisements
        // with the same identity, even when the local record does not match.
        local_ids.insert(agent_id.clone());
        signed
            .verify(&state.crypto_registry)
            .map_err(internal_error)?;
        let Some(scored) = score_descriptor(&signed.descriptor, &discovery_query)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?
        else {
            continue;
        };
        let binding = state
            .agent_descriptor_store
            .identity(&agent_id)
            .map_err(internal_error)?;
        let identity_bound = binding.is_some_and(|binding| {
            binding.signature_algorithm == signed.signature_algorithm
                && binding.public_key == signed.public_key
        });
        results.push(FederatedAgentSearchResult {
            descriptor: signed,
            score: scored.score,
            matched_terms: scored.matched_terms,
            source: "local".into(),
            advertiser_peer_id: None,
            signature_verified: true,
            identity_bound,
        });
    }

    let imported = state
        .imported_agent_descriptor_store
        .list_eligible(&peers, &state.crypto_registry, now())
        .map_err(internal_error)?;
    for record in imported {
        let signed = record.signed_descriptor;
        if signed
            .descriptor
            .expires_at
            .is_some_and(|expiry| expiry <= timestamp)
            || local_ids.contains(&signed.descriptor.agent_id)
        {
            continue;
        }
        let Some(scored) = score_descriptor(&signed.descriptor, &discovery_query)
            .map_err(|message| error(StatusCode::BAD_REQUEST, message))?
        else {
            continue;
        };
        let binding = state
            .agent_descriptor_store
            .identity(&signed.descriptor.agent_id)
            .map_err(internal_error)?;
        let identity_bound = binding.is_some_and(|binding| {
            binding.signature_algorithm == signed.signature_algorithm
                && binding.public_key == signed.public_key
        });
        results.push(FederatedAgentSearchResult {
            descriptor: signed,
            score: scored.score,
            matched_terms: scored.matched_terms,
            source: "peer_advertised".into(),
            advertiser_peer_id: Some(record.advertiser_peer_id),
            signature_verified: true,
            identity_bound,
        });
    }

    results.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then_with(|| {
                left.descriptor
                    .descriptor
                    .agent_id
                    .cmp(&right.descriptor.descriptor.agent_id)
            })
            .then_with(|| left.advertiser_peer_id.cmp(&right.advertiser_peer_id))
    });
    results.truncate(limit);
    Ok(Json(FederatedAgentSearchResponse {
        results,
        partial,
        neighbour_errors,
    }))
}

#[derive(Debug, Deserialize)]
struct CreatePeerRequest {
    peer_id: String,
    #[serde(default = "default_peer_signature_algorithm")]
    signature_algorithm: String,
    public_key: String,
    endpoint: String,
    #[serde(default)]
    permissions: ai_core::peer::PeerPermissions,
    max_imported_routes: u32,
}

fn default_peer_signature_algorithm() -> String {
    "ed25519".into()
}

#[derive(Debug, Deserialize)]
struct CreateLocalRouteRequest {
    #[serde(default)]
    route_id: Option<Uuid>,
    service_name: String,
    endpoint: String,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default = "empty_json_object")]
    constraints: Value,
    #[serde(default)]
    ttl_secs: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RouteResolveQuery {
    service_name: String,
    max_results: Option<usize>,
}

fn empty_json_object() -> Value {
    Value::Object(Default::default())
}

#[derive(Debug, Deserialize)]
struct PeerAuditQuery {
    limit: Option<usize>,
}

#[derive(Debug, Serialize)]
struct PeerHealthRecord {
    peer: ai_core::peer::PeerRecord,
    neighbour: Option<neighbour_store::NeighbourRecord>,
}

#[derive(Debug, Serialize)]
struct NetworkPeerTopology {
    peer_id: String,
    status: ai_core::peer::PeerStatus,
    import_routes: bool,
    export_routes: bool,
    membership_gossip: bool,
    import_agent_descriptors: bool,
    export_agent_descriptors: bool,
    neighbour: Option<neighbour_store::NeighbourRecord>,
}

#[derive(Debug, Serialize)]
struct NetworkPeerCounts {
    total: usize,
    pending: usize,
    approved: usize,
    suspended: usize,
    revoked: usize,
}

#[derive(Debug, Serialize)]
struct NetworkNeighbourCounts {
    configured: usize,
    active: usize,
    inactive: usize,
    with_recorded_failures: usize,
    max_active: usize,
}

#[derive(Debug, Serialize)]
struct NetworkOverviewResponse {
    /// This report describes only the local node's configured peers and stored routes.
    perspective: &'static str,
    local_peer_id: Option<String>,
    observed_at: i64,
    peers: NetworkPeerCounts,
    neighbours: NetworkNeighbourCounts,
    topology: Vec<NetworkPeerTopology>,
    routes: network_observability::RouteMetrics,
}

#[derive(Debug, Deserialize)]
struct SetPeerStatusRequest {
    status: ai_core::peer::PeerStatus,
}

#[derive(Debug, Deserialize)]
struct SetPeerPermissionsRequest {
    permissions: ai_core::peer::PeerPermissions,
}

fn authorize_operator(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let expected = state.admin_token.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "operator management is not configured",
        )
    })?;
    let supplied = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "operator bearer token required"))?
        .as_bytes();

    let mut difference = expected.len() ^ supplied.len();
    let max_len = expected.len().max(supplied.len());
    for index in 0..max_len {
        difference |= usize::from(
            expected.get(index).copied().unwrap_or(0) ^ supplied.get(index).copied().unwrap_or(0),
        );
    }
    if difference != 0 {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "invalid operator bearer token",
        ));
    }
    Ok(())
}

async fn list_peers(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ai_core::peer::PeerRecord>>, (StatusCode, Json<ErrorResponse>)> {
    authorize_operator(&state, &headers)?;
    state.peer_store.list().map(Json).map_err(internal_error)
}

async fn list_neighbours(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<neighbour_store::NeighbourRecord>>, (StatusCode, Json<ErrorResponse>)> {
    authorize_operator(&state, &headers)?;
    state
        .neighbour_store
        .list()
        .map(Json)
        .map_err(internal_error)
}

async fn list_peer_health(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<PeerHealthRecord>>, (StatusCode, Json<ErrorResponse>)> {
    authorize_operator(&state, &headers)?;
    let peers = state.peer_store.list().map_err(internal_error)?;
    let mut health = Vec::with_capacity(peers.len());
    for peer in peers {
        let neighbour = state
            .neighbour_store
            .get(&peer.peer_id)
            .map_err(internal_error)?;
        health.push(PeerHealthRecord { peer, neighbour });
    }
    Ok(Json(health))
}

async fn network_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<NetworkOverviewResponse>, (StatusCode, Json<ErrorResponse>)> {
    authorize_operator(&state, &headers)?;
    let peers = state.peer_store.list().map_err(internal_error)?;
    let neighbours = state.neighbour_store.list().map_err(internal_error)?;
    let timestamp = now();
    let mut counts = NetworkPeerCounts {
        total: peers.len(),
        pending: 0,
        approved: 0,
        suspended: 0,
        revoked: 0,
    };
    let mut topology = Vec::with_capacity(peers.len());
    for peer in peers {
        match peer.status {
            ai_core::peer::PeerStatus::Pending => counts.pending += 1,
            ai_core::peer::PeerStatus::Approved => counts.approved += 1,
            ai_core::peer::PeerStatus::Suspended => counts.suspended += 1,
            ai_core::peer::PeerStatus::Revoked => counts.revoked += 1,
        }
        let neighbour = neighbours
            .iter()
            .find(|item| item.peer_id == peer.peer_id)
            .cloned();
        topology.push(NetworkPeerTopology {
            peer_id: peer.peer_id,
            status: peer.status,
            import_routes: peer.permissions.import_routes,
            export_routes: peer.permissions.export_routes,
            membership_gossip: peer.permissions.membership_gossip,
            import_agent_descriptors: peer.permissions.import_agent_descriptors,
            export_agent_descriptors: peer.permissions.export_agent_descriptors,
            neighbour,
        });
    }
    let active = neighbours.iter().filter(|item| item.active).count();
    let neighbour_counts = NetworkNeighbourCounts {
        configured: neighbours.len(),
        active,
        inactive: neighbours.len().saturating_sub(active),
        with_recorded_failures: neighbours
            .iter()
            .filter(|item| item.consecutive_failures > 0)
            .count(),
        max_active: neighbour_store::MAX_ACTIVE_NEIGHBOURS,
    };
    let routes = state
        .observability_store
        .route_metrics(timestamp)
        .map_err(internal_error)?;
    Ok(Json(NetworkOverviewResponse {
        perspective: "local_node_only",
        local_peer_id: state.node_id.clone(),
        observed_at: timestamp,
        peers: counts,
        neighbours: neighbour_counts,
        topology,
        routes,
    }))
}

async fn list_peer_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PeerAuditQuery>,
) -> Result<Json<Vec<peer_audit_store::PeerAuditEvent>>, (StatusCode, Json<ErrorResponse>)> {
    authorize_operator(&state, &headers)?;
    state
        .peer_audit_store
        .list(query.limit.unwrap_or(peer_audit_store::DEFAULT_AUDIT_LIMIT))
        .map(Json)
        .map_err(internal_error)
}

async fn request_peer_retry(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(peer_id): Path<String>,
) -> Result<Json<neighbour_store::NeighbourRecord>, (StatusCode, Json<ErrorResponse>)> {
    authorize_operator(&state, &headers)?;
    let peer = state
        .peer_store
        .get(&peer_id)
        .map_err(internal_error)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "peer not found"))?;
    if peer.status != ai_core::peer::PeerStatus::Approved
        || !(peer.permissions.import_routes
            || peer.permissions.export_routes
            || peer.permissions.membership_gossip
            || peer.permissions.import_agent_descriptors
            || peer.permissions.export_agent_descriptors)
    {
        return Err(error(
            StatusCode::CONFLICT,
            "only an approved peer with a federation permission can be retried",
        ));
    }
    let timestamp = now();
    let neighbour = state
        .neighbour_store
        .request_retry(&peer_id, timestamp)
        .map_err(|message| error(StatusCode::CONFLICT, message))?;
    state
        .peer_audit_store
        .append(
            &peer_id,
            "peer_retry_requested",
            timestamp,
            serde_json::json!({
                "next_attempt_at": neighbour.next_attempt_at,
                "consecutive_failures": neighbour.consecutive_failures,
                "active": neighbour.active
            }),
        )
        .map_err(internal_error)?;
    Ok(Json(neighbour))
}

async fn list_membership_candidates(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<membership_store::MembershipCandidateRecord>>, (StatusCode, Json<ErrorResponse>)>
{
    authorize_operator(&state, &headers)?;
    state
        .membership_store
        .list(now())
        .map(Json)
        .map_err(internal_error)
}

async fn verify_membership_candidate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(peer_id): Path<String>,
) -> Result<(StatusCode, Json<ai_core::peer::PeerRecord>), (StatusCode, Json<ErrorResponse>)> {
    authorize_operator(&state, &headers)?;
    let local_id = state.node_id.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "NODE_ID must be configured for join verification",
        )
    })?;
    let signer = state.local_signer.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "NODE_PRIVATE_KEY_PATH must be configured for join verification",
        )
    })?;
    let client_config = state.peer_client_config.clone().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "PEER_TLS_TRUST_ROOTS_PATH must be configured for join verification",
        )
    })?;
    if state
        .peer_store
        .get(&peer_id)
        .map_err(internal_error)?
        .is_some()
    {
        return Err(error(
            StatusCode::CONFLICT,
            "peer identity is already configured",
        ));
    }
    let candidate = state
        .membership_store
        .list(now())
        .map_err(internal_error)?
        .into_iter()
        .find(|record| record.candidate.peer_id == peer_id)
        .map(|record| record.candidate)
        .ok_or_else(|| {
            error(
                StatusCode::NOT_FOUND,
                "unexpired membership candidate not found",
            )
        })?;

    join_verification::verify_candidate(
        &candidate,
        local_id,
        signer,
        &state.crypto_registry,
        client_config,
        now(),
    )
    .await
    .map_err(|message| error(StatusCode::BAD_GATEWAY, message))?;

    // Recheck after network I/O so a concurrent operator action cannot be
    // overwritten by the verification result.
    if state
        .peer_store
        .get(&peer_id)
        .map_err(internal_error)?
        .is_some()
    {
        return Err(error(
            StatusCode::CONFLICT,
            "peer identity was configured during verification",
        ));
    }
    let timestamp = now();
    let peer = ai_core::peer::PeerRecord {
        peer_id: candidate.peer_id,
        signature_algorithm: candidate.signature_algorithm,
        public_key: candidate.public_key,
        endpoint: candidate.endpoint,
        status: ai_core::peer::PeerStatus::Pending,
        permissions: ai_core::peer::PeerPermissions {
            import_routes: false,
            export_routes: false,
            membership_gossip: false,
            import_agent_descriptors: false,
            export_agent_descriptors: false,
        },
        max_imported_routes: 500,
        created_at: timestamp,
        updated_at: timestamp,
    };
    state
        .peer_store
        .insert(&peer)
        .map_err(|message| error(StatusCode::CONFLICT, message))?;
    state
        .peer_audit_store
        .append(
            &peer.peer_id,
            "peer_verified",
            timestamp,
            serde_json::json!({"status": "pending", "source": "membership_candidate"}),
        )
        .map_err(internal_error)?;
    Ok((StatusCode::CREATED, Json(peer)))
}

async fn create_peer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreatePeerRequest>,
) -> Result<(StatusCode, Json<ai_core::peer::PeerRecord>), (StatusCode, Json<ErrorResponse>)> {
    authorize_operator(&state, &headers)?;
    let timestamp = now();
    let peer = ai_core::peer::PeerRecord {
        peer_id: request.peer_id,
        signature_algorithm: request.signature_algorithm,
        public_key: request.public_key,
        endpoint: request.endpoint,
        status: ai_core::peer::PeerStatus::Pending,
        permissions: request.permissions,
        max_imported_routes: request.max_imported_routes,
        created_at: timestamp,
        updated_at: timestamp,
    };
    peer.validate()
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    state
        .crypto_registry
        .provider(&peer.signature_algorithm)
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    let endpoint = Url::parse(&peer.endpoint).map_err(|_| {
        error(
            StatusCode::BAD_REQUEST,
            "peer endpoint must be a valid HTTPS URL",
        )
    })?;
    if endpoint.scheme() != "https" || endpoint.host_str().is_none() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "peer endpoint must be an HTTPS URL with a host",
        ));
    }
    if state
        .peer_store
        .get(&peer.peer_id)
        .map_err(internal_error)?
        .is_some()
    {
        return Err(error(
            StatusCode::CONFLICT,
            "peer identity is already configured",
        ));
    }
    state
        .peer_store
        .insert(&peer)
        .map_err(|message| error(StatusCode::CONFLICT, message))?;
    state
        .peer_audit_store
        .append(
            &peer.peer_id,
            "peer_created",
            timestamp,
            serde_json::json!({
                "status": "pending",
                "signature_algorithm": peer.signature_algorithm,
                "endpoint": peer.endpoint
            }),
        )
        .map_err(internal_error)?;
    Ok((StatusCode::CREATED, Json(peer)))
}

#[derive(Debug, Deserialize)]
struct PeerChallengeRequest {
    peer_id: String,
}

async fn issue_peer_challenge(
    State(state): State<AppState>,
    Json(request): Json<PeerChallengeRequest>,
) -> Result<Json<ai_core::peer::PeerChallenge>, (StatusCode, Json<ErrorResponse>)> {
    let local_id = state.node_id.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "NODE_ID must be configured before peer sessions can be established",
        )
    })?;
    let peer = state
        .peer_store
        .get(&request.peer_id)
        .map_err(internal_error)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "peer not found"))?;
    let signer = state.local_signer.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "NODE_PRIVATE_KEY_PATH must be configured",
        )
    })?;
    state
        .peer_sessions
        .issue_challenge(local_id, signer, &peer, now())
        .map(Json)
        .map_err(|message| error(StatusCode::FORBIDDEN, message))
}

async fn complete_peer_session(
    State(state): State<AppState>,
    Json(proof): Json<ai_core::peer::PeerProof>,
) -> Result<Json<peer_sessions::PeerSessionCredential>, (StatusCode, Json<ErrorResponse>)> {
    let peer = state
        .peer_store
        .get(&proof.peer_id)
        .map_err(internal_error)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "peer not found"))?;
    state
        .peer_sessions
        .complete(&proof, &peer, &state.crypto_registry, now())
        .map(Json)
        .map_err(|message| error(StatusCode::UNAUTHORIZED, message))
}

#[derive(Debug, Serialize)]
struct PeerHandshakeResponse {
    proof: ai_core::peer::PeerProof,
    session: peer_sessions::PeerSessionCredential,
}

async fn respond_to_peer_challenge(
    State(state): State<AppState>,
    Json(challenge): Json<ai_core::peer::PeerChallenge>,
) -> Result<Json<PeerHandshakeResponse>, (StatusCode, Json<ErrorResponse>)> {
    let local_id = state.node_id.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "NODE_ID must be configured",
        )
    })?;
    let signer = state.local_signer.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "NODE_PRIVATE_KEY_PATH must be configured",
        )
    })?;
    let challenger = state
        .peer_store
        .get(&challenge.challenger_id)
        .map_err(internal_error)?
        .ok_or_else(|| {
            error(
                StatusCode::NOT_FOUND,
                "challenge issuer is not a configured peer",
            )
        })?;
    let proof = ai_core::peer::PeerAuthenticator::respond_to_challenge(
        &challenge,
        local_id,
        signer,
        &challenger,
        &state.crypto_registry,
        now(),
    )
    .map_err(|message| error(StatusCode::UNAUTHORIZED, message))?;
    let session = state
        .peer_sessions
        .issue_authenticated_session(&challenger, now())
        .map_err(|message| error(StatusCode::FORBIDDEN, message))?;
    Ok(Json(PeerHandshakeResponse { proof, session }))
}

async fn get_peer_session(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<peer_sessions::PeerSessionInfo>, (StatusCode, Json<ErrorResponse>)> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| {
            error(
                StatusCode::UNAUTHORIZED,
                "peer session bearer token required",
            )
        })?;
    let session = state
        .peer_sessions
        .authenticate(token, now())
        .map_err(internal_error)?
        .ok_or_else(|| {
            error(
                StatusCode::UNAUTHORIZED,
                "peer session is invalid or expired",
            )
        })?;
    let peer = state
        .peer_store
        .get(&session.peer_id)
        .map_err(internal_error)?;
    if !peer.is_some_and(|peer| peer.status == ai_core::peer::PeerStatus::Approved) {
        state
            .peer_sessions
            .revoke_peer_sessions(&session.peer_id)
            .map_err(internal_error)?;
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "peer is no longer approved",
        ));
    }
    Ok(Json(session))
}

async fn create_local_route(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateLocalRouteRequest>,
) -> Result<(StatusCode, Json<SignedRouteAnnouncement>), (StatusCode, Json<ErrorResponse>)> {
    authorize_operator(&state, &headers)?;
    let local_id = state.node_id.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "NODE_ID must be configured before publishing local routes",
        )
    })?;
    let signer = state.local_signer.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "NODE_PRIVATE_KEY_PATH must be configured before publishing local routes",
        )
    })?;
    let endpoint = Url::parse(&request.endpoint).map_err(|_| {
        error(
            StatusCode::BAD_REQUEST,
            "route endpoint must be a valid HTTPS URL",
        )
    })?;
    if endpoint.scheme() != "https" || endpoint.host_str().is_none() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "route endpoint must be an HTTPS URL with a host",
        ));
    }
    let ttl_secs = request.ttl_secs.unwrap_or(3600);
    if !(1..=MAX_ROUTE_TTL_SECS).contains(&ttl_secs) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "ttl_secs must be between 1 and 86400",
        ));
    }
    let timestamp = now();
    let route_id = request.route_id.unwrap_or_else(Uuid::new_v4);
    let sequence = state
        .route_store
        .latest_sequence(route_id, local_id)
        .map_err(internal_error)?
        .map(|value| value.checked_add(1))
        .unwrap_or(Some(1))
        .ok_or_else(|| error(StatusCode::CONFLICT, "route sequence is exhausted"))?;
    let announcement = RouteAnnouncement {
        route_id,
        service_name: request.service_name,
        endpoint: request.endpoint,
        capabilities: request.capabilities,
        constraints: request.constraints,
        origin_id: local_id.to_string(),
        origin_signature_algorithm: signer.algorithm().to_string(),
        origin_public_key: signer.public_key_hex().map_err(internal_error)?,
        sequence,
        issued_at: timestamp,
        expires_at: timestamp.saturating_add(ttl_secs),
    };
    let signed = SignedRouteAnnouncement::sign_with(announcement, signer)
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    signed
        .validate_at(timestamp)
        .map_err(|message| error(StatusCode::UNPROCESSABLE_ENTITY, message))?;
    let update = state
        .route_store
        .apply_announcement(&signed, timestamp)
        .map_err(|message| error(StatusCode::CONFLICT, message))?;
    let status = match update {
        ai_core::route_table::RouteUpdate::Inserted => StatusCode::CREATED,
        ai_core::route_table::RouteUpdate::Updated => StatusCode::OK,
        ai_core::route_table::RouteUpdate::Withdrawn => StatusCode::CONFLICT,
    };
    Ok((status, Json(signed)))
}

async fn withdraw_local_route(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(route_id): Path<Uuid>,
) -> Result<Json<SignedRouteWithdrawal>, (StatusCode, Json<ErrorResponse>)> {
    authorize_operator(&state, &headers)?;
    let local_id = state.node_id.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "NODE_ID must be configured before withdrawing local routes",
        )
    })?;
    let signer = state.local_signer.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "NODE_PRIVATE_KEY_PATH must be configured before withdrawing local routes",
        )
    })?;
    let timestamp = now();
    let current = state
        .route_store
        .candidate_for_origin(route_id, local_id, timestamp)
        .map_err(internal_error)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "active local route not found"))?;
    let sequence = current
        .announcement
        .sequence
        .checked_add(1)
        .ok_or_else(|| error(StatusCode::CONFLICT, "route sequence is exhausted"))?;
    let withdrawal = RouteWithdrawal {
        route_id,
        service_name: current.announcement.service_name,
        origin_id: local_id.to_string(),
        origin_signature_algorithm: signer.algorithm().to_string(),
        origin_public_key: signer.public_key_hex().map_err(internal_error)?,
        sequence,
        withdrawn_at: timestamp,
    };
    let signed = SignedRouteWithdrawal::sign_with(withdrawal, signer)
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    state
        .route_store
        .apply_withdrawal(&signed, timestamp)
        .map_err(|message| error(StatusCode::CONFLICT, message))?;
    Ok(Json(signed))
}

async fn resolve_routes(
    State(state): State<AppState>,
    Query(query): Query<RouteResolveQuery>,
) -> Result<Json<Vec<SignedRouteAnnouncement>>, (StatusCode, Json<ErrorResponse>)> {
    if query.service_name.trim().is_empty() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "service_name must not be empty",
        ));
    }
    state
        .route_store
        .candidates(&query.service_name, now())
        .map(Json)
        .map_err(internal_error)
}

#[derive(Debug, Deserialize)]
struct RouteSelectionQuery {
    service_name: String,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct FederatedRouteSelectionQuery {
    service_name: String,
    limit: Option<usize>,
}

#[derive(Debug, Serialize)]
struct RouteSelectionResult {
    route: SignedRouteAnnouncement,
    provenance: route_evidence::RouteProvenance,
    score: ProviderScoreBreakdown,
    health: Option<endpoint_health_store::EndpointHealthSummary>,
}

#[derive(Debug, Serialize)]
struct FederatedRouteSelectionResponse {
    selection: Vec<RouteSelectionResult>,
    resolved_route_count: usize,
    resolution_partial: bool,
    neighbour_errors: Vec<ai_core::federated_resolution::NeighbourResolveError>,
    responder_id: String,
    request_id: Uuid,
}

#[derive(Debug, Deserialize)]
struct RouteDiscoverySelectionRequest {
    query: ai_core::route_discovery::RouteDiscoveryQuery,
    limit: Option<usize>,
}

#[derive(Debug, Serialize)]
struct RouteDiscoverySelectionResult {
    route: SignedRouteAnnouncement,
    provenance: route_evidence::RouteProvenance,
    score: ProviderScoreBreakdown,
    health: endpoint_health_store::EndpointHealthSummary,
    discovery_match: ai_core::route_discovery::RouteDiscoveryMatch,
}

#[derive(Debug, Serialize)]
struct RouteDiscoverySelectionResponse {
    selection: Vec<RouteDiscoverySelectionResult>,
    scanned_route_count: usize,
    scan_limit_reached: bool,
}

#[derive(Debug, Serialize)]
struct FederatedRouteDiscoverySelectionResponse {
    selection: Vec<RouteDiscoverySelectionResult>,
    resolved_route_count: usize,
    resolution_partial: bool,
    scan_limit_reached: bool,
    neighbour_errors: Vec<ai_core::federated_resolution::NeighbourResolveError>,
    responder_id: String,
    request_id: Uuid,
}

#[derive(Debug, Deserialize)]
struct EndpointHealthObservationRequest {
    service_name: String,
    route_id: String,
    origin_id: String,
    success: bool,
    latency_ms: Option<u32>,
}

/// Accept a result from an operator-controlled endpoint observer. The caller
/// identifies a route, never a URL; the endpoint is taken from the verified
/// signed route currently held in the local cache.
async fn record_endpoint_health_observation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<EndpointHealthObservationRequest>,
) -> Result<Json<endpoint_health_store::EndpointHealthSummary>, (StatusCode, Json<ErrorResponse>)> {
    authorize_operator(&state, &headers)?;
    if request.service_name.trim().is_empty() || request.service_name.len() > 253 {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "service_name must contain 1 to 253 characters",
        ));
    }
    let route_id = Uuid::parse_str(&request.route_id)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "route_id must be a UUID"))?;
    let timestamp = now();
    let envelopes = state
        .route_store
        .candidate_envelopes(&request.service_name, timestamp)
        .map_err(internal_error)?;
    let envelope = envelopes
        .into_iter()
        .find(|envelope| {
            envelope.announcement.announcement.route_id == route_id
                && envelope.announcement.announcement.origin_id == request.origin_id
        })
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "active route not found"))?;
    let (advertiser_id, _, _) = envelope.immediate_advertiser();
    let peer = state
        .peer_store
        .get(advertiser_id)
        .map_err(internal_error)?;
    route_evidence::candidate_from_route(
        &envelope,
        state.node_id.as_deref(),
        peer.as_ref(),
        &request.service_name,
        timestamp,
    )
    .map_err(|message| error(StatusCode::UNPROCESSABLE_ENTITY, message))?
    .ok_or_else(|| {
        error(
            StatusCode::FORBIDDEN,
            "route provenance is not eligible for health observation",
        )
    })?;

    let route = &envelope.announcement.announcement;
    state
        .endpoint_health_store
        .record(&endpoint_health_store::EndpointHealthObservation {
            route_id: route.route_id.to_string(),
            origin_id: route.origin_id.clone(),
            endpoint: route.endpoint.clone(),
            observed_at: timestamp,
            success: request.success,
            latency_ms: request.latency_ms,
        })
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    state
        .endpoint_health_store
        .summary(
            &route.route_id.to_string(),
            &route.origin_id,
            &route.endpoint,
            timestamp,
        )
        .map(Json)
        .map_err(internal_error)
}

/// Rank locally cached routes using verified provenance and any fresh,
/// route-bound endpoint-health observations. Price remains unknown until a
/// comparable quote evidence adapter is implemented.

#[derive(Debug, Deserialize)]
struct EndpointProbeRequest {
    service_name: String,
    route_id: String,
    origin_id: String,
}

async fn probe_route_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<EndpointProbeRequest>,
) -> Result<Json<endpoint_health_store::EndpointHealthSummary>, (StatusCode, Json<ErrorResponse>)> {
    authorize_operator(&state, &headers)?;
    if request.service_name.trim().is_empty() || request.service_name.len() > 253 {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "service_name must contain 1 to 253 characters",
        ));
    }
    let route_id = Uuid::parse_str(&request.route_id)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "route_id must be a UUID"))?;
    let timestamp = now();
    let envelopes = state
        .route_store
        .candidate_envelopes(&request.service_name, timestamp)
        .map_err(internal_error)?;
    let envelope = envelopes
        .into_iter()
        .find(|envelope| {
            envelope.announcement.announcement.route_id == route_id
                && envelope.announcement.announcement.origin_id == request.origin_id
        })
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "active route not found"))?;
    let (advertiser_id, _, _) = envelope.immediate_advertiser();
    let peer = state
        .peer_store
        .get(advertiser_id)
        .map_err(internal_error)?;
    route_evidence::candidate_from_route(
        &envelope,
        state.node_id.as_deref(),
        peer.as_ref(),
        &request.service_name,
        timestamp,
    )
    .map_err(|message| error(StatusCode::UNPROCESSABLE_ENTITY, message))?
    .ok_or_else(|| {
        error(
            StatusCode::FORBIDDEN,
            "route provenance is not eligible for probing",
        )
    })?;

    let allowed_hosts: std::collections::HashSet<String> = env::var("ENDPOINT_PROBE_ALLOWED_HOSTS")
        .unwrap_or_default()
        .split(',')
        .map(|host| host.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|host| !host.is_empty())
        .collect();
    if allowed_hosts.is_empty() {
        return Err(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "endpoint probing is disabled; configure ENDPOINT_PROBE_ALLOWED_HOSTS",
        ));
    }

    let route = &envelope.announcement.announcement;
    let previous = state
        .endpoint_health_store
        .summary(
            &route.route_id.to_string(),
            &route.origin_id,
            &route.endpoint,
            timestamp,
        )
        .map_err(internal_error)?;
    if previous.last_observed_at.is_some_and(|last| {
        timestamp.saturating_sub(last) < endpoint_health_store::MIN_OBSERVATION_INTERVAL_SECS
    }) {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            "route endpoint was probed too recently",
        ));
    }
    let latency_ms = endpoint_probe::probe_endpoint(&route.endpoint, &allowed_hosts)
        .await
        .map_err(|message| error(StatusCode::FORBIDDEN, message))?;
    state
        .endpoint_health_store
        .record(&endpoint_health_store::EndpointHealthObservation {
            route_id: route.route_id.to_string(),
            origin_id: route.origin_id.clone(),
            endpoint: route.endpoint.clone(),
            observed_at: now(),
            success: latency_ms.is_some(),
            latency_ms,
        })
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    state
        .endpoint_health_store
        .summary(
            &route.route_id.to_string(),
            &route.origin_id,
            &route.endpoint,
            now(),
        )
        .map(Json)
        .map_err(internal_error)
}

fn select_cached_routes(
    state: &AppState,
    service_name: &str,
    limit: usize,
    timestamp: i64,
) -> Result<Vec<RouteSelectionResult>, (StatusCode, Json<ErrorResponse>)> {
    let envelopes = state
        .route_store
        .candidate_envelopes(service_name, timestamp)
        .map_err(internal_error)?;
    let mut evidence = Vec::new();
    for envelope in envelopes {
        let (advertiser_id, _, _) = envelope.immediate_advertiser();
        let peer = state
            .peer_store
            .get(advertiser_id)
            .map_err(internal_error)?;
        if let Some(mut item) = route_evidence::candidate_from_route(
            &envelope,
            state.node_id.as_deref(),
            peer.as_ref(),
            service_name,
            timestamp,
        )
        .map_err(|message| error(StatusCode::UNPROCESSABLE_ENTITY, message))?
        {
            let health = state
                .endpoint_health_store
                .summary(&item.route_id, &item.origin_id, &item.endpoint, timestamp)
                .map_err(internal_error)?;
            item.candidate.availability_basis_points = health.availability_basis_points;
            evidence.push((item, envelope.announcement, health));
        }
    }
    let candidates: Vec<_> = evidence
        .iter()
        .map(|(item, _, _)| item.candidate.clone())
        .collect();
    let ranked = rank_providers(&candidates, &ProviderSelectionPolicy::default())
        .map_err(|message| error(StatusCode::INTERNAL_SERVER_ERROR, message))?;
    let mut results = Vec::with_capacity(ranked.len().min(limit));
    for ranked_item in ranked.into_iter().take(limit) {
        if let Some((item, route, health)) = evidence
            .iter()
            .find(|(item, _, _)| item.candidate.provider_id == ranked_item.provider_id)
        {
            results.push(RouteSelectionResult {
                route: route.clone(),
                provenance: item.provenance.clone(),
                score: ranked_item.score,
                health: Some(health.clone()),
            });
        }
    }
    Ok(results)
}

/// Bounded local discovery over the active route cache. Federation is added
/// separately; this endpoint never implies that remote peers were queried.
async fn select_routes_by_capability(
    State(state): State<AppState>,
    Json(request): Json<RouteDiscoverySelectionRequest>,
) -> Result<Json<RouteDiscoverySelectionResponse>, (StatusCode, Json<ErrorResponse>)> {
    request
        .query
        .validate()
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    let limit = request.limit.unwrap_or(20);
    if !(1..=100).contains(&limit) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 100",
        ));
    }

    const MAX_LOCAL_DISCOVERY_SCAN: usize = 1_000;
    let timestamp = now();
    let envelopes = state
        .route_store
        .all_candidate_envelopes(timestamp, MAX_LOCAL_DISCOVERY_SCAN)
        .map_err(internal_error)?;
    let scanned_route_count = envelopes.len();
    let scan_limit_reached = scanned_route_count == MAX_LOCAL_DISCOVERY_SCAN;
    let mut evidence = Vec::new();

    for envelope in envelopes {
        let (advertiser_id, _, _) = envelope.immediate_advertiser();
        let peer = state
            .peer_store
            .get(advertiser_id)
            .map_err(internal_error)?;
        if let Some((mut item, discovery_match)) = route_evidence::candidate_from_discovery_query(
            &envelope,
            state.node_id.as_deref(),
            peer.as_ref(),
            &request.query,
            timestamp,
        )
        .map_err(|message| error(StatusCode::UNPROCESSABLE_ENTITY, message))?
        {
            let health = state
                .endpoint_health_store
                .summary(&item.route_id, &item.origin_id, &item.endpoint, timestamp)
                .map_err(internal_error)?;
            item.candidate.availability_basis_points = health.availability_basis_points;
            evidence.push((item, envelope.announcement, health, discovery_match));
        }
    }

    let candidates = evidence
        .iter()
        .map(|(item, _, _, _)| item.candidate.clone())
        .collect::<Vec<_>>();
    let ranked = rank_providers(&candidates, &ProviderSelectionPolicy::default())
        .map_err(|message| error(StatusCode::INTERNAL_SERVER_ERROR, message))?;
    let mut selection = Vec::with_capacity(ranked.len().min(limit));
    for ranked_item in ranked.into_iter().take(limit) {
        if let Some((item, route, health, discovery_match)) = evidence
            .iter()
            .find(|(item, _, _, _)| item.candidate.provider_id == ranked_item.provider_id)
        {
            selection.push(RouteDiscoverySelectionResult {
                route: route.clone(),
                provenance: item.provenance.clone(),
                score: ranked_item.score,
                health: health.clone(),
                discovery_match: discovery_match.clone(),
            });
        }
    }
    Ok(Json(RouteDiscoverySelectionResponse {
        selection,
        scanned_route_count,
        scan_limit_reached,
    }))
}

/// Federated capability discovery. Remote nodes evaluate the same bounded
/// query; imported routes are then re-admitted and ranked locally.
async fn select_routes_by_capability_federated(
    State(state): State<AppState>,
    Json(request): Json<RouteDiscoverySelectionRequest>,
) -> Result<Json<FederatedRouteDiscoverySelectionResponse>, (StatusCode, Json<ErrorResponse>)> {
    request
        .query
        .validate()
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    let limit = request.limit.unwrap_or(20);
    if !(1..=20).contains(&limit) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "federated discovery limit must be between 1 and 20",
        ));
    }
    let local_peer_id = state.node_id.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "federated discovery requires NODE_ID",
        )
    })?;
    let local_signer = state.local_signer.clone().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "federated discovery requires NODE_PRIVATE_KEY_PATH",
        )
    })?;
    let client_config = state.peer_client_config.clone().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "federated discovery requires PEER_TLS_TRUST_ROOTS_PATH",
        )
    })?;

    let resolution = crate::federated_peer::resolve_discovery_from_origin(
        request.query.clone(),
        limit,
        local_peer_id,
        local_signer,
        state.peer_store.clone(),
        state.route_store.clone(),
        state.neighbour_store.clone(),
        state.peer_sessions.clone(),
        state.crypto_registry.clone(),
        client_config,
        state.federated_coordinator.clone(),
    )
    .await
    .map_err(|message| {
        let status = if message.contains("expired") || message.contains("deadline") {
            StatusCode::GATEWAY_TIMEOUT
        } else if message.contains("capacity") || message.contains("waiter limit") {
            StatusCode::TOO_MANY_REQUESTS
        } else {
            StatusCode::BAD_GATEWAY
        };
        error(status, message)
    })?;

    const MAX_LOCAL_DISCOVERY_SCAN: usize = 1_000;
    let timestamp = now();
    let envelopes = state
        .route_store
        .all_candidate_envelopes(timestamp, MAX_LOCAL_DISCOVERY_SCAN)
        .map_err(internal_error)?;
    let scan_limit_reached = envelopes.len() == MAX_LOCAL_DISCOVERY_SCAN;
    let mut evidence = Vec::new();
    for envelope in envelopes {
        let (advertiser_id, _, _) = envelope.immediate_advertiser();
        let peer = state
            .peer_store
            .get(advertiser_id)
            .map_err(internal_error)?;
        if let Some((mut item, discovery_match)) = route_evidence::candidate_from_discovery_query(
            &envelope,
            state.node_id.as_deref(),
            peer.as_ref(),
            &request.query,
            timestamp,
        )
        .map_err(|message| error(StatusCode::UNPROCESSABLE_ENTITY, message))?
        {
            let health = state
                .endpoint_health_store
                .summary(&item.route_id, &item.origin_id, &item.endpoint, timestamp)
                .map_err(internal_error)?;
            item.candidate.availability_basis_points = health.availability_basis_points;
            evidence.push((item, envelope.announcement, health, discovery_match));
        }
    }
    let candidates = evidence
        .iter()
        .map(|(item, _, _, _)| item.candidate.clone())
        .collect::<Vec<_>>();
    let ranked = rank_providers(&candidates, &ProviderSelectionPolicy::default())
        .map_err(|message| error(StatusCode::INTERNAL_SERVER_ERROR, message))?;
    let mut selection = Vec::with_capacity(ranked.len().min(limit));
    for ranked_item in ranked.into_iter().take(limit) {
        if let Some((item, route, health, discovery_match)) = evidence
            .iter()
            .find(|(item, _, _, _)| item.candidate.provider_id == ranked_item.provider_id)
        {
            selection.push(RouteDiscoverySelectionResult {
                route: route.clone(),
                provenance: item.provenance.clone(),
                score: ranked_item.score,
                health: health.clone(),
                discovery_match: discovery_match.clone(),
            });
        }
    }
    Ok(Json(FederatedRouteDiscoverySelectionResponse {
        selection,
        resolved_route_count: resolution.routes.len(),
        resolution_partial: resolution.partial || scan_limit_reached,
        scan_limit_reached,
        neighbour_errors: resolution.neighbour_errors,
        responder_id: resolution.responder_id,
        request_id: resolution.request_id,
    }))
}

async fn select_routes(
    State(state): State<AppState>,
    Query(query): Query<RouteSelectionQuery>,
) -> Result<Json<Vec<RouteSelectionResult>>, (StatusCode, Json<ErrorResponse>)> {
    if query.service_name.trim().is_empty() || query.service_name.len() > 253 {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "service_name must contain 1 to 253 characters",
        ));
    }
    let limit = query.limit.unwrap_or(20);
    if !(1..=100).contains(&limit) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 100",
        ));
    }
    select_cached_routes(&state, &query.service_name, limit, now()).map(Json)
}

async fn select_routes_federated(
    State(state): State<AppState>,
    Query(query): Query<FederatedRouteSelectionQuery>,
) -> Result<Json<FederatedRouteSelectionResponse>, (StatusCode, Json<ErrorResponse>)> {
    if query.service_name.trim().is_empty() || query.service_name.len() > 253 {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "service_name must contain 1 to 253 characters",
        ));
    }
    let limit = query.limit.unwrap_or(20);
    if !(1..=100).contains(&limit) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 100",
        ));
    }
    let local_peer_id = state.node_id.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "federated selection requires NODE_ID",
        )
    })?;
    let local_signer = state.local_signer.clone().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "federated selection requires NODE_PRIVATE_KEY_PATH",
        )
    })?;
    let client_config = state.peer_client_config.clone().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "federated selection requires PEER_TLS_TRUST_ROOTS_PATH",
        )
    })?;

    let resolution = crate::federated_peer::resolve_from_origin(
        query.service_name.clone(),
        limit,
        true,
        local_peer_id,
        local_signer,
        state.peer_store.clone(),
        state.route_store.clone(),
        state.neighbour_store.clone(),
        state.peer_sessions.clone(),
        state.crypto_registry.clone(),
        client_config,
        state.federated_coordinator.clone(),
    )
    .await
    .map_err(|message| {
        let status = if message.contains("expired") || message.contains("deadline") {
            StatusCode::GATEWAY_TIMEOUT
        } else if message.contains("capacity") || message.contains("waiter limit") {
            StatusCode::TOO_MANY_REQUESTS
        } else {
            StatusCode::BAD_GATEWAY
        };
        error(status, message)
    })?;

    let selection = select_cached_routes(&state, &query.service_name, limit, now())?;
    Ok(Json(FederatedRouteSelectionResponse {
        selection,
        resolved_route_count: resolution.routes.len(),
        resolution_partial: resolution.partial,
        neighbour_errors: resolution.neighbour_errors,
        responder_id: resolution.responder_id,
        request_id: resolution.request_id,
    }))
}

async fn resolve_routes_federated(
    State(state): State<AppState>,
    Query(query): Query<RouteResolveQuery>,
) -> Result<
    Json<ai_core::federated_resolution::FederatedResolveResponse>,
    (StatusCode, Json<ErrorResponse>),
> {
    if query.service_name.trim().is_empty() || query.service_name.len() > 253 {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "service_name must contain 1 to 253 characters",
        ));
    }
    if query.max_results == Some(0) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "max_results must be at least 1",
        ));
    }
    let local_peer_id = state.node_id.as_deref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "federated resolution requires NODE_ID",
        )
    })?;
    let local_signer = state.local_signer.clone().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "federated resolution requires NODE_PRIVATE_KEY_PATH",
        )
    })?;
    let client_config = state.peer_client_config.clone().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "federated resolution requires PEER_TLS_TRUST_ROOTS_PATH",
        )
    })?;

    crate::federated_peer::resolve_from_origin(
        query.service_name,
        query
            .max_results
            .unwrap_or(ai_core::federated_resolution::MAX_FEDERATED_RESOLVE_RESULTS),
        false,
        local_peer_id,
        local_signer,
        state.peer_store,
        state.route_store,
        state.neighbour_store,
        state.peer_sessions,
        state.crypto_registry,
        client_config,
        state.federated_coordinator,
    )
    .await
    .map(Json)
    .map_err(|message| {
        let status = if message.contains("expired") || message.contains("deadline") {
            StatusCode::GATEWAY_TIMEOUT
        } else if message.contains("capacity") || message.contains("waiter limit") {
            StatusCode::TOO_MANY_REQUESTS
        } else {
            StatusCode::BAD_GATEWAY
        };
        error(status, message)
    })
}

async fn set_peer_permissions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(peer_id): Path<String>,
    Json(request): Json<SetPeerPermissionsRequest>,
) -> Result<Json<ai_core::peer::PeerRecord>, (StatusCode, Json<ErrorResponse>)> {
    authorize_operator(&state, &headers)?;
    let mut peer = state
        .peer_store
        .get(&peer_id)
        .map_err(internal_error)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "peer not found"))?;
    if matches!(
        peer.status,
        ai_core::peer::PeerStatus::Approved | ai_core::peer::PeerStatus::Revoked
    ) {
        return Err(error(
            StatusCode::CONFLICT,
            "suspend the peer before changing its permissions",
        ));
    }
    let previous_permissions = peer.permissions.clone();
    peer.permissions = request.permissions;
    peer.updated_at = now().max(peer.created_at);
    state
        .peer_store
        .insert(&peer)
        .map_err(|message| error(StatusCode::CONFLICT, message))?;
    state
        .peer_audit_store
        .append(
            &peer_id,
            "peer_permissions_changed",
            peer.updated_at,
            serde_json::json!({
                "from": previous_permissions,
                "to": peer.permissions
            }),
        )
        .map_err(internal_error)?;
    Ok(Json(peer))
}

async fn set_peer_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(peer_id): Path<String>,
    Json(request): Json<SetPeerStatusRequest>,
) -> Result<Json<ai_core::peer::PeerRecord>, (StatusCode, Json<ErrorResponse>)> {
    authorize_operator(&state, &headers)?;
    if request.status == ai_core::peer::PeerStatus::Pending {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "pending is only assigned when a peer is first registered",
        ));
    }
    let previous = state
        .peer_store
        .get(&peer_id)
        .map_err(internal_error)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "peer not found"))?;
    let updated = state
        .peer_store
        .set_status(&peer_id, request.status, now())
        .map_err(|message| {
            let status = if message == "peer not found" {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::CONFLICT
            };
            error(status, message)
        })?;
    if updated.status != ai_core::peer::PeerStatus::Approved {
        state
            .peer_sessions
            .revoke_peer_sessions(&peer_id)
            .map_err(internal_error)?;
        state
            .route_store
            .invalidate_peer_routes(&peer_id)
            .map_err(internal_error)?;
        state
            .neighbour_store
            .deactivate(&peer_id)
            .map_err(internal_error)?;
    }
    state
        .peer_audit_store
        .append(
            &peer_id,
            "peer_status_changed",
            updated.updated_at,
            serde_json::json!({
                "from": previous.status,
                "to": updated.status
            }),
        )
        .map_err(internal_error)?;
    Ok(Json(updated))
}

fn app(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/registry", post(register))
        .route("/v1/registry/{id}", get(resolve_by_id).put(update))
        .route("/v1/registry/{id}/revoke", post(revoke))
        .route("/v1/resolve", get(resolve_by_name))
        .route("/v1/discover", get(discover))
        .route("/v1/agents/descriptors", post(publish_agent_descriptor))
        .route(
            "/v1/agents/descriptors/{agent_id}",
            get(get_agent_descriptor),
        )
        .route("/v1/agents/discover", get(discover_agents))
        .route("/v1/agents/search", get(search_agents))
        .route("/v1/agents/search/federated", get(search_agents_federated))
        .route("/v1/admin/agents/identities", post(register_agent_identity))
        .route("/v1/routes/resolve", get(resolve_routes))
        .route("/v1/routes/select", get(select_routes))
        .route(
            "/v1/routes/discover/select",
            post(select_routes_by_capability),
        )
        .route(
            "/v1/routes/discover/select/federated",
            post(select_routes_by_capability_federated),
        )
        .route("/v1/routes/select/federated", get(select_routes_federated))
        .route(
            "/v1/admin/endpoint-health/observations",
            post(record_endpoint_health_observation),
        )
        .route("/v1/admin/routes/probe", post(probe_route_endpoint))
        .route(
            "/v1/routes/resolve/federated",
            get(resolve_routes_federated),
        )
        .route("/v1/admin/routes", post(create_local_route))
        .route(
            "/v1/admin/routes/{route_id}/withdraw",
            post(withdraw_local_route),
        )
        .route("/v1/admin/peers", get(list_peers).post(create_peer))
        .route("/v1/admin/neighbours", get(list_neighbours))
        .route("/v1/admin/peer-health", get(list_peer_health))
        .route("/v1/admin/network/overview", get(network_overview))
        .route("/v1/admin/peer-audit", get(list_peer_audit))
        .route(
            "/v1/admin/neighbours/{peer_id}/retry",
            post(request_peer_retry),
        )
        .route(
            "/v1/admin/membership/candidates",
            get(list_membership_candidates),
        )
        .route(
            "/v1/admin/membership/candidates/{peer_id}/verify",
            post(verify_membership_candidate),
        )
        .route(
            "/v1/admin/peers/{peer_id}/permissions",
            put(set_peer_permissions),
        )
        .route("/v1/admin/peers/{peer_id}/status", put(set_peer_status))
        .route("/v1/peer/session/challenge", post(issue_peer_challenge))
        .route("/v1/peer/session/verify", post(complete_peer_session))
        .route("/v1/peer/session/respond", post(respond_to_peer_challenge))
        .route("/v1/peer/session", get(get_peer_session))
        .with_state(state)
}

#[tokio::main]
async fn main() {
    let database_path =
        env::var("DATABASE_PATH").unwrap_or_else(|_| "data/agent-internet.sqlite3".into());
    let admin_token = env::var("ADMIN_TOKEN").ok();
    if admin_token.as_ref().is_some_and(|token| token.len() < 32) {
        panic!("ADMIN_TOKEN must contain at least 32 characters");
    }
    let node_id = env::var("NODE_ID").ok();
    let allowed_algorithms = env::var("NODE_ALLOWED_SIGNATURE_ALGORITHMS")
        .unwrap_or_else(|_| "ed25519,ml-dsa-65".into());
    let allowed_algorithms: Vec<&str> = allowed_algorithms
        .split(',')
        .map(str::trim)
        .filter(|algorithm| !algorithm.is_empty())
        .collect();
    let crypto_registry = PeerCryptoRegistry::with_algorithms(&allowed_algorithms)
        .expect("NODE_ALLOWED_SIGNATURE_ALGORITHMS contains an unsupported or empty algorithm set");
    let local_signer = env::var("NODE_PRIVATE_KEY_PATH").ok().map(|path| {
        let algorithm = env::var("NODE_SIGNATURE_ALGORITHM").unwrap_or_else(|_| "ed25519".into());
        let secret_hex =
            std::fs::read_to_string(path).expect("Failed to read NODE_PRIVATE_KEY_PATH");
        let secret = hex::decode(secret_hex.trim())
            .expect("Node private key file must contain hexadecimal key material");
        PeerSigningKey::from_secret(&crypto_registry, &algorithm, secret)
            .expect("Configured node signature algorithm/key is unsupported or invalid")
    });
    let mut state = AppState::open_with_peer_crypto(
        FsPath::new(&database_path),
        admin_token,
        node_id,
        local_signer,
        crypto_registry,
    )
    .expect("Failed to open registry database");

    if let Ok(path) = env::var("BOOTSTRAP_PEERS_PATH") {
        let added = bootstrap::load_bootstrap_peers(
            FsPath::new(&path),
            &state.peer_store,
            &state.crypto_registry,
        )
        .expect("Could not load operator-pinned bootstrap peers");
        println!("Loaded {added} new bootstrap peer(s) from {path}");
    }

    let peer_client_config = env::var("PEER_TLS_TRUST_ROOTS_PATH").ok().map(|path| {
        peer_transport::load_client_config(FsPath::new(&path))
            .expect("Could not load peer TLS trust roots")
    });
    state.peer_client_config = peer_client_config.clone();

    if let Ok(bind_address) = env::var("PEER_TLS_BIND_ADDR") {
        let local_peer_id = state
            .node_id
            .clone()
            .expect("NODE_ID is required when PEER_TLS_BIND_ADDR is configured");
        let local_signer = state
            .local_signer
            .clone()
            .expect("NODE_PRIVATE_KEY_PATH is required when PEER_TLS_BIND_ADDR is configured");
        let certificate_path = env::var("PEER_TLS_CERT_PATH")
            .expect("PEER_TLS_CERT_PATH is required when PEER_TLS_BIND_ADDR is configured");
        let private_key_path = env::var("PEER_TLS_KEY_PATH")
            .expect("PEER_TLS_KEY_PATH is required when PEER_TLS_BIND_ADDR is configured");
        let bind_address: SocketAddr = bind_address
            .parse()
            .expect("PEER_TLS_BIND_ADDR must be a socket address");
        let server_config = peer_transport::load_server_config(
            FsPath::new(&certificate_path),
            FsPath::new(&private_key_path),
        )
        .expect("Could not load hybrid peer TLS server configuration");
        let peer_store = state.peer_store.clone();
        let route_store = state.route_store.clone();
        let membership_store = state.membership_store.clone();
        let agent_descriptor_store = state.agent_descriptor_store.clone();
        let imported_agent_descriptor_store = state.imported_agent_descriptor_store.clone();
        let neighbour_store = state.neighbour_store.clone();
        let crypto_registry = state.crypto_registry.clone();
        let sessions = state.peer_sessions.clone();
        let coordinator = state.federated_coordinator.clone();
        let client_config = peer_client_config.clone();
        tokio::spawn(async move {
            if let Err(error) = route_exchange::run_peer_listener(
                bind_address,
                server_config,
                local_peer_id,
                local_signer,
                peer_store,
                route_store,
                membership_store,
                agent_descriptor_store,
                neighbour_store,
                crypto_registry,
                sessions,
                client_config,
                coordinator,
                imported_agent_descriptor_store,
            )
            .await
            {
                eprintln!("Peer TLS listener stopped: {error}");
            }
        });
    }

    if let Some(client_config) = peer_client_config {
        let local_peer_id = state
            .node_id
            .clone()
            .expect("NODE_ID is required when outbound peer sync is configured");
        let local_signer = state
            .local_signer
            .clone()
            .expect("NODE_PRIVATE_KEY_PATH is required when outbound peer sync is configured");
        let sync_interval = env::var("PEER_SYNC_INTERVAL_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(route_exchange::DEFAULT_SYNC_INTERVAL_SECS);
        tokio::spawn(route_exchange::run_peer_sync_loop(
            local_peer_id,
            local_signer,
            state.peer_sessions.clone(),
            state.peer_store.clone(),
            state.route_store.clone(),
            state.agent_descriptor_store.clone(),
            state.neighbour_store.clone(),
            state.crypto_registry.clone(),
            client_config,
            sync_interval,
        ));
    }

    let application = app(state);
    let port = env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(3000);
    let host = env::var("HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let ip = host
        .parse::<IpAddr>()
        .expect("HOST must be a valid IPv4 or IPv6 address");
    let address = SocketAddr::new(ip, port);
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .expect("Failed to bind HTTP listener");
    println!("Agent Internet server listening on http://{address}");
    axum::serve(listener, application)
        .await
        .expect("Server failed");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use tower::ServiceExt;

    fn signed_record(
        key: &SigningKey,
        id: Uuid,
        name: &str,
        endpoint: &str,
    ) -> SignedServiceRecord {
        let record = ServiceRecord {
            id,
            name: name.into(),
            endpoint: endpoint.into(),
            capabilities: vec!["weather".into(), "forecast".into()],
            constraints: serde_json::json!({"region":"global","formats":["json","xml"]}),
            public_key: hex::encode(key.verifying_key().to_bytes()),
        };
        let signature = key.sign(&serde_jcs::to_vec(&record).unwrap());
        SignedServiceRecord {
            record,
            signature: hex::encode(signature.to_bytes()),
        }
    }

    async fn send(
        router: Router,
        method: &str,
        uri: String,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let request = builder
            .body(
                body.map(|v| Body::from(v.to_string()))
                    .unwrap_or_else(Body::empty),
            )
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, value)
    }

    async fn send_bearer(
        router: Router,
        method: &str,
        uri: String,
        token: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"));
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let request = builder
            .body(
                body.map(|value| Body::from(value.to_string()))
                    .unwrap_or_else(Body::empty),
            )
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, value)
    }

    #[tokio::test]
    async fn peer_health_retry_and_audit_apis_are_operator_authenticated() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("peer-operations.sqlite3");
        let token = "peer-operations-admin-token-with-more-than-32-characters";
        let state = AppState::open_with_admin_token(&path, Some(token.into())).unwrap();
        let router = app(state.clone());
        let key = SigningKey::from_bytes(&[171u8; 32]);
        let request = serde_json::json!({
            "peer_id": "node-ops",
            "public_key": hex::encode(key.verifying_key().to_bytes()),
            "endpoint": "https://node-ops.example.test",
            "max_imported_routes": 250
        });
        let (status, _) = send_bearer(
            router.clone(),
            "POST",
            "/v1/admin/peers".into(),
            token,
            Some(request),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        let (status, _) = send_bearer(
            router.clone(),
            "PUT",
            "/v1/admin/peers/node-ops/status".into(),
            token,
            Some(serde_json::json!({"status":"approved"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // Simulate a temporary network outage. Three consecutive failures
        // deactivate the neighbour, but must not change its trust status.
        let peers = state.peer_store.list().unwrap();
        let timestamp = now();
        assert_eq!(
            state
                .neighbour_store
                .refresh(&peers, "node-local", timestamp)
                .unwrap(),
            vec!["node-ops"]
        );
        state
            .neighbour_store
            .record_failure("node-ops", timestamp + 1, "connection refused")
            .unwrap();
        state
            .neighbour_store
            .record_failure("node-ops", timestamp + 2, "connection refused")
            .unwrap();
        let failed = state
            .neighbour_store
            .record_failure("node-ops", timestamp + 3, "connection refused")
            .unwrap();
        assert!(!failed.active);
        assert_eq!(failed.consecutive_failures, 3);
        assert_eq!(failed.next_attempt_at, timestamp + 8);
        assert_eq!(
            state.peer_store.get("node-ops").unwrap().unwrap().status,
            ai_core::peer::PeerStatus::Approved
        );

        // Operator retry clears the backoff but does not itself activate the
        // peer. The normal neighbour refresh performs the recovery selection.
        let (status, retry) = send_bearer(
            router.clone(),
            "POST",
            "/v1/admin/neighbours/node-ops/retry".into(),
            token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(retry["active"], false);
        assert_eq!(retry["consecutive_failures"], 0);
        assert_eq!(
            state
                .neighbour_store
                .get("node-ops")
                .unwrap()
                .unwrap()
                .active,
            false
        );
        assert_eq!(
            state
                .neighbour_store
                .refresh(&peers, "node-local", now())
                .unwrap(),
            vec!["node-ops"]
        );
        assert!(
            state
                .neighbour_store
                .get("node-ops")
                .unwrap()
                .unwrap()
                .active
        );

        let (status, health) = send_bearer(
            router.clone(),
            "GET",
            "/v1/admin/peer-health".into(),
            token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(health[0]["peer"]["status"], "approved");
        assert_eq!(health[0]["neighbour"]["active"], true);

        let (status, audit) = send_bearer(
            router.clone(),
            "GET",
            "/v1/admin/peer-audit?limit=20".into(),
            token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let actions: Vec<&str> = audit
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["action"].as_str().unwrap())
            .collect();
        assert!(actions.contains(&"peer_created"));
        assert!(actions.contains(&"peer_status_changed"));
        assert!(actions.contains(&"peer_retry_requested"));

        let (status, _) = send(router, "GET", "/v1/admin/peer-audit".into(), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn network_overview_is_authenticated_local_and_read_only() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("network-overview.sqlite3");
        let token = "network-overview-admin-token-with-more-than-32-characters";
        let state = AppState::open_with_admin_token(&path, Some(token.into())).unwrap();
        let key = SigningKey::from_bytes(&[177u8; 32]);
        let peer = ai_core::peer::PeerRecord {
            peer_id: "node-pending".into(),
            signature_algorithm: "ed25519".into(),
            public_key: hex::encode(key.verifying_key().to_bytes()),
            endpoint: "https://node-pending.example.test".into(),
            status: ai_core::peer::PeerStatus::Pending,
            permissions: Default::default(),
            max_imported_routes: 100,
            created_at: 100,
            updated_at: 100,
        };
        state.peer_store.insert(&peer).unwrap();
        let router = app(state.clone());

        let (status, _) = send(
            router.clone(),
            "GET",
            "/v1/admin/network/overview".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, overview) = send_bearer(
            router.clone(),
            "GET",
            "/v1/admin/network/overview".into(),
            token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(overview["perspective"], "local_node_only");
        assert_eq!(overview["peers"]["total"], 1);
        assert_eq!(overview["peers"]["pending"], 1);
        assert_eq!(overview["peers"]["approved"], 0);
        assert_eq!(overview["neighbours"]["active"], 0);
        assert_eq!(
            overview["neighbours"]["max_active"],
            neighbour_store::MAX_ACTIVE_NEIGHBOURS
        );
        assert_eq!(overview["topology"][0]["peer_id"], "node-pending");
        assert_eq!(overview["routes"]["active"], 0);

        // A read-only report must not select or activate a neighbour.
        assert!(state.neighbour_store.list().unwrap().is_empty());
    }

    #[tokio::test]
    async fn local_route_api_publishes_resolves_and_withdraws_signed_routes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("local-routes.sqlite3");
        let token = "local-route-admin-token-with-more-than-32-characters";
        let registry = PeerCryptoRegistry::with_ed25519();
        let signer = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x61; 32]).unwrap();
        let state = AppState::open_with_peer_crypto(
            &path,
            Some(token.into()),
            Some("node-local".into()),
            Some(signer),
            registry,
        )
        .unwrap();
        let router = app(state);
        let request = serde_json::json!({
            "service_name": "weather.lookup",
            "endpoint": "https://weather.example.test/mcp",
            "capabilities": ["weather"],
            "constraints": {"region": "global"},
            "ttl_secs": 3600
        });
        let (status, created) = send_bearer(
            router.clone(),
            "POST",
            "/v1/admin/routes".into(),
            token,
            Some(request),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let signed: SignedRouteAnnouncement = serde_json::from_value(created).unwrap();
        assert_eq!(signed.announcement.origin_id, "node-local");
        signed.verify().unwrap();

        let (status, resolved) = send(
            router.clone(),
            "GET",
            "/v1/routes/resolve?service_name=weather.lookup".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(resolved.as_array().unwrap().len(), 1);

        let (status, withdrawn) = send_bearer(
            router.clone(),
            "POST",
            format!("/v1/admin/routes/{}/withdraw", signed.announcement.route_id),
            token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let signed_withdrawal: SignedRouteWithdrawal = serde_json::from_value(withdrawn).unwrap();
        signed_withdrawal.verify().unwrap();

        let (status, resolved) = send(
            router,
            "GET",
            "/v1/routes/resolve?service_name=weather.lookup".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(resolved.as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn peer_operator_api_requires_token_and_controls_peer_lifecycle() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("registry.sqlite3");
        let token = "test-operator-token-with-more-than-32-characters";
        let state = AppState::open_with_admin_token(&path, Some(token.into())).unwrap();
        let router = app(state);
        let (status, _) = send(router.clone(), "GET", "/v1/admin/peers".into(), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _) = send_bearer(
            router.clone(),
            "GET",
            "/v1/admin/peers".into(),
            "wrong-token",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let key = SigningKey::from_bytes(&[121u8; 32]);
        let request = serde_json::json!({
            "peer_id": "node-b",
            "public_key": hex::encode(key.verifying_key().to_bytes()),
            "endpoint": "https://node-b.example.test",
            "max_imported_routes": 250
        });
        let (status, created) = send_bearer(
            router.clone(),
            "POST",
            "/v1/admin/peers".into(),
            token,
            Some(request),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created["status"], "pending");

        let (status, listed) =
            send_bearer(router.clone(), "GET", "/v1/admin/peers".into(), token, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(listed.as_array().unwrap().len(), 1);

        let (status, approved) = send_bearer(
            router.clone(),
            "PUT",
            "/v1/admin/peers/node-b/status".into(),
            token,
            Some(serde_json::json!({"status":"approved"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(approved["status"], "approved");

        let (status, _) = send_bearer(
            router,
            "PUT",
            "/v1/admin/peers/node-b/status".into(),
            token,
            Some(serde_json::json!({"status":"revoked"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn peer_session_handshake_mutually_authenticates_both_nodes() {
        let directory = tempfile::tempdir().unwrap();
        let registry = PeerCryptoRegistry::with_ed25519();
        let key_a = SigningKey::from_bytes(&[160u8; 32]);
        let key_b = SigningKey::from_bytes(&[161u8; 32]);
        let signer_a =
            PeerSigningKey::from_secret(&registry, "ed25519", key_a.to_bytes().to_vec()).unwrap();
        let signer_b =
            PeerSigningKey::from_secret(&registry, "ed25519", key_b.to_bytes().to_vec()).unwrap();

        let state_a = AppState::open_with_peer_crypto(
            &directory.path().join("node-a.sqlite3"),
            None,
            Some("node-a".into()),
            Some(signer_a),
            registry.clone(),
        )
        .unwrap();
        let state_b = AppState::open_with_peer_crypto(
            &directory.path().join("node-b.sqlite3"),
            None,
            Some("node-b".into()),
            Some(signer_b),
            registry,
        )
        .unwrap();

        let peer_b = ai_core::peer::PeerRecord {
            peer_id: "node-b".into(),
            signature_algorithm: "ed25519".into(),
            public_key: hex::encode(key_b.verifying_key().to_bytes()),
            endpoint: "https://node-b.example.test".into(),
            status: ai_core::peer::PeerStatus::Approved,
            permissions: Default::default(),
            max_imported_routes: 100,
            created_at: now(),
            updated_at: now(),
        };
        let peer_a = ai_core::peer::PeerRecord {
            peer_id: "node-a".into(),
            signature_algorithm: "ed25519".into(),
            public_key: hex::encode(key_a.verifying_key().to_bytes()),
            endpoint: "https://node-a.example.test".into(),
            status: ai_core::peer::PeerStatus::Approved,
            permissions: Default::default(),
            max_imported_routes: 100,
            created_at: now(),
            updated_at: now(),
        };
        state_a.peer_store.insert(&peer_b).unwrap();
        state_b.peer_store.insert(&peer_a).unwrap();

        // A signs a challenge addressed to B. B verifies A's signature against
        // its own approved peer record, then signs the response with B's key.
        let (status, challenge_value) = send(
            app(state_a.clone()),
            "POST",
            "/v1/peer/session/challenge".into(),
            Some(serde_json::json!({"peer_id":"node-b"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let challenge: ai_core::peer::PeerChallenge =
            serde_json::from_value(challenge_value).unwrap();

        let (status, proof_value) = send(
            app(state_b.clone()),
            "POST",
            "/v1/peer/session/respond".into(),
            Some(serde_json::to_value(&challenge).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let proof: ai_core::peer::PeerProof =
            serde_json::from_value(proof_value["proof"].clone()).unwrap();
        let reciprocal_token = proof_value["session"]["token"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(proof_value["session"]["peer_id"], "node-a");
        let (status, reciprocal_session) = send_bearer(
            app(state_b),
            "GET",
            "/v1/peer/session".into(),
            &reciprocal_token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(reciprocal_session["peer_id"], "node-a");

        // A verifies B's proof against its approved peer record and creates
        // a session. Both identities have now been authenticated.
        let (status, credential) = send(
            app(state_a.clone()),
            "POST",
            "/v1/peer/session/verify".into(),
            Some(serde_json::to_value(&proof).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(credential["peer_id"], "node-b");
        let token = credential["token"].as_str().unwrap().to_string();

        let (status, session) = send_bearer(
            app(state_a.clone()),
            "GET",
            "/v1/peer/session".into(),
            &token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(session["peer_id"], "node-b");

        let (status, _) = send(
            app(state_a.clone()),
            "POST",
            "/v1/peer/session/verify".into(),
            Some(serde_json::to_value(&proof).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        state_a
            .peer_store
            .set_status("node-b", ai_core::peer::PeerStatus::Suspended, now())
            .unwrap();
        let (status, _) =
            send_bearer(app(state_a), "GET", "/v1/peer/session".into(), &token, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn federated_route_endpoint_requires_node_identity_and_transport() {
        let directory = tempfile::tempdir().unwrap();
        let state = AppState::open(&directory.path().join("registry.sqlite3")).unwrap();

        let (status, body) = send(
            app(state.clone()),
            "GET",
            "/v1/routes/resolve/federated?service_name=weather.lookup".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body["error"].as_str().unwrap().contains("NODE_ID"));

        let (status, body) = send(
            app(state),
            "GET",
            "/v1/routes/resolve/federated?service_name=".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().unwrap().contains("service_name"));

        let (status, body) = send(
            app(AppState::open(&directory.path().join("other.sqlite3")).unwrap()),
            "GET",
            "/v1/routes/resolve/federated?service_name=weather.lookup&max_results=0".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().unwrap().contains("max_results"));
    }

    #[tokio::test]
    async fn registry_api_persists_and_enforces_the_lifecycle() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("registry.sqlite3");
        let state = AppState::open(&path).unwrap();
        let router = app(state.clone());
        let key = SigningKey::from_bytes(&[11u8; 32]);
        let id = Uuid::new_v4();
        let signed = signed_record(&key, id, "weather.lookup", "https://example.test/mcp");

        let (status, _) = send(
            router.clone(),
            "POST",
            "/v1/registry".into(),
            Some(serde_json::to_value(&signed).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        let (status, _) = send(
            router.clone(),
            "POST",
            "/v1/registry".into(),
            Some(serde_json::to_value(&signed).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        // Re-open the same database to prove the record survives a process restart.
        drop(router);
        let state = AppState::open(&path).unwrap();
        let router = app(state.clone());

        let (status, resolved) = send(
            router.clone(),
            "GET",
            format!("/v1/resolve?name=weather.lookup"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(resolved["signed_record"]["record"]["id"], id.to_string());

        let (status, discovered) = send(
            router.clone(),
            "GET",
            "/v1/discover?capability=weather&constraints=%7B%22region%22%3A%22global%22%7D".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(discovered.as_array().unwrap().len(), 1);

        let updated = signed_record(
            &key,
            id,
            "weather.lookup",
            "https://updated.example.test/mcp",
        );
        let (status, _) = send(
            router.clone(),
            "PUT",
            format!("/v1/registry/{id}"),
            Some(serde_json::to_value(&updated).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let mut tampered = updated.clone();
        tampered.record.endpoint = "https://attacker.example.test/mcp".into();
        let (status, _) = send(
            router.clone(),
            "PUT",
            format!("/v1/registry/{id}"),
            Some(serde_json::to_value(&tampered).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Keep a pre-revocation snapshot to simulate a request that read the
        // record before a concurrent revocation committed.
        let stale_snapshot = state.get(id, false).unwrap().unwrap();

        let revocation = Revocation {
            id,
            public_key: hex::encode(key.verifying_key().to_bytes()),
            revoked_at: now(),
        };
        let revocation_signature = key.sign(&serde_jcs::to_vec(&revocation).unwrap());
        let signed_revocation = SignedRevocation {
            revocation,
            signature: hex::encode(revocation_signature.to_bytes()),
        };
        let (status, revoked) = send(
            router.clone(),
            "POST",
            format!("/v1/registry/{id}/revoke"),
            Some(serde_json::to_value(&signed_revocation).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(revoked["revoked_at"].is_number());

        let mut stale_update = stale_snapshot.clone();
        stale_update.updated_at = now();
        let stale_save = state.save(&stale_update, &stale_snapshot);
        assert!(stale_save.is_err());
        assert!(
            state.get(id, false).unwrap().unwrap().revoked_at.is_some(),
            "a stale update must not clear a committed revocation"
        );

        let (status, _) = send(router, "GET", format!("/v1/registry/{id}"), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn membership_join_requires_proof_and_explicit_operator_approval() {
        use crate::{
            join_verification,
            membership_store::{
                MEMBERSHIP_GOSSIP_PROTOCOL_VERSION, MembershipCandidateAdvertisement,
                MembershipGossipRequest,
            },
            peer_transport::{hybrid_crypto_provider, read_peer_frame},
            peer_wire::PeerWireMessage,
            route_exchange::apply_membership_gossip,
        };
        use rustls::{RootCertStore, pki_types::PrivateKeyDer};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("membership-join.sqlite3");
        let token = "membership-join-admin-token-with-more-than-32-characters";

        let registry = PeerCryptoRegistry::with_ed25519();
        let signer_a = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x41; 32]).unwrap();
        let seed_signer =
            PeerSigningKey::from_secret(&registry, "ed25519", vec![0x42; 32]).unwrap();
        let candidate_signer =
            PeerSigningKey::from_secret(&registry, "ed25519", vec![0x43; 32]).unwrap();

        let mut state = AppState::open_with_peer_crypto(
            &path,
            Some(token.into()),
            Some("node-a".into()),
            Some(signer_a),
            registry.clone(),
        )
        .unwrap();

        // The seed is an explicitly trusted peer with membership-gossip
        // permission. It advertises node-b as an untrusted candidate.
        let timestamp = now();
        let seed = ai_core::peer::PeerRecord {
            peer_id: "seed-node".into(),
            signature_algorithm: "ed25519".into(),
            public_key: seed_signer.public_key_hex().unwrap(),
            endpoint: "https://seed.example.test".into(),
            status: ai_core::peer::PeerStatus::Approved,
            permissions: ai_core::peer::PeerPermissions {
                import_routes: false,
                export_routes: false,
                membership_gossip: true,
                import_agent_descriptors: false,
                export_agent_descriptors: false,
            },
            max_imported_routes: 100,
            created_at: timestamp,
            updated_at: timestamp,
        };
        state.peer_store.insert(&seed).unwrap();

        // Create a real hybrid TLS endpoint for node-b's proof-of-possession.
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certificate = certified.cert.der().clone();
        let private_key = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();

        let server_config = rustls::ServerConfig::builder_with_provider(hybrid_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private_key)
            .unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();

        let client_config = rustls::ClientConfig::builder_with_provider(hybrid_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let candidate = MembershipCandidateAdvertisement {
            peer_id: "node-b".into(),
            signature_algorithm: "ed25519".into(),
            public_key: candidate_signer.public_key_hex().unwrap(),
            endpoint: format!("https://localhost:{port}"),
        };

        // Gossip adds only a candidate hint. It must not create a trusted peer.
        let gossip = MembershipGossipRequest {
            protocol_version: MEMBERSHIP_GOSSIP_PROTOCOL_VERSION,
            candidates: vec![candidate.clone()],
        };

        let ack = apply_membership_gossip(
            "seed-node",
            &gossip,
            &state.peer_store,
            &state.membership_store,
            &state.crypto_registry,
            "node-a",
            now(),
        )
        .unwrap();

        assert_eq!(ack.accepted, 1);
        assert!(state.peer_store.get("node-b").unwrap().is_none());

        let stored_candidates = state.membership_store.list(now()).unwrap();
        assert_eq!(stored_candidates.len(), 1);
        assert_eq!(stored_candidates[0].candidate.peer_id, "node-b");
        assert_eq!(stored_candidates[0].advertised_by, "seed-node");

        // Node-b responds to the operator-triggered challenge over live TLS.
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(server_config));
        let server_registry = registry.clone();
        let server_signer = candidate_signer;

        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(socket).await.unwrap();

            let message: PeerWireMessage = read_peer_frame(&mut tls).await.unwrap();

            let challenge = match message {
                PeerWireMessage::JoinVerificationChallenge(challenge) => challenge,
                _ => panic!("expected join-verification challenge"),
            };

            join_verification::respond_on_channel(
                tls,
                challenge,
                "node-b",
                &server_signer,
                &server_registry,
                now(),
            )
            .await
            .unwrap();
        });

        state.peer_client_config = Some(std::sync::Arc::new(client_config));

        // This invokes the real authenticated operator endpoint. Successful
        // proof verification creates a Pending peer, not an Approved peer.
        let (status, created) = send_bearer(
            app(state.clone()),
            "POST",
            "/v1/admin/membership/candidates/node-b/verify".into(),
            token,
            None,
        )
        .await;

        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created["peer_id"], "node-b");
        assert_eq!(created["status"], "pending");
        assert_eq!(created["permissions"]["import_routes"], false);
        assert_eq!(created["permissions"]["export_routes"], false);
        assert_eq!(created["permissions"]["membership_gossip"], false);
        assert_eq!(created["permissions"]["import_agent_descriptors"], false);
        assert_eq!(created["permissions"]["export_agent_descriptors"], false);

        tokio::time::timeout(std::time::Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();

        let pending = state.peer_store.get("node-b").unwrap().unwrap();
        assert_eq!(pending.status, ai_core::peer::PeerStatus::Pending);
        assert!(!pending.may_import_routes());
        assert!(!pending.may_export_routes());

        // Pending peers are not eligible for neighbour selection.
        let peers = state.peer_store.list().unwrap();
        let selected = state
            .neighbour_store
            .refresh(&peers, "node-a", now())
            .unwrap();
        assert!(!selected.contains(&"node-b".to_string()));

        // Restart the node before approval. The verified peer must remain
        // pending and permissionless after loading the persisted peer store.
        drop(state);
        let reopened_signer =
            PeerSigningKey::from_secret(&registry, "ed25519", vec![0x41; 32]).unwrap();
        let state = AppState::open_with_peer_crypto(
            &path,
            Some(token.into()),
            Some("node-a".into()),
            Some(reopened_signer),
            registry.clone(),
        )
        .unwrap();

        let restored = state.peer_store.get("node-b").unwrap().unwrap();
        assert_eq!(restored.status, ai_core::peer::PeerStatus::Pending);
        assert!(!restored.permissions.import_routes);
        assert!(!restored.permissions.export_routes);
        assert!(!restored.permissions.membership_gossip);
        assert!(!restored.permissions.import_agent_descriptors);
        assert!(!restored.permissions.export_agent_descriptors);

        let peers = state.peer_store.list().unwrap();
        let selected = state
            .neighbour_store
            .refresh(&peers, "node-a", now())
            .unwrap();
        assert!(!selected.contains(&"node-b".to_string()));

        // Approval is a separate, explicit operator action.
        let (status, approved) = send_bearer(
            app(state.clone()),
            "PUT",
            "/v1/admin/peers/node-b/status".into(),
            token,
            Some(serde_json::json!({"status":"approved"})),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(approved["status"], "approved");

        // Approval alone does not grant federation permissions.
        let approved_peer = state.peer_store.get("node-b").unwrap().unwrap();
        assert_eq!(approved_peer.status, ai_core::peer::PeerStatus::Approved);
        assert!(!approved_peer.permissions.import_routes);
        assert!(!approved_peer.permissions.export_routes);
        assert!(!approved_peer.permissions.membership_gossip);
        assert!(!approved_peer.permissions.import_agent_descriptors);
        assert!(!approved_peer.permissions.export_agent_descriptors);

        let peers = state.peer_store.list().unwrap();
        let selected = state
            .neighbour_store
            .refresh(&peers, "node-a", now())
            .unwrap();
        assert!(!selected.contains(&"node-b".to_string()));
    }

    #[tokio::test]
    async fn agent_descriptor_api_authenticates_publishes_discovers_and_persists() {
        use ai_core::agent_descriptor::{AgentCapability, AgentDescriptor, AgentInterface};

        fn descriptor(agent_id: &str, expires_at: Option<u64>) -> AgentDescriptor {
            AgentDescriptor {
                protocol_version: ai_core::agent_descriptor::AGENT_DESCRIPTOR_VERSION,
                agent_id: agent_id.into(),
                name: "Market Research Agent".into(),
                description: Some("Provides market research summaries".into()),
                capabilities: vec![
                    AgentCapability {
                        name: "market-research".into(),
                        description: Some("Researches markets".into()),
                    },
                    AgentCapability {
                        name: "commodity-pricing".into(),
                        description: None,
                    },
                ],
                interfaces: vec![AgentInterface {
                    protocol: "mcp".into(),
                    endpoint: "https://agent.example.test/mcp".into(),
                }],
                metadata: serde_json::json!({"version":"1.0"}),
                expires_at,
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("agent-descriptors.sqlite3");
        let token = "agent-descriptor-admin-token-with-more-than-32-characters";
        let registry = PeerCryptoRegistry::with_builtin_providers();
        let signer = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x71; 32]).unwrap();
        let other_signer =
            PeerSigningKey::from_secret(&registry, "ed25519", vec![0x72; 32]).unwrap();
        let state = AppState::open_with_peer_crypto(
            &path,
            Some(token.into()),
            None,
            None,
            registry.clone(),
        )
        .unwrap();
        let router = app(state.clone());

        let identity = serde_json::json!({
            "agent_id": "agent-alpha",
            "signature_algorithm": signer.algorithm(),
            "public_key": signer.public_key_hex().unwrap()
        });
        let (status, _) = send(
            router.clone(),
            "POST",
            "/v1/admin/agents/identities".into(),
            Some(identity.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, registered) = send_bearer(
            router.clone(),
            "POST",
            "/v1/admin/agents/identities".into(),
            token,
            Some(identity.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(registered["agent_id"], "agent-alpha");

        // Identity bindings are immutable, even for an authenticated operator.
        let reassignment = serde_json::json!({
            "agent_id": "agent-alpha",
            "signature_algorithm": other_signer.algorithm(),
            "public_key": other_signer.public_key_hex().unwrap()
        });
        let (status, _) = send_bearer(
            router.clone(),
            "POST",
            "/v1/admin/agents/identities".into(),
            token,
            Some(reassignment),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        let unregistered = ai_core::agent_descriptor::SignedAgentDescriptor::sign(
            descriptor("agent-unregistered", Some(now() as u64 + 3600)),
            &signer,
        )
        .unwrap();
        let (status, _) = send(
            router.clone(),
            "POST",
            "/v1/agents/descriptors".into(),
            Some(serde_json::to_value(unregistered).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // A valid signature from a different key cannot publish under this identity.
        let wrong_key = ai_core::agent_descriptor::SignedAgentDescriptor::sign(
            descriptor("agent-alpha", Some(now() as u64 + 3600)),
            &other_signer,
        )
        .unwrap();
        let (status, _) = send(
            router.clone(),
            "POST",
            "/v1/agents/descriptors".into(),
            Some(serde_json::to_value(wrong_key).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let expired = ai_core::agent_descriptor::SignedAgentDescriptor::sign(
            descriptor("agent-alpha", Some(now().saturating_sub(1) as u64)),
            &signer,
        )
        .unwrap();
        let (status, _) = send(
            router.clone(),
            "POST",
            "/v1/agents/descriptors".into(),
            Some(serde_json::to_value(expired).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        let signed = ai_core::agent_descriptor::SignedAgentDescriptor::sign(
            descriptor("agent-alpha", Some(now() as u64 + 3600)),
            &signer,
        )
        .unwrap();
        let (status, published) = send(
            router.clone(),
            "POST",
            "/v1/agents/descriptors".into(),
            Some(serde_json::to_value(&signed).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(published["descriptor"]["agent_id"], "agent-alpha");

        let mut tampered = signed.clone();
        tampered.descriptor.name = "Impersonated Agent".into();
        let (status, _) = send(
            router.clone(),
            "POST",
            "/v1/agents/descriptors".into(),
            Some(serde_json::to_value(tampered).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, fetched) = send(
            router.clone(),
            "GET",
            "/v1/agents/descriptors/agent-alpha".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(fetched["descriptor"]["name"], "Market Research Agent");

        let (status, discovered) = send(
            router.clone(),
            "GET",
            "/v1/agents/discover?capability=market-research".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(discovered.as_array().unwrap().len(), 1);
        assert_eq!(discovered[0]["descriptor"]["agent_id"], "agent-alpha");

        let (status, no_match) = send(
            router.clone(),
            "GET",
            "/v1/agents/discover?capability=weather".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(no_match.as_array().unwrap().is_empty());

        let (status, ranked) = send(
            router.clone(),
            "GET",
            "/v1/agents/search?q=market+research".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ranked.as_array().unwrap().len(), 1);
        assert!(ranked[0]["score"].as_u64().unwrap() > 0);
        assert_eq!(
            ranked[0]["descriptor"]["descriptor"]["agent_id"],
            "agent-alpha"
        );
        assert_eq!(ranked[0]["matched_terms"].as_array().unwrap().len(), 2);

        // The identity binding and published descriptor survive a database reopen.
        drop(router);
        drop(state);
        let reopened =
            AppState::open_with_peer_crypto(&path, Some(token.into()), None, None, registry)
                .unwrap();
        let (status, persisted) = send(
            app(reopened),
            "GET",
            "/v1/agents/descriptors/agent-alpha".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(persisted["descriptor"]["agent_id"], "agent-alpha");
        assert_eq!(persisted["signature"], signed.signature);
    }

    #[tokio::test]
    async fn route_selection_returns_verified_local_route_with_unknown_health() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("route-selection.sqlite3");
        let token = "route-selection-admin-token-with-more-than-32-characters";
        let registry = PeerCryptoRegistry::with_ed25519();
        let signer = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x91; 32]).unwrap();
        let state = AppState::open_with_peer_crypto(
            &path,
            Some(token.into()),
            Some("node-local".into()),
            Some(signer),
            registry,
        )
        .unwrap();
        let router = app(state);

        let (status, _) = send_bearer(
            router.clone(),
            "POST",
            "/v1/admin/routes".into(),
            token,
            Some(serde_json::json!({
                "service_name": "weather.lookup",
                "endpoint": "https://weather.example.test/mcp",
                "capabilities": ["weather"],
                "constraints": {"region": "global"},
                "ttl_secs": 3600
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        let (status, selected) = send(
            router,
            "GET",
            "/v1/routes/select?service_name=weather.lookup".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(selected.as_array().unwrap().len(), 1);
        assert_eq!(selected[0]["provenance"], "LocalOrigin");
        assert_eq!(selected[0]["score"]["relevance"], 1000);
        assert!(selected[0]["score"]["availability"].is_null());
        assert!(selected[0]["health"]["availability_basis_points"].is_null());
        assert_eq!(selected[0]["health"]["sample_count"], 0);
    }

    #[tokio::test]
    async fn capability_discovery_api_filters_routes_and_returns_match_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("capability-discovery.sqlite3");
        let token = "capability-discovery-admin-token-with-more-than-32-characters";
        let registry = PeerCryptoRegistry::with_ed25519();
        let signer = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x93; 32]).unwrap();
        let state = AppState::open_with_peer_crypto(
            &path,
            Some(token.into()),
            Some("node-local".into()),
            Some(signer),
            registry,
        )
        .unwrap();
        let router = app(state);

        for (service_name, capabilities, constraints) in [
            (
                "weather.forecast",
                vec!["weather", "forecasting"],
                serde_json::json!({"region":"global","runtime":{"gpu":true}}),
            ),
            (
                "weather.basic",
                vec!["weather"],
                serde_json::json!({"region":"global","runtime":{"gpu":true}}),
            ),
            (
                "weather.eu",
                vec!["weather", "forecasting"],
                serde_json::json!({"region":"eu","runtime":{"gpu":true}}),
            ),
        ] {
            let (status, _) = send_bearer(
                router.clone(),
                "POST",
                "/v1/admin/routes".into(),
                token,
                Some(serde_json::json!({
                    "service_name": service_name,
                    "endpoint": format!("https://{}.example.test/mcp", service_name.replace('.', "-")),
                    "capabilities": capabilities,
                    "constraints": constraints,
                    "ttl_secs": 3600
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED);
        }

        let (status, selected) = send(
            router.clone(),
            "POST",
            "/v1/routes/discover/select".into(),
            Some(serde_json::json!({
                "query": {
                    "capabilities": ["weather", "forecasting"],
                    "constraints": {"region":"global","runtime":{"gpu":true}},
                    "q": "forecast"
                },
                "limit": 10
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(selected["selection"].as_array().unwrap().len(), 1);
        assert_eq!(
            selected["selection"][0]["route"]["announcement"]["service_name"],
            "weather.forecast"
        );
        assert_eq!(
            selected["selection"][0]["discovery_match"]["matched_capabilities"],
            serde_json::json!(["weather", "forecasting"])
        );
        assert_eq!(
            selected["selection"][0]["discovery_match"]["constraints_matched"],
            true
        );
        assert_eq!(
            selected["selection"][0]["discovery_match"]["matched_query_terms"],
            serde_json::json!(["forecast"])
        );
        assert_eq!(selected["selection"][0]["provenance"], "LocalOrigin");
        assert!(selected["selection"][0]["health"]["availability_basis_points"].is_null());
        assert_eq!(selected["scanned_route_count"], 3);
        assert_eq!(selected["scan_limit_reached"], false);

        let (status, body) = send(
            router,
            "POST",
            "/v1/routes/discover/select".into(),
            Some(serde_json::json!({"query": {}, "limit": 10})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().unwrap().contains("discovery query"));
    }

    #[tokio::test]
    async fn federated_capability_discovery_requires_node_identity_signer_and_tls_roots() {
        let directory = tempfile::tempdir().unwrap();
        let request = serde_json::json!({
            "query": {"capabilities":["weather"]},
            "limit": 10
        });

        let no_identity =
            AppState::open(&directory.path().join("discovery-no-identity.sqlite3")).unwrap();
        let (status, body) = send(
            app(no_identity),
            "POST",
            "/v1/routes/discover/select/federated".into(),
            Some(request.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body["error"].as_str().unwrap().contains("NODE_ID"));

        let no_signer = AppState::open_with_identity(
            &directory.path().join("discovery-no-signer.sqlite3"),
            None,
            Some("node-local".into()),
        )
        .unwrap();
        let (status, body) = send(
            app(no_signer),
            "POST",
            "/v1/routes/discover/select/federated".into(),
            Some(request.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("NODE_PRIVATE_KEY_PATH")
        );

        let registry = PeerCryptoRegistry::with_ed25519();
        let signer = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x94; 32]).unwrap();
        let with_signer = AppState::open_with_peer_crypto(
            &directory.path().join("discovery-no-tls-roots.sqlite3"),
            None,
            Some("node-local".into()),
            Some(signer),
            registry,
        )
        .unwrap();
        let (status, body) = send(
            app(with_signer),
            "POST",
            "/v1/routes/discover/select/federated".into(),
            Some(request),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("PEER_TLS_TRUST_ROOTS_PATH")
        );
    }

    #[tokio::test]
    async fn federated_route_selection_requires_node_identity_signer_and_tls_roots() {
        let directory = tempfile::tempdir().unwrap();

        let no_identity = AppState::open(&directory.path().join("no-identity.sqlite3")).unwrap();
        let (status, body) = send(
            app(no_identity),
            "GET",
            "/v1/routes/select/federated?service_name=weather.lookup".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body["error"].as_str().unwrap().contains("NODE_ID"));

        let no_signer = AppState::open_with_identity(
            &directory.path().join("no-signer.sqlite3"),
            None,
            Some("node-local".into()),
        )
        .unwrap();
        let (status, body) = send(
            app(no_signer),
            "GET",
            "/v1/routes/select/federated?service_name=weather.lookup".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("NODE_PRIVATE_KEY_PATH")
        );

        let registry = PeerCryptoRegistry::with_ed25519();
        let signer = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x92; 32]).unwrap();
        let with_signer = AppState::open_with_peer_crypto(
            &directory.path().join("no-tls-roots.sqlite3"),
            None,
            Some("node-local".into()),
            Some(signer),
            registry,
        )
        .unwrap();
        let (status, body) = send(
            app(with_signer),
            "GET",
            "/v1/routes/select/federated?service_name=weather.lookup".into(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("PEER_TLS_TRUST_ROOTS_PATH")
        );
    }
}
