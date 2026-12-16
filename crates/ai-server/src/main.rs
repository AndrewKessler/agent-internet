use ai_core::registry::{RegistryEntry, SignedRevocation, SignedServiceRecord};
use ai_core::HealthResponse;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashMap,
    env,
    net::SocketAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::RwLock;
use url::Url;
use uuid::Uuid;

#[derive(Clone, Default)]
struct AppState {
    records: Arc<RwLock<HashMap<Uuid, RegistryEntry>>>,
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

fn error(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<ErrorResponse>) {
    (status, Json(ErrorResponse { error: message.into() }))
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn validate_record(record: &ai_core::registry::ServiceRecord) -> Result<(), String> {
    if record.name.trim().is_empty() {
        return Err("name must not be empty".into());
    }
    if record.name.len() > 253 {
        return Err("name must be 253 characters or fewer".into());
    }
    let endpoint = Url::parse(&record.endpoint).map_err(|_| "endpoint must be a valid URL")?;
    if endpoint.scheme() != "https" && endpoint.scheme() != "http" {
        return Err("endpoint must use http or https".into());
    }
    if endpoint.host_str().is_none() {
        return Err("endpoint must include a host".into());
    }
    if record.capabilities.iter().any(|value| value.trim().is_empty()) {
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
    signed.verify().map_err(|message| error(StatusCode::UNAUTHORIZED, message))?;
    validate_record(&signed.record)
        .map_err(|message| error(StatusCode::UNPROCESSABLE_ENTITY, message))?;

    let timestamp = now();
    let entry = RegistryEntry {
        signed_record: signed,
        registered_at: timestamp,
        updated_at: timestamp,
        revoked_at: None,
    };
    let id = entry.signed_record.record.id;
    let name = entry.signed_record.record.name.clone();

    let mut records = state.records.write().await;
    if records.contains_key(&id) {
        return Err(error(StatusCode::CONFLICT, "record ID is already registered"));
    }
    if records.values().any(|existing| {
        existing.revoked_at.is_none() && existing.signed_record.record.name == name
    }) {
        return Err(error(StatusCode::CONFLICT, "an active record already uses this name"));
    }
    records.insert(id, entry.clone());
    Ok((StatusCode::CREATED, Json(entry)))
}

async fn update(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(signed): Json<SignedServiceRecord>,
) -> Result<Json<RegistryEntry>, (StatusCode, Json<ErrorResponse>)> {
    signed.verify().map_err(|message| error(StatusCode::UNAUTHORIZED, message))?;
    validate_record(&signed.record)
        .map_err(|message| error(StatusCode::UNPROCESSABLE_ENTITY, message))?;
    if signed.record.id != id {
        return Err(error(StatusCode::BAD_REQUEST, "path ID must match record ID"));
    }

    let mut records = state.records.write().await;
    let existing = records
        .get(&id)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "record not found"))?;
    if existing.revoked_at.is_some() {
        return Err(error(StatusCode::GONE, "record has been revoked"));
    }
    if existing.signed_record.record.public_key != signed.record.public_key {
        return Err(error(StatusCode::FORBIDDEN, "record signing key cannot be changed"));
    }
    let name = signed.record.name.clone();
    if records.iter().any(|(other_id, other)| {
        *other_id != id && other.revoked_at.is_none() && other.signed_record.record.name == name
    }) {
        return Err(error(StatusCode::CONFLICT, "an active record already uses this name"));
    }

    let entry = records.get_mut(&id).expect("record checked above");
    entry.signed_record = signed;
    entry.updated_at = now();
    Ok(Json(entry.clone()))
}

async fn revoke(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(signed): Json<SignedRevocation>,
) -> Result<Json<RegistryEntry>, (StatusCode, Json<ErrorResponse>)> {
    signed.verify().map_err(|message| error(StatusCode::UNAUTHORIZED, message))?;
    if signed.revocation.id != id {
        return Err(error(StatusCode::BAD_REQUEST, "path ID must match revocation ID"));
    }

    let mut records = state.records.write().await;
    let entry = records
        .get_mut(&id)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "record not found"))?;
    if entry.signed_record.record.public_key != signed.revocation.public_key {
        return Err(error(StatusCode::FORBIDDEN, "revocation key does not own this record"));
    }
    if entry.revoked_at.is_none() {
        entry.revoked_at = Some(signed.revocation.revoked_at);
        entry.updated_at = now();
    }
    Ok(Json(entry.clone()))
}

async fn resolve_by_id(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<RegistryEntry>, (StatusCode, Json<ErrorResponse>)> {
    let records = state.records.read().await;
    let entry = records
        .get(&id)
        .filter(|entry| entry.revoked_at.is_none())
        .cloned()
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "active record not found"))?;
    Ok(Json(entry))
}

async fn resolve_by_name(
    State(state): State<AppState>,
    Query(query): Query<ResolveQuery>,
) -> Result<Json<RegistryEntry>, (StatusCode, Json<ErrorResponse>)> {
    let records = state.records.read().await;
    let entry = records
        .values()
        .find(|entry| {
            entry.revoked_at.is_none() && entry.signed_record.record.name == query.name
        })
        .cloned()
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "active record not found"))?;
    Ok(Json(entry))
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
                return Err(error(StatusCode::BAD_REQUEST, "constraints must be a JSON object"));
            }
            Some(value)
        }
        None => None,
    };

    let records = state.records.read().await;
    let matches = records
        .values()
        .filter(|entry| entry.revoked_at.is_none())
        .filter(|entry| {
            let record = &entry.signed_record.record;
            query
                .capability
                .as_ref()
                .is_none_or(|capability| record.capabilities.contains(capability))
        })
        .filter(|entry| {
            constraints.as_ref().is_none_or(|expected| {
                contains_constraints(&entry.signed_record.record.constraints, expected)
            })
        })
        .cloned()
        .collect();
    Ok(Json(matches))
}

#[tokio::main]
async fn main() {
    let state = AppState::default();
    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/registry", post(register))
        .route("/v1/registry/{id}", get(resolve_by_id).put(update))
        .route("/v1/registry/{id}/revoke", post(revoke))
        .route("/v1/resolve", get(resolve_by_name))
        .route("/v1/discover", get(discover))
        .with_state(state);

    let port = env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(3000);
    let address = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .expect("Failed to bind HTTP listener");

    println!("Agent Internet server listening on http://{address}");
    axum::serve(listener, app).await.expect("Server failed");
}
