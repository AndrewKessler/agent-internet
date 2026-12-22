use ai_core::{
    agent_descriptor::{
        AGENT_DESCRIPTOR_VERSION, AgentCapability, AgentDescriptor, AgentInterface,
        SignedAgentDescriptor,
    },
    peer_crypto::{PeerCryptoRegistry, PeerSigningKey},
};
use ai_sdk::{AgentInternetClient, AgentInternetError, AgentSearchQuery};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{collections::HashMap, net::SocketAddr};
use tokio::task::JoinHandle;

async fn start_server(app: Router) -> (String, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let address: SocketAddr = listener.local_addr().expect("read listener address");
    let task = tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("serve test router");
    });

    (format!("http://{address}"), task)
}

async fn register_identity_handler(
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    assert_eq!(
        headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok()),
        Some("Bearer test-operator-token")
    );
    assert_eq!(body["agent_id"], "agent:test:1");
    assert_eq!(body["signature_algorithm"], "ml-dsa-65");
    assert_eq!(body["public_key"], "aabbcc");

    (
        StatusCode::CREATED,
        Json(json!({
            "agent_id": "agent:test:1",
            "signature_algorithm": "ml-dsa-65",
            "public_key": "aabbcc"
        })),
    )
}

async fn search_handler(
    Query(params): Query<HashMap<String, String>>,
) -> Json<Vec<Value>> {
    assert_eq!(params.get("capability").map(String::as_str), Some("research"));
    assert_eq!(params.get("q").map(String::as_str), Some("market analysis"));
    assert_eq!(params.get("limit").map(String::as_str), Some("10"));
    Json(vec![])
}

async fn federated_search_handler(
    Query(params): Query<HashMap<String, String>>,
) -> Json<Value> {
    assert_eq!(params.get("capability").map(String::as_str), Some("research"));
    Json(json!({
        "results": [],
        "partial": true,
        "neighbour_errors": [
            {
                "peer_id": "node-b",
                "reason": "peer timed out"
            }
        ]
    }))
}

async fn not_found_handler() -> (StatusCode, Json<Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "descriptor not found" })),
    )
}

fn test_router() -> Router {
    Router::new()
        .route(
            "/v1/admin/agents/identities",
            post(register_identity_handler),
        )
        .route("/v1/agents/search", get(search_handler))
        .route(
            "/v1/agents/search/federated",
            get(federated_search_handler),
        )
        .route(
            "/v1/agents/descriptors/{agent_id}",
            get(not_found_handler),
        )
}

#[test]
fn rejects_invalid_base_urls() {
    assert!(matches!(
        AgentInternetClient::new("ftp://example.com"),
        Err(AgentInternetError::InvalidBaseUrl(_))
    ));
    assert!(matches!(
        AgentInternetClient::new("not-a-url"),
        Err(AgentInternetError::InvalidBaseUrl(_))
    ));
    assert!(matches!(
        AgentInternetClient::new("https://example.com?query=bad"),
        Err(AgentInternetError::InvalidBaseUrl(_))
    ));
    assert!(matches!(
        AgentInternetClient::new("https://example.com/#fragment"),
        Err(AgentInternetError::InvalidBaseUrl(_))
    ));
}

#[tokio::test]
async fn identity_registration_requires_operator_token() {
    let client = AgentInternetClient::new("http://127.0.0.1:3000")
        .expect("construct client");

    let result = client
        .register_identity("agent:test:1", "ml-dsa-65", "aabbcc")
        .await;

    assert!(matches!(
        result,
        Err(AgentInternetError::MissingOperatorToken)
    ));
}

#[tokio::test]
async fn identity_registration_sends_bearer_token_and_parses_binding() {
    let (base_url, server) = start_server(test_router()).await;
    let client = AgentInternetClient::builder(base_url)
        .expect("construct builder")
        .admin_token("test-operator-token")
        .build()
        .expect("build client");

    let binding = client
        .register_identity("agent:test:1", "ml-dsa-65", "aabbcc")
        .await
        .expect("register identity");

    assert_eq!(binding.agent_id, "agent:test:1");
    assert_eq!(binding.signature_algorithm, "ml-dsa-65");
    assert_eq!(binding.public_key, "aabbcc");

    server.abort();
}

#[tokio::test]
async fn local_search_encodes_query_parameters() {
    let (base_url, server) = start_server(test_router()).await;
    let client = AgentInternetClient::new(base_url).expect("construct client");
    let query = AgentSearchQuery {
        capability: Some("research".into()),
        q: Some("market analysis".into()),
        limit: Some(10),
    };

    let results = client
        .search_agents(&query)
        .await
        .expect("search agents");

    assert!(results.is_empty());
    server.abort();
}

#[tokio::test]
async fn federated_search_preserves_partial_status_and_neighbour_errors() {
    let (base_url, server) = start_server(test_router()).await;
    let client = AgentInternetClient::new(base_url).expect("construct client");
    let query = AgentSearchQuery {
        capability: Some("research".into()),
        ..AgentSearchQuery::default()
    };

    let response = client
        .search_agents_federated(&query)
        .await
        .expect("federated search");

    assert!(response.results.is_empty());
    assert!(response.partial);
    assert_eq!(response.neighbour_errors.len(), 1);
    assert_eq!(response.neighbour_errors[0].peer_id, "node-b");
    assert_eq!(response.neighbour_errors[0].reason, "peer timed out");

    server.abort();
}

#[tokio::test]
async fn api_errors_preserve_status_and_server_message() {
    let (base_url, server) = start_server(test_router()).await;
    let client = AgentInternetClient::new(base_url).expect("construct client");

    let result = client.get_descriptor("missing-agent").await;

    match result {
        Err(AgentInternetError::Api { status, message }) => {
            assert_eq!(status, StatusCode::NOT_FOUND.as_u16());
            assert_eq!(message, "descriptor not found");
        }
        other => panic!("expected API error, got: {other:?}"),
    }

    server.abort();
}


fn signed_descriptor_fixture() -> SignedAgentDescriptor {
    let registry = PeerCryptoRegistry::with_ed25519();
    let signer = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x42; 32])
        .expect("create descriptor signing key");
    let descriptor = AgentDescriptor {
        protocol_version: AGENT_DESCRIPTOR_VERSION,
        agent_id: "agent:test:research".into(),
        name: "Market Research Agent".into(),
        description: Some("Researches market structure and pricing".into()),
        capabilities: vec![AgentCapability {
            name: "research".into(),
            description: Some("Market research".into()),
        }],
        interfaces: vec![AgentInterface {
            protocol: "mcp".into(),
            endpoint: "https://agent.example.test/mcp".into(),
        }],
        metadata: json!({"environment": "test"}),
        expires_at: None,
    };

    SignedAgentDescriptor::sign(descriptor, &signer)
        .expect("sign descriptor fixture")
}

async fn publish_descriptor_handler(
    State(expected): State<Vec<SignedAgentDescriptor>>,
    Json(received): Json<SignedAgentDescriptor>,
) -> Json<SignedAgentDescriptor> {
    assert_eq!(received, expected[0]);
    Json(received)
}

async fn get_descriptor_handler(
    State(expected): State<Vec<SignedAgentDescriptor>>,
    Path(agent_id): Path<String>,
) -> Result<Json<SignedAgentDescriptor>, (StatusCode, Json<Value>)> {
    if expected[0].descriptor.agent_id != agent_id {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": "descriptor not found"})),
        ));
    }
    Ok(Json(expected[0].clone()))
}

async fn discover_handler(
    State(expected): State<Vec<SignedAgentDescriptor>>,
    Query(params): Query<HashMap<String, String>>,
) -> Json<Vec<SignedAgentDescriptor>> {
    assert_eq!(params.get("capability").map(String::as_str), Some("research"));
    Json(expected)
}

fn descriptor_router(descriptors: Vec<SignedAgentDescriptor>) -> Router {
    Router::new()
        .route("/v1/agents/descriptors", post(publish_descriptor_handler))
        .route(
            "/v1/agents/descriptors/{agent_id}",
            get(get_descriptor_handler),
        )
        .route("/v1/agents/discover", get(discover_handler))
        .with_state(descriptors)
}

#[tokio::test]
async fn publishes_signed_descriptor_without_exposing_private_key() {
    let descriptor = signed_descriptor_fixture();
    let (base_url, server) = start_server(descriptor_router(vec![descriptor.clone()])).await;
    let client = AgentInternetClient::new(base_url).expect("construct client");

    let published = client
        .publish_descriptor(&descriptor)
        .await
        .expect("publish signed descriptor");

    assert_eq!(published, descriptor);
    assert_eq!(published.signature_algorithm, "ed25519");
    assert!(!published.signature.is_empty());

    server.abort();
}

#[tokio::test]
async fn retrieves_descriptor_by_agent_id() {
    let descriptor = signed_descriptor_fixture();
    let agent_id = descriptor.descriptor.agent_id.clone();
    let (base_url, server) = start_server(descriptor_router(vec![descriptor.clone()])).await;
    let client = AgentInternetClient::new(base_url).expect("construct client");

    let retrieved = client
        .get_descriptor(&agent_id)
        .await
        .expect("retrieve descriptor");

    assert_eq!(retrieved, descriptor);

    server.abort();
}

#[tokio::test]
async fn discovers_descriptors_with_optional_capability_filter() {
    let descriptor = signed_descriptor_fixture();
    let (base_url, server) = start_server(descriptor_router(vec![descriptor.clone()])).await;
    let client = AgentInternetClient::new(base_url).expect("construct client");

    let discovered = client
        .discover_agents(Some("research"))
        .await
        .expect("discover agents");

    assert_eq!(discovered, vec![descriptor]);

    server.abort();
}
