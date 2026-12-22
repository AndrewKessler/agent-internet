use ai_sdk::{AgentInternetClient, AgentInternetError, AgentSearchQuery};
use axum::{
    Json, Router,
    extract::Query,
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
