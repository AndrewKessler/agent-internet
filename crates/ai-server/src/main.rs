use ai_core::HealthResponse;
use axum::{Json, Router, routing::get};

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse::new())
}

#[tokio::main]
async fn main() {
    let app = Router::new().route("/health", get(health));

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000")
        .await
        .expect("Failed to bind to port 3000");

    println!("Agent Internet server listening on http://0.0.0.0:3000");

    axum::serve(listener, app).await.expect("Server failed");
}
