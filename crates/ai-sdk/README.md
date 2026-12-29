# Agent Internet Rust SDK

The `ai-sdk` crate provides an HTTP client for registering an agent identity,
publishing a signed agent descriptor, and discovering agents through a local
node or its federation neighbours.

The SDK deliberately does not manage, generate, persist, or transmit private
signing keys. Signing happens locally through the peer-crypto primitives
re-exported by this crate. Only the public key and signed descriptor are sent
to the node.

## Add the dependency

From a workspace member:

```toml
[dependencies]
ai-sdk = { path = "../ai-sdk" }
serde_json = "1"
```

For an application outside this repository, use the published crate version
once the SDK is released.

## Client setup

A client can be created directly:

```rust
use ai_sdk::AgentInternetClient;

let client = AgentInternetClient::new("https://registry.example.test")?;
```

Or use the builder to configure an operator bearer token and a preconfigured
Reqwest client:

```rust
use ai_sdk::AgentInternetClient;

let client = AgentInternetClient::builder("https://registry.example.test")?
    .admin_token(std::env::var("AGENT_INTERNET_ADMIN_TOKEN")?)
    .build()?;
```

The operator token is required only for administrative identity registration.
Do not embed it in a distributed agent or expose it to an untrusted process.
A client created without the token can still publish descriptors and perform
discovery, subject to the node's API policy.

## Register an identity and publish a descriptor

Each agent identity is bound by the node operator to a signature algorithm and
public key. Registration uses the operator-authenticated endpoint. After
registration, the agent signs its descriptor locally and submits the signed
descriptor.

```rust
use ai_sdk::{
    AgentCapability, AgentDescriptor, AgentInternetClient, AgentInterface,
    PeerCryptoRegistry, PeerSigningKey, SignedAgentDescriptor,
    AGENT_DESCRIPTOR_VERSION,
};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let registry = PeerCryptoRegistry::with_builtin_providers();

// Load the 32-byte seed from an appropriate secret store. This abbreviated
// example uses an environment variable; see the key-management notes below.
let seed = load_seed_from_secret_store()?;
let algorithm = "ml-dsa-65";
let signer = PeerSigningKey::from_secret(&registry, algorithm, seed)?;

let client = AgentInternetClient::builder("https://registry.example.test")?
    .admin_token(std::env::var("AGENT_INTERNET_ADMIN_TOKEN")?)
    .build()?;

let agent_id = "agent:example:market-research";
client
    .register_identity(agent_id, algorithm, signer.public_key_hex()?)
    .await?;

let descriptor = AgentDescriptor {
    protocol_version: AGENT_DESCRIPTOR_VERSION,
    agent_id: agent_id.to_string(),
    name: "Market Research Agent".to_string(),
    description: Some("Researches market structure and pricing".to_string()),
    capabilities: vec![AgentCapability {
        name: "research".to_string(),
        description: Some("Market and pricing research".to_string()),
    }],
    interfaces: vec![AgentInterface {
        protocol: "mcp".to_string(),
        endpoint: "https://agent.example.test/mcp".to_string(),
    }],
    metadata: serde_json::json!({ "environment": "production" }),
    expires_at: None,
};

let signed = SignedAgentDescriptor::sign(descriptor, &signer)?;
client.publish_descriptor(&signed).await?;
# Ok(())
# }
```

The example above uses ML-DSA-65 to illustrate a post-quantum-capable
configuration. The node must support and permit the selected algorithm.
Algorithm selection is explicit: use `PeerCryptoRegistry::with_algorithms`
to restrict the algorithms available to an application, or
`with_builtin_providers` when both built-in providers are permitted.

The `PeerSigningKey` type accepts secret seed bytes; it is not a key-generation
or key-storage service. Production applications should obtain key material
from an established secret manager, OS keystore, HSM, or equivalent protected
facility. Do not use a fixed seed, commit secrets, log them, or pass them
through command-line arguments. The environment-variable approach in the
example directory is for local integration testing only.

Identity registration is an operator action. It is not permissionless merely
because descriptor publication or discovery endpoints are publicly reachable.
The node verifies that the descriptor's agent ID, algorithm, and public key
match the registered identity and verifies the descriptor signature.

## Discover and search

Exact capability discovery:

```rust
let agents = client.discover_agents(Some("research")).await?;
```

Ranked local search:

```rust
use ai_sdk::AgentSearchQuery;

let query = AgentSearchQuery {
    capability: Some("research".into()),
    q: Some("market analysis".into()),
    limit: Some(10),
};

let results = client.search_agents(&query).await?;
for result in results {
    println!(
        "{} (score {})",
        result.descriptor.descriptor.name,
        result.score
    );
}
```

Federated search:

```rust
let response = client.search_agents_federated(&query).await?;

for result in &response.results {
    println!(
        "{} via {} (signature verified: {}, identity bound: {})",
        result.descriptor.descriptor.name,
        result.source,
        result.signature_verified,
        result.identity_bound
    );
}

if response.partial {
    eprintln!(
        "Search was partial; {} neighbour error(s)",
        response.neighbour_errors.len()
    );
}
```

A federated response is not necessarily exhaustive. Always inspect
`partial` and `neighbour_errors`; do not present a partial result set as a
complete network-wide search. The provenance fields describe the source and
verification performed by the responding node. Applications with their own
trust requirements should independently verify descriptors and trusted
identity bindings where those bindings are available.

## Retrieve a descriptor

```rust
let signed = client
    .get_descriptor("agent:example:market-research")
    .await?;
```

## Errors

All SDK operations return `ai_sdk::Result<T>`. The main error variants are:

- `InvalidBaseUrl`: the base URL is not a valid HTTP or HTTPS URL.
- `Http`: the HTTP transport or response decoding failed.
- `Api`: the node returned a non-success HTTP status. The status and server
  message are retained.
- `MissingOperatorToken`: an administrative operation was attempted without
  configuring an operator token.
- `Serialization`: JSON serialization failed.

Treat authorization, not-found, validation, and service-unavailable API
responses as application-level outcomes. In particular, federated search may
be unavailable when the node has not enabled federation.

## Example program

The repository includes a complete registration, publication, and search
workflow in [examples/publish_agent.rs](examples/publish_agent.rs). Run it
from the repository root with the required environment variables configured:

```powershell
$env:AGENT_INTERNET_URL = "https://registry.example.test"
$env:AGENT_INTERNET_ADMIN_TOKEN = "<operator-token>"
$env:AGENT_ID = "agent:example:market-research"
$env:AGENT_SIGNING_ALGORITHM = "ml-dsa-65"
$env:AGENT_SIGNING_SEED_HEX = "<64-hex-character-test-seed>"
cargo run -p ai-sdk --example publish_agent
```

Use a disposable development node and test key for this example. Do not put
production private-key material in a shell history or environment variable.

## Two-node M9 federation smoke test

The repository also includes
[`examples/m9_federation_smoke.rs`](examples/m9_federation_smoke.rs).
It registers one disposable probe identity on each of two nodes, publishes
signed descriptors, and checks that each node discovers the other node's
descriptor through an authenticated federation neighbour. It checks remote
provenance and signature verification, and fails if either search is partial
or the expected remote descriptor is not found.

Run it only against disposable development nodes. Configure these environment
variables in the shell running Cargo:

- `NODE_A_URL` and `NODE_B_URL`: the two node API base URLs.
- `NODE_A_ADMIN_TOKEN` and `NODE_B_ADMIN_TOKEN`: each node's operator token.
- `AGENT_SIGNING_SEED_HEX`: a fresh 32-byte test seed encoded as 64 hex characters.

For the local two-node WSL validation setup, the URLs are
`http://127.0.0.1:3001` and `http://127.0.0.1:3002`. Do not use production
tokens or signing keys. The example stores no secret in the repository.

Run from the workspace root:

```bash
cargo run --locked -p ai-sdk --example m9_federation_smoke
```

A successful run ends with
`M9 PASS: bidirectional agent descriptor federation verified.`
This is a two-node local integration check, not evidence of an external
multi-operator beta by itself.

## M9 local validation record

Validated on the two-node WSL2 development setup:

- Both node health endpoints returned `status: ok`.
- The smoke test registered and published a probe descriptor on each node.
- Node A discovered Node B's probe descriptor with signature verification
  successful and advertiser peer ID `wsl-validation-node-b`.
- Node B discovered Node A's probe descriptor with signature verification
  successful and advertiser peer ID `wsl-validation-node`.
- The bidirectional smoke test passed again after Node B was restarted.
- Read-only neighbour database inspection showed reciprocal active peer records
  on both nodes, zero consecutive failures, and no recorded last error.
- Node B was restarted and its imported descriptor row remained in its SQLite
  database with the original advertiser peer ID and timestamps.
- Node A was then restarted and its imported descriptor row also remained in
  its SQLite database with the original advertiser peer ID and timestamps.
- Both services returned to `active` and their health endpoints returned
  `status: ok` after their respective restarts.

The restart persistence checks queried the databases directly without
republishing descriptors. They demonstrate durable imported-descriptor storage
across independent service-process restarts on both nodes. The test records
had expired by the time the final checks were performed, so this result does
not establish that expired descriptors remain eligible for discovery.

These results demonstrate successful two-node local federation, peer recovery,
and descriptor-store persistence. The setup uses two nodes on one WSL2 host
and does not establish independent-operator or external-host beta readiness.
