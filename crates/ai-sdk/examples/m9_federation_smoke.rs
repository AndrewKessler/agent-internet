//! Two-node M9 agent-descriptor federation smoke test.
//!
//! Configure NODE_A_URL, NODE_B_URL, NODE_A_ADMIN_TOKEN, NODE_B_ADMIN_TOKEN,
//! and AGENT_SIGNING_SEED_HEX. Use disposable test credentials only.
//! The same test signing key is registered independently on each local node;
//! the two descriptors have distinct agent IDs so each side can discover the
//! descriptor published by the other side.

use ai_sdk::{
    AGENT_DESCRIPTOR_VERSION, AgentCapability, AgentDescriptor, AgentInternetClient,
    AgentInterface, AgentSearchQuery, PeerCryptoRegistry, PeerSigningKey,
    SignedAgentDescriptor,
};
use std::{
    env,
    error::Error,
    io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn required_env(name: &str) -> Result<String, Box<dyn Error>> {
    env::var(name)
        .map_err(|_| io::Error::new(io::ErrorKind::NotFound, format!("missing {name}")).into())
}

fn decode_seed(value: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "AGENT_SIGNING_SEED_HEX must contain exactly 64 hexadecimal characters",
        )
        .into());
    }
    let mut seed = Vec::with_capacity(32);
    for pair in value.as_bytes().chunks_exact(2) {
        seed.push(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
    }
    Ok(seed)
}

fn client(url: String, token: String) -> Result<AgentInternetClient, Box<dyn Error>> {
    Ok(AgentInternetClient::builder(url)?
        .admin_token(token)
        .build()?)
}

async fn publish_probe(
    node: &AgentInternetClient,
    agent_id: &str,
    name: &str,
    endpoint: &str,
    signer: &PeerSigningKey,
) -> Result<(), Box<dyn Error>> {
    let algorithm = signer.algorithm();
    node.register_identity(agent_id, algorithm, signer.public_key_hex()?)
        .await?;

    let descriptor = AgentDescriptor {
        protocol_version: AGENT_DESCRIPTOR_VERSION,
        agent_id: agent_id.to_string(),
        name: name.to_string(),
        description: Some("Disposable M9 two-node federation acceptance probe".into()),
        capabilities: vec![AgentCapability {
            name: "m9-federation-probe".into(),
            description: Some("Tests authenticated cross-node agent discovery".into()),
        }],
        interfaces: vec![AgentInterface {
            protocol: "mcp".into(),
            endpoint: endpoint.to_string(),
        }],
        metadata: serde_json::json!({
            "environment": "local-acceptance",
            "test": "m9-two-node-federation"
        }),
        expires_at: Some(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .as_secs()
                + 1800,
        ),
    };

    let signed = SignedAgentDescriptor::sign(descriptor, signer)?;
    node.publish_descriptor(&signed).await?;
    println!("PASS: published {agent_id}");
    Ok(())
}

async fn verify_remote(
    observer: &AgentInternetClient,
    expected_agent_id: &str,
    expected_advertiser: &str,
    observer_name: &str,
) -> Result<(), Box<dyn Error>> {
    let query = AgentSearchQuery {
        capability: Some("m9-federation-probe".into()),
        q: None,
        limit: Some(50),
    };

    for attempt in 1..=12 {
        match observer.search_agents_federated(&query).await {
            Ok(response) => {
                if response.partial {
                    eprintln!(
                        "{observer_name}: federated search partial on attempt {attempt}: {:?}",
                        response.neighbour_errors
                    );
                } else if let Some(found) = response.results.iter().find(|result| {
                    result.descriptor.descriptor.agent_id == expected_agent_id
                        && result.source == "peer_advertised"
                        && result.advertiser_peer_id.as_deref() == Some(expected_advertiser)
                }) {
                    if !found.signature_verified {
                        return Err(format!(
                            "{observer_name}: remote descriptor signature was not verified"
                        )
                        .into());
                    }
                    println!(
                        "PASS: {observer_name} discovered {} from {} (signature verified)",
                        found.descriptor.descriptor.agent_id, expected_advertiser
                    );
                    return Ok(());
                }
            }
            Err(error) => {
                eprintln!("{observer_name}: attempt {attempt}/12: {error}");
            }
        }

        if attempt < 12 {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    Err(format!(
        "{observer_name}: did not discover {expected_agent_id} from {expected_advertiser} within 60 seconds"
    )
    .into())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let node_a = client(
        required_env("NODE_A_URL")?,
        required_env("NODE_A_ADMIN_TOKEN")?,
    )?;
    let node_b = client(
        required_env("NODE_B_URL")?,
        required_env("NODE_B_ADMIN_TOKEN")?,
    )?;

    let crypto = PeerCryptoRegistry::with_builtin_providers();
    let signer = PeerSigningKey::from_secret(
        &crypto,
        "ed25519",
        decode_seed(&required_env("AGENT_SIGNING_SEED_HEX")?)?,
    )?;

    publish_probe(
        &node_a,
        "agent:m9:wsl-node-a-probe",
        "M9 WSL Node A Probe Agent",
        "https://node-a-probe.example.test/mcp",
        &signer,
    )
    .await?;
    publish_probe(
        &node_b,
        "agent:m9:wsl-node-b-probe",
        "M9 WSL Node B Probe Agent",
        "https://node-b-probe.example.test/mcp",
        &signer,
    )
    .await?;

    verify_remote(
        &node_a,
        "agent:m9:wsl-node-b-probe",
        "wsl-validation-node-b",
        "Node A",
    )
    .await?;
    verify_remote(
        &node_b,
        "agent:m9:wsl-node-a-probe",
        "wsl-validation-node",
        "Node B",
    )
    .await?;

    println!("M9 PASS: bidirectional agent descriptor federation verified.");
    Ok(())
}
