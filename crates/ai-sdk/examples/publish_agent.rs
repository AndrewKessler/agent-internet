use ai_sdk::{
    AgentCapability, AgentDescriptor, AgentInternetClient, AgentInterface, AgentSearchQuery,
    PeerCryptoRegistry, PeerSigningKey, SignedAgentDescriptor, AGENT_DESCRIPTOR_VERSION,
};
use std::{
    env,
    error::Error,
    fmt,
    io,
};

#[derive(Debug)]
struct ExampleError(String);

impl fmt::Display for ExampleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for ExampleError {}

fn required_env(name: &str) -> Result<String, Box<dyn Error>> {
    env::var(name)
        .map_err(|_| io::Error::new(io::ErrorKind::NotFound, format!("missing {name}")).into())
}

fn decode_hex_seed(value: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "AGENT_SIGNING_SEED_HEX must contain exactly 64 hexadecimal characters",
        )
        .into());
    }

    let mut bytes = Vec::with_capacity(32);
    for pair in value.as_bytes().chunks_exact(2) {
        let pair = std::str::from_utf8(pair)?;
        bytes.push(u8::from_str_radix(pair, 16)?);
    }
    Ok(bytes)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let base_url = required_env("AGENT_INTERNET_URL")?;
    let admin_token = required_env("AGENT_INTERNET_ADMIN_TOKEN")?;
    let agent_id = required_env("AGENT_ID")?;
    let algorithm = required_env("AGENT_SIGNING_ALGORITHM")?;
    let seed = decode_hex_seed(&required_env("AGENT_SIGNING_SEED_HEX")?)?;

    let crypto = PeerCryptoRegistry::with_builtin_providers();
    let signer = PeerSigningKey::from_secret(&crypto, &algorithm, seed)
        .map_err(ExampleError)?;

    let client = AgentInternetClient::builder(base_url)?
        .admin_token(admin_token)
        .build()?;

    // Bind this agent ID to the selected public key at the node operator.
    let public_key = signer.public_key_hex().map_err(ExampleError)?;
    client
        .register_identity(agent_id.clone(), algorithm.clone(), public_key)
        .await?;

    // Sign locally. The private seed is never sent to the node.
    let descriptor = AgentDescriptor {
        protocol_version: AGENT_DESCRIPTOR_VERSION,
        agent_id,
        name: "Market Research Agent".into(),
        description: Some("Researches market structure and pricing".into()),
        capabilities: vec![AgentCapability {
            name: "research".into(),
            description: Some("Market and pricing research".into()),
        }],
        interfaces: vec![AgentInterface {
            protocol: "mcp".into(),
            endpoint: "https://agent.example.test/mcp".into(),
        }],
        metadata: serde_json::json!({
            "environment": "development",
            "example": true
        }),
        expires_at: None,
    };

    let signed =
        SignedAgentDescriptor::sign(descriptor, &signer).map_err(ExampleError)?;
    client.publish_descriptor(&signed).await?;
    println!("Published signed descriptor.");

    let query = AgentSearchQuery {
        capability: Some("research".into()),
        q: Some("market analysis".into()),
        limit: Some(10),
    };

    let local_results = client.search_agents(&query).await?;
    println!("Local search returned {} result(s).", local_results.len());

    match client.search_agents_federated(&query).await {
        Ok(response) => {
            println!(
                "Federated search returned {} result(s); partial={}.",
                response.results.len(),
                response.partial
            );
            if response.partial {
                eprintln!(
                    "{} federation neighbour error(s) were reported.",
                    response.neighbour_errors.len()
                );
            }
        }
        Err(error) => {
            eprintln!("Federated search unavailable: {error}");
        }
    }

    Ok(())
}
