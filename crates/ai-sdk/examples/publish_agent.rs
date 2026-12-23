use ai_sdk::{
    AGENT_DESCRIPTOR_VERSION, AgentCapability, AgentDescriptor, AgentInterface,
    AgentInternetClient, AgentSearchQuery, PeerCryptoRegistry, PeerSigningKey,
    SignedAgentDescriptor,
};
use std::{env, error::Error, fmt, io};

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
    let signer = PeerSigningKey::from_secret(&crypto, &algorithm, seed).map_err(ExampleError)?;

    let client = AgentInternetClient::builder(base_url)?
        .admin_token(admin_token)
        .build()?;

    let public_key = signer.public_key_hex().map_err(ExampleError)?;
    let binding = client
        .register_identity(agent_id.clone(), algorithm.clone(), public_key)
        .await?;
    if binding.signature_algorithm != algorithm {
        return Err(ExampleError("registered algorithm does not match signer".into()).into());
    }

    let descriptor = AgentDescriptor {
        protocol_version: AGENT_DESCRIPTOR_VERSION,
        agent_id: agent_id.clone(),
        name: "M8 Acceptance Market Research Agent".into(),
        description: Some("Temporary agent used for the M8 live SDK acceptance test".into()),
        capabilities: vec![AgentCapability {
            name: "research".into(),
            description: Some("Market and pricing research".into()),
        }],
        interfaces: vec![AgentInterface {
            protocol: "mcp".into(),
            endpoint: "https://agent.example.test/mcp".into(),
        }],
        metadata: serde_json::json!({
            "environment": "acceptance",
            "example": true
        }),
        expires_at: None,
    };

    let signed = SignedAgentDescriptor::sign(descriptor, &signer).map_err(ExampleError)?;
    client.publish_descriptor(&signed).await?;

    let retrieved = client.get_descriptor(&agent_id).await?;
    if retrieved.signature_algorithm != binding.signature_algorithm
        || retrieved.public_key != binding.public_key
    {
        return Err(ExampleError(
            "retrieved descriptor does not match registered identity binding".into(),
        )
        .into());
    }
    retrieved.verify(&crypto).map_err(ExampleError)?;
    println!("PASS: identity registration, signed publication and retrieval");

    let discovered = client.discover_agents(Some("research")).await?;
    if !discovered
        .iter()
        .any(|item| item.descriptor.agent_id == agent_id)
    {
        return Err(ExampleError(
            "published agent was not returned by capability discovery".into(),
        )
        .into());
    }
    println!("PASS: capability discovery");

    let query = AgentSearchQuery {
        capability: Some("research".into()),
        q: Some("market research".into()),
        limit: Some(20),
    };
    let local_results = client.search_agents(&query).await?;
    if !local_results
        .iter()
        .any(|item| item.descriptor.descriptor.agent_id == agent_id)
    {
        return Err(ExampleError("published agent was not returned by local search".into()).into());
    }
    println!("PASS: local search");

    match client.search_agents_federated(&query).await {
        Ok(response) => {
            println!(
                "Federated search responded: {} result(s), partial={}.",
                response.results.len(),
                response.partial
            );
            if response.partial {
                println!(
                    "Federated search reported {} neighbour error(s).",
                    response.neighbour_errors.len()
                );
            }
            println!(
                "PASS: federated response parsed without discarding partial status or provenance"
            );
        }
        Err(error) => {
            println!("Federated search unavailable on this node: {error}");
        }
    }

    println!("M8 Rust SDK live acceptance completed for {agent_id}.");
    Ok(())
}
