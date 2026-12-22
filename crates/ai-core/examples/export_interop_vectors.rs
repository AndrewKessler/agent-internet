use ai_core::{
    agent_descriptor::{
        AGENT_DESCRIPTOR_VERSION, AgentCapability, AgentDescriptor, AgentInterface,
        SignedAgentDescriptor,
    },
    peer_crypto::{PeerCryptoRegistry, PeerSigningKey},
};
use serde::Serialize;

#[derive(Serialize)]
struct Vector {
    algorithm: &'static str,
    canonical_hex: String,
    signed: SignedAgentDescriptor,
}

fn descriptor() -> AgentDescriptor {
    AgentDescriptor {
        protocol_version: AGENT_DESCRIPTOR_VERSION,
        agent_id: "agent:interop:test".into(),
        name: "Interop Test Agent".into(),
        description: Some("Shared Rust and Python interoperability fixture".into()),
        capabilities: vec![AgentCapability {
            name: "research".into(),
            description: Some("Research and analysis".into()),
        }],
        interfaces: vec![AgentInterface {
            protocol: "mcp".into(),
            endpoint: "https://interop.example.test/mcp".into(),
        }],
        metadata: serde_json::json!({"region": "test", "version": 1}),
        expires_at: Some(1_900_000_000),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let output = std::env::args()
        .nth(1)
        .ok_or("usage: export_interop_vectors <output.json>")?;
    let registry = PeerCryptoRegistry::with_builtin_providers();
    let mut vectors = Vec::new();

    for (algorithm, seed_byte) in [("ed25519", 0x37), ("ml-dsa-65", 0x42)] {
        let signer = PeerSigningKey::from_secret(&registry, algorithm, vec![seed_byte; 32])?;
        let descriptor = descriptor();
        let canonical = serde_jcs::to_vec(&descriptor)?;
        let signed = SignedAgentDescriptor::sign(descriptor, &signer)?;
        vectors.push(Vector {
            algorithm,
            canonical_hex: hex::encode(canonical),
            signed,
        });
    }

    std::fs::write(output, serde_json::to_vec_pretty(&vectors)?)?;
    Ok(())
}
