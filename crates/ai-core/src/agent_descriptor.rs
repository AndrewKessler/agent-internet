use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const AGENT_DESCRIPTOR_VERSION: u16 = 1;
pub const MAX_AGENT_CAPABILITIES: usize = 64;
pub const MAX_AGENT_INTERFACES: usize = 16;
pub const MAX_DESCRIPTOR_TEXT_BYTES: usize = 2_048;
pub const MAX_ENDPOINT_BYTES: usize = 2_048;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentCapability {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentInterface {
    pub protocol: String,
    pub endpoint: String,
}

/// Descriptive metadata only. A descriptor is not identity proof or invocation authorization.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentDescriptor {
    pub protocol_version: u16,
    pub agent_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<AgentCapability>,
    #[serde(default)]
    pub interfaces: Vec<AgentInterface>,
    #[serde(default = "empty_object")]
    pub metadata: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

fn empty_object() -> Value {
    Value::Object(Default::default())
}

impl AgentDescriptor {
    pub fn validate(&self) -> Result<(), String> {
        if self.protocol_version != AGENT_DESCRIPTOR_VERSION {
            return Err(format!(
                "unsupported agent descriptor version: {}",
                self.protocol_version
            ));
        }
        validate_text("agent_id", &self.agent_id, 1, 253)?;
        validate_text("name", &self.name, 1, 128)?;
        if let Some(description) = &self.description {
            validate_text("description", description, 0, MAX_DESCRIPTOR_TEXT_BYTES)?;
        }
        if self.capabilities.len() > MAX_AGENT_CAPABILITIES {
            return Err(format!(
                "capabilities must contain at most {MAX_AGENT_CAPABILITIES} entries"
            ));
        }
        if self.interfaces.len() > MAX_AGENT_INTERFACES {
            return Err(format!(
                "interfaces must contain at most {MAX_AGENT_INTERFACES} entries"
            ));
        }
        if !self.metadata.is_object() {
            return Err("metadata must be a JSON object".into());
        }

        let mut capability_names = std::collections::HashSet::new();
        for capability in &self.capabilities {
            validate_identifier("capability name", &capability.name)?;
            if !capability_names.insert(&capability.name) {
                return Err(format!("duplicate capability: {}", capability.name));
            }
            if let Some(description) = &capability.description {
                validate_text(
                    "capability description",
                    description,
                    0,
                    MAX_DESCRIPTOR_TEXT_BYTES,
                )?;
            }
        }

        let mut interfaces = std::collections::HashSet::new();
        for interface in &self.interfaces {
            validate_identifier("interface protocol", &interface.protocol)?;
            validate_endpoint(&interface.endpoint)?;
            if !interfaces.insert((&interface.protocol, &interface.endpoint)) {
                return Err("duplicate agent interface".into());
            }
        }
        Ok(())
    }
}

fn validate_text(
    label: &str,
    value: &str,
    min_bytes: usize,
    max_bytes: usize,
) -> Result<(), String> {
    if value.trim().len() < min_bytes {
        return Err(format!("{label} must not be empty"));
    }
    if value.len() > max_bytes {
        return Err(format!("{label} must be {max_bytes} bytes or fewer"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{label} must not contain control characters"));
    }
    Ok(())
}

fn validate_identifier(label: &str, value: &str) -> Result<(), String> {
    let valid = !value.is_empty()
        && value.len() <= 64
        && value.as_bytes()[0].is_ascii_lowercase()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.' | b'_')
        });
    if !valid {
        return Err(format!(
            "{label} must start with a lowercase letter and contain only lowercase letters, digits, '.', '_' or '-'"
        ));
    }
    Ok(())
}

fn validate_endpoint(endpoint: &str) -> Result<(), String> {
    if endpoint.len() > MAX_ENDPOINT_BYTES {
        return Err(format!(
            "endpoint must be {MAX_ENDPOINT_BYTES} bytes or fewer"
        ));
    }
    let remainder = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .ok_or_else(|| "endpoint must use http or https".to_string())?;
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_whitespace)
    {
        return Err(
            "endpoint must contain a valid host and must not contain user information".into(),
        );
    }
    Ok(())
}

/// A descriptor and its signature using the peer crypto provider abstraction.
///
/// The included public key is a verification hint, not proof that the key is
/// registered to `descriptor.agent_id`. Call `verify_identity` when the
/// expected identity binding is available from a trusted registry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignedAgentDescriptor {
    pub descriptor: AgentDescriptor,
    pub signature_algorithm: String,
    /// Signer's public key, encoded as lowercase hexadecimal.
    pub public_key: String,
    /// Signature over RFC 8785 canonical JSON of `descriptor`, hex encoded.
    pub signature: String,
}

impl SignedAgentDescriptor {
    pub fn sign(
        descriptor: AgentDescriptor,
        signer: &crate::peer_crypto::PeerSigningKey,
    ) -> Result<Self, String> {
        descriptor.validate()?;
        let message = serde_jcs::to_vec(&descriptor)
            .map_err(|error| format!("could not canonicalize descriptor: {error}"))?;
        Ok(Self {
            descriptor,
            signature_algorithm: signer.algorithm().to_string(),
            public_key: signer.public_key_hex()?,
            signature: signer.sign_hex(&message)?,
        })
    }

    pub fn verify(&self, registry: &crate::peer_crypto::PeerCryptoRegistry) -> Result<(), String> {
        self.descriptor.validate()?;
        let provider = registry.provider(&self.signature_algorithm)?;
        let public_key = hex::decode(&self.public_key)
            .map_err(|_| "descriptor public key must be hexadecimal".to_string())?;
        let signature = hex::decode(&self.signature)
            .map_err(|_| "descriptor signature must be hexadecimal".to_string())?;
        let message = serde_jcs::to_vec(&self.descriptor)
            .map_err(|error| format!("could not canonicalize descriptor: {error}"))?;
        provider.verify(&public_key, &message, &signature)
    }

    /// Verify both the signature and the key-to-agent binding supplied by a
    /// trusted identity registry. This prevents a valid self-signed descriptor
    /// from being mistaken for an authenticated identity assertion.
    pub fn verify_identity(
        &self,
        registry: &crate::peer_crypto::PeerCryptoRegistry,
        expected_algorithm: &str,
        expected_public_key: &[u8],
    ) -> Result<(), String> {
        if self.signature_algorithm != expected_algorithm {
            return Err("descriptor signing algorithm does not match registered identity".into());
        }
        let public_key = hex::decode(&self.public_key)
            .map_err(|_| "descriptor public key must be hexadecimal".to_string())?;
        if public_key.as_slice() != expected_public_key {
            return Err("descriptor public key does not match registered identity".into());
        }
        self.verify(registry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_crypto::{PeerCryptoRegistry, PeerSigningKey};

    fn valid_descriptor() -> AgentDescriptor {
        AgentDescriptor {
            protocol_version: AGENT_DESCRIPTOR_VERSION,
            agent_id: "agent:example:123".into(),
            name: "Commodity Analyst".into(),
            description: Some("Analyses commodity markets".into()),
            capabilities: vec![
                AgentCapability {
                    name: "market-analysis".into(),
                    description: None,
                },
                AgentCapability {
                    name: "commodity-pricing".into(),
                    description: Some("Produces indicative commodity prices".into()),
                },
            ],
            interfaces: vec![
                AgentInterface {
                    protocol: "mcp".into(),
                    endpoint: "https://example.test/mcp".into(),
                },
                AgentInterface {
                    protocol: "acp".into(),
                    endpoint: "https://example.test/acp".into(),
                },
            ],
            metadata: empty_object(),
            expires_at: Some(1_900_000_000),
        }
    }

    #[test]
    fn validates_and_round_trips_a_descriptor() {
        let descriptor = valid_descriptor();
        descriptor.validate().unwrap();
        let encoded = serde_json::to_vec(&descriptor).unwrap();
        let decoded: AgentDescriptor = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, descriptor);
    }

    #[test]
    fn rejects_unknown_versions_and_non_object_metadata() {
        let mut descriptor = valid_descriptor();
        descriptor.protocol_version = AGENT_DESCRIPTOR_VERSION + 1;
        assert!(descriptor.validate().is_err());
        let mut descriptor = valid_descriptor();
        descriptor.metadata = Value::Array(vec![]);
        assert!(descriptor.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_or_malformed_capabilities() {
        let mut descriptor = valid_descriptor();
        descriptor
            .capabilities
            .push(descriptor.capabilities[0].clone());
        assert!(descriptor.validate().unwrap_err().contains("duplicate"));
        let mut descriptor = valid_descriptor();
        descriptor.capabilities[0].name = "Market Analysis".into();
        assert!(descriptor.validate().is_err());
    }

    #[test]
    fn rejects_unsafe_or_malformed_interface_endpoints() {
        let mut descriptor = valid_descriptor();
        descriptor.interfaces[0].endpoint = "javascript:alert(1)".into();
        assert!(descriptor.validate().is_err());
        let mut descriptor = valid_descriptor();
        descriptor.interfaces[0].endpoint = "https://user:password@example.test/mcp".into();
        assert!(descriptor.validate().is_err());
    }

    #[test]
    fn enforces_capability_and_interface_limits() {
        let mut descriptor = valid_descriptor();
        descriptor.capabilities = (0..=MAX_AGENT_CAPABILITIES)
            .map(|index| AgentCapability {
                name: format!("capability-{index}"),
                description: None,
            })
            .collect();
        assert!(descriptor.validate().is_err());
        let mut descriptor = valid_descriptor();
        descriptor.interfaces = (0..=MAX_AGENT_INTERFACES)
            .map(|index| AgentInterface {
                protocol: "mcp".into(),
                endpoint: format!("https://node-{index}.example.test/mcp"),
            })
            .collect();
        assert!(descriptor.validate().is_err());
    }

    #[test]
    fn signed_descriptor_verifies_with_ed25519_and_ml_dsa() {
        let registry = PeerCryptoRegistry::with_builtin_providers();
        for algorithm in ["ed25519", "ml-dsa-65"] {
            let signer = PeerSigningKey::from_secret(&registry, algorithm, vec![0x37; 32]).unwrap();
            let signed = SignedAgentDescriptor::sign(valid_descriptor(), &signer).unwrap();
            signed.verify(&registry).unwrap();
            signed
                .verify_identity(&registry, algorithm, &signer.public_key().unwrap())
                .unwrap();
        }
    }

    #[test]
    fn signed_descriptor_rejects_tampering_and_wrong_identity_binding() {
        let registry = PeerCryptoRegistry::with_builtin_providers();
        let signer = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x51; 32]).unwrap();
        let mut signed = SignedAgentDescriptor::sign(valid_descriptor(), &signer).unwrap();

        signed.descriptor.name = "Modified Agent".into();
        assert!(signed.verify(&registry).is_err());

        let signed = SignedAgentDescriptor::sign(valid_descriptor(), &signer).unwrap();
        assert!(
            signed
                .verify_identity(&registry, "ml-dsa-65", &signer.public_key().unwrap())
                .is_err()
        );
        assert!(
            signed
                .verify_identity(&registry, "ed25519", &[0u8; 32])
                .is_err()
        );
    }

    #[test]
    fn signed_descriptor_rejects_unconfigured_signature_algorithm() {
        let registry = PeerCryptoRegistry::with_ed25519();
        let signer = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x22; 32]).unwrap();
        let mut signed = SignedAgentDescriptor::sign(valid_descriptor(), &signer).unwrap();
        signed.signature_algorithm = "unknown-signature".into();
        assert!(signed.verify(&registry).is_err());
    }
}
