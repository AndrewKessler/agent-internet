use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Current version of the agent descriptor wire format.
pub const AGENT_DESCRIPTOR_VERSION: u16 = 1;
/// Hard ceiling for the number of capabilities in one descriptor.
pub const MAX_AGENT_CAPABILITIES: usize = 64;
/// Hard ceiling for the number of advertised interfaces in one descriptor.
pub const MAX_AGENT_INTERFACES: usize = 16;
/// Maximum UTF-8 byte length for a descriptor text field.
pub const MAX_DESCRIPTOR_TEXT_BYTES: usize = 2_048;
/// Maximum UTF-8 byte length for an advertised endpoint.
pub const MAX_ENDPOINT_BYTES: usize = 2_048;

/// A capability advertised by an agent.
///
/// Capability names are stable, lowercase identifiers such as
/// `commodity-pricing` or `market-analysis`. The optional description is
/// human-readable and must not be used as the matching key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentCapability {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// A protocol endpoint through which an agent can be contacted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentInterface {
    /// Protocol identifier, for example `mcp`, `acp`, or `https-api`.
    pub protocol: String,
    /// Absolute HTTP(S) endpoint. Authentication is negotiated separately.
    pub endpoint: String,
}

/// Versioned, descriptive metadata for a discoverable agent.
///
/// This structure is deliberately separate from peer identity and route
/// envelopes. A descriptor describes an agent; it does not authenticate the
/// publisher, prove capability, or grant permission to invoke an endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentDescriptor {
    pub protocol_version: u16,
    /// Stable identifier assigned by the agent's identity system.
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
    /// Unix timestamp in seconds. None means the publisher did not advertise
    /// an expiry; registry policy may still impose its own lease.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

fn empty_object() -> Value {
    Value::Object(Default::default())
}

impl AgentDescriptor {
    /// Validate structural and resource bounds for an advertised descriptor.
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
    let trimmed = value.trim();
    if trimmed.len() < min_bytes {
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
    if value.is_empty()
        || value.len() > 64
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || byte == b'-'
                || byte == b'.'
                || byte == b'_'
        })
        || !value.as_bytes()[0].is_ascii_lowercase()
    {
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
