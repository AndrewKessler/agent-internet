//! Bounded protocol types for exchanging signed agent descriptors between peers.

use crate::agent_descriptor::SignedAgentDescriptor;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION: u16 = 1;
pub const MAX_AGENT_DESCRIPTORS_PER_BATCH: usize = 16;
pub const MAX_AGENT_DESCRIPTOR_SYNC_OFFSET: usize = 10_000;
pub const MAX_AGENT_DESCRIPTOR_BATCH_BYTES: usize = 256 * 1024;
pub const MAX_REJECTED_AGENT_DESCRIPTORS: usize = MAX_AGENT_DESCRIPTORS_PER_BATCH;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentDescriptorExchangeBatch {
    pub protocol_version: u16,
    pub descriptors: Vec<SignedAgentDescriptor>,
    /// Offset of the next page in the sender's deterministic export sequence.
    pub next_cursor: Option<usize>,
}

impl AgentDescriptorExchangeBatch {
    pub fn validate_bounds(&self) -> Result<(), String> {
        if self.protocol_version != AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION {
            return Err("unsupported agent-descriptor exchange protocol version".into());
        }
        if self.descriptors.len() > MAX_AGENT_DESCRIPTORS_PER_BATCH {
            return Err("agent-descriptor batch exceeds the descriptor limit".into());
        }
        if self
            .next_cursor
            .is_some_and(|offset| offset > MAX_AGENT_DESCRIPTOR_SYNC_OFFSET)
        {
            return Err("agent-descriptor cursor exceeds the configured bound".into());
        }

        let mut agent_ids = HashSet::new();
        for signed in &self.descriptors {
            signed.descriptor.validate()?;
            if !agent_ids.insert(&signed.descriptor.agent_id) {
                return Err("agent-descriptor batch contains duplicate agent identities".into());
            }
        }

        let encoded = serde_json::to_vec(self)
            .map_err(|error| format!("could not encode agent-descriptor batch: {error}"))?;
        if encoded.len() > MAX_AGENT_DESCRIPTOR_BATCH_BYTES {
            return Err("agent-descriptor batch exceeds the encoded byte limit".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RejectedAgentDescriptor {
    pub index: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentDescriptorExchangeAck {
    pub protocol_version: u16,
    pub next_cursor: Option<usize>,
    pub accepted: usize,
    pub rejected: Vec<RejectedAgentDescriptor>,
}

impl AgentDescriptorExchangeAck {
    pub fn validate_for_batch(&self, batch_len: usize) -> Result<(), String> {
        if self.protocol_version != AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION {
            return Err("unsupported agent-descriptor exchange acknowledgement version".into());
        }
        if self
            .next_cursor
            .is_some_and(|offset| offset > MAX_AGENT_DESCRIPTOR_SYNC_OFFSET)
        {
            return Err(
                "agent-descriptor acknowledgement cursor exceeds the configured bound".into(),
            );
        }
        if self.rejected.len() > MAX_REJECTED_AGENT_DESCRIPTORS
            || self.accepted.saturating_add(self.rejected.len()) != batch_len
        {
            return Err("agent-descriptor acknowledgement counts do not match the batch".into());
        }
        let mut indices = HashSet::new();
        for item in &self.rejected {
            if item.index >= batch_len || !indices.insert(item.index) {
                return Err(
                    "agent-descriptor acknowledgement contains an invalid rejection index".into(),
                );
            }
            if item.reason.is_empty() || item.reason.len() > 256 {
                return Err("agent-descriptor rejection reason must contain 1 to 256 bytes".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_descriptor::{
        AGENT_DESCRIPTOR_VERSION, AgentCapability, AgentDescriptor, AgentInterface,
    };
    use serde_json::json;

    fn signed_descriptor(agent_id: &str) -> SignedAgentDescriptor {
        let descriptor = AgentDescriptor {
            protocol_version: AGENT_DESCRIPTOR_VERSION,
            agent_id: agent_id.into(),
            name: format!("Agent {agent_id}"),
            description: None,
            capabilities: vec![AgentCapability {
                name: "market-analysis".into(),
                description: None,
            }],
            interfaces: vec![AgentInterface {
                protocol: "mcp".into(),
                endpoint: "https://agent.example.test/mcp".into(),
            }],
            metadata: json!({}),
            expires_at: None,
        };
        let registry = crate::peer_crypto::PeerCryptoRegistry::with_ed25519();
        let signer =
            crate::peer_crypto::PeerSigningKey::from_secret(&registry, "ed25519", vec![0x39; 32])
                .unwrap();
        SignedAgentDescriptor::sign(descriptor, &signer).unwrap()
    }

    #[test]
    fn validates_a_bounded_descriptor_batch() {
        let batch = AgentDescriptorExchangeBatch {
            protocol_version: AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION,
            descriptors: vec![signed_descriptor("agent-a"), signed_descriptor("agent-b")],
            next_cursor: Some(16),
        };
        batch.validate_bounds().unwrap();
    }

    #[test]
    fn rejects_unsupported_versions_oversized_batches_and_cursors() {
        let mut batch = AgentDescriptorExchangeBatch {
            protocol_version: AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION + 1,
            descriptors: vec![],
            next_cursor: None,
        };
        assert!(batch.validate_bounds().unwrap_err().contains("unsupported"));
        batch.protocol_version = AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION;
        batch.descriptors = (0..=MAX_AGENT_DESCRIPTORS_PER_BATCH)
            .map(|index| signed_descriptor(&format!("agent-{index}")))
            .collect();
        assert!(batch.validate_bounds().unwrap_err().contains("limit"));
        batch.descriptors.clear();
        batch.next_cursor = Some(MAX_AGENT_DESCRIPTOR_SYNC_OFFSET + 1);
        assert!(batch.validate_bounds().unwrap_err().contains("cursor"));
    }

    #[test]
    fn rejects_duplicate_agent_ids_and_malformed_descriptors() {
        let mut batch = AgentDescriptorExchangeBatch {
            protocol_version: AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION,
            descriptors: vec![signed_descriptor("agent-a"), signed_descriptor("agent-a")],
            next_cursor: None,
        };
        assert!(batch.validate_bounds().unwrap_err().contains("duplicate"));
        batch.descriptors[1].descriptor.name.clear();
        assert!(batch.validate_bounds().is_err());
    }

    #[test]
    fn acknowledgement_must_account_for_each_batch_item_once() {
        let ack = AgentDescriptorExchangeAck {
            protocol_version: AGENT_DESCRIPTOR_EXCHANGE_PROTOCOL_VERSION,
            next_cursor: None,
            accepted: 1,
            rejected: vec![RejectedAgentDescriptor {
                index: 1,
                reason: "expired descriptor".into(),
            }],
        };
        ack.validate_for_batch(2).unwrap();
        assert!(ack.validate_for_batch(3).is_err());

        let duplicate = AgentDescriptorExchangeAck {
            rejected: vec![
                RejectedAgentDescriptor {
                    index: 0,
                    reason: "invalid".into(),
                },
                RejectedAgentDescriptor {
                    index: 0,
                    reason: "invalid".into(),
                },
            ],
            accepted: 0,
            ..ack
        };
        assert!(duplicate.validate_for_batch(2).is_err());
    }
}
