use crate::agent_descriptor::AgentDescriptor;
use serde::{Deserialize, Serialize};

/// Query inputs for deterministic descriptor relevance ranking.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentDiscoveryQuery {
    /// When supplied, only agents advertising this exact capability are eligible.
    pub capability: Option<String>,
    /// Free-text terms matched against names, descriptions and capability descriptions.
    pub text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentDiscoveryScore {
    pub score: u32,
    pub matched_terms: Vec<String>,
}

/// Score a descriptor against a discovery query.
///
/// Capability filtering is exact and mandatory when requested. Text relevance is
/// additive and deterministic: capability names carry the most weight, followed
/// by agent names, capability descriptions and the general description.
pub fn score_descriptor(
    descriptor: &AgentDescriptor,
    query: &AgentDiscoveryQuery,
) -> Result<Option<AgentDiscoveryScore>, String> {
    let capability = query
        .capability
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let text = query
        .text
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    if capability.is_none() && text.is_none() {
        return Err("discovery query must include a capability or text query".into());
    }
    if capability.is_some_and(|value| value.len() > 64) {
        return Err("capability query must be 64 bytes or fewer".into());
    }
    if text.is_some_and(|value| value.len() > 256) {
        return Err("text query must be 256 bytes or fewer".into());
    }

    if capability.is_some_and(|requested| {
        !descriptor
            .capabilities
            .iter()
            .any(|item| item.name == requested)
    }) {
        return Ok(None);
    }

    let mut score = if capability.is_some() { 100 } else { 0 };
    let mut matched_terms = Vec::new();

    if let Some(text) = text {
        let terms: Vec<String> = text
            .split(|character: char| {
                !character.is_alphanumeric() && character != '-' && character != '_'
            })
            .filter(|term| !term.is_empty())
            .map(str::to_lowercase)
            .collect();
        if terms.is_empty() {
            return Err("text query must contain at least one searchable term".into());
        }

        let name = descriptor.name.to_lowercase();
        let description = descriptor
            .description
            .as_deref()
            .unwrap_or_default()
            .to_lowercase();
        for term in terms {
            let mut term_score = 0;
            if descriptor
                .capabilities
                .iter()
                .any(|item| item.name.to_lowercase().contains(&term))
            {
                term_score = term_score.max(30);
            }
            if name.contains(&term) {
                term_score = term_score.max(20);
            }
            if descriptor.capabilities.iter().any(|item| {
                item.description
                    .as_deref()
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains(&term)
            }) {
                term_score = term_score.max(12);
            }
            if description.contains(&term) {
                term_score = term_score.max(8);
            }
            if term_score > 0 {
                score += term_score;
                matched_terms.push(term);
            }
        }

        if matched_terms.is_empty() && capability.is_none() {
            return Ok(None);
        }
    }

    Ok(Some(AgentDiscoveryScore {
        score,
        matched_terms,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_descriptor::{AGENT_DESCRIPTOR_VERSION, AgentCapability, AgentInterface};
    use serde_json::json;

    fn descriptor(agent_id: &str, name: &str, capabilities: &[(&str, &str)]) -> AgentDescriptor {
        AgentDescriptor {
            protocol_version: AGENT_DESCRIPTOR_VERSION,
            agent_id: agent_id.into(),
            name: name.into(),
            description: Some("Research and analysis services".into()),
            capabilities: capabilities
                .iter()
                .map(|(name, description)| AgentCapability {
                    name: (*name).into(),
                    description: Some((*description).into()),
                })
                .collect(),
            interfaces: vec![AgentInterface {
                protocol: "mcp".into(),
                endpoint: "https://agent.example.test/mcp".into(),
            }],
            metadata: json!({}),
            expires_at: None,
        }
    }

    #[test]
    fn exact_capability_is_a_required_filter() {
        let agent = descriptor(
            "agent-a",
            "Market Analyst",
            &[("market-research", "Research")],
        );
        let query = AgentDiscoveryQuery {
            capability: Some("market-research".into()),
            text: None,
        };
        assert_eq!(
            score_descriptor(&agent, &query).unwrap().unwrap().score,
            100
        );

        let missing = AgentDiscoveryQuery {
            capability: Some("weather".into()),
            text: None,
        };
        assert!(score_descriptor(&agent, &missing).unwrap().is_none());
    }

    #[test]
    fn text_relevance_weights_capabilities_above_names_and_descriptions() {
        let capability_match = descriptor(
            "agent-a",
            "General Agent",
            &[("commodity-pricing", "Provides prices")],
        );
        let name_match = descriptor("agent-b", "Commodity Analyst", &[("research", "General")]);
        let query = AgentDiscoveryQuery {
            capability: None,
            text: Some("commodity".into()),
        };
        let first = score_descriptor(&capability_match, &query)
            .unwrap()
            .unwrap();
        let second = score_descriptor(&name_match, &query).unwrap().unwrap();
        assert!(first.score > second.score);
        assert_eq!(first.matched_terms, vec!["commodity"]);
    }

    #[test]
    fn rejects_empty_or_oversized_queries() {
        let agent = descriptor(
            "agent-a",
            "Market Analyst",
            &[("market-research", "Research")],
        );
        assert!(score_descriptor(&agent, &AgentDiscoveryQuery::default()).is_err());
        assert!(
            score_descriptor(
                &agent,
                &AgentDiscoveryQuery {
                    capability: None,
                    text: Some(" ".repeat(257))
                }
            )
            .is_err()
        );
    }

    #[test]
    fn capability_filter_can_be_combined_with_text_relevance() {
        let agent = descriptor(
            "agent-a",
            "Market Analyst",
            &[("market-research", "Research")],
        );
        let query = AgentDiscoveryQuery {
            capability: Some("market-research".into()),
            text: Some("market".into()),
        };
        let score = score_descriptor(&agent, &query).unwrap().unwrap();
        assert!(score.score > 100);
    }
}
