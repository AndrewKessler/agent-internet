use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;

pub const MAX_DISCOVERY_CAPABILITIES: usize = 16;
pub const MAX_DISCOVERY_CONSTRAINT_BYTES: usize = 4_096;
pub const MAX_DISCOVERY_QUERY_TEXT_BYTES: usize = 256;
pub const MAX_DISCOVERY_CONSTRAINT_DEPTH: usize = 8;
pub const MAX_DISCOVERY_CAPABILITY_BYTES: usize = 128;

/// Bounded query over signed route announcements. Required capabilities and
/// constraints determine eligibility; free text contributes relevance only.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RouteDiscoveryQuery {
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub constraints: Option<Value>,
    #[serde(default)]
    pub q: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteDiscoveryMatch {
    pub relevance_score: u32,
    pub matched_capabilities: Vec<String>,
    pub constraints_matched: bool,
    pub matched_query_terms: Vec<String>,
}

impl RouteDiscoveryQuery {
    pub fn validate(&self) -> Result<(), String> {
        let has_service = self
            .service_name
            .as_ref()
            .is_some_and(|value| !value.trim().is_empty());
        let has_capabilities = !self.capabilities.is_empty();
        let has_constraints = self
            .constraints
            .as_ref()
            .is_some_and(|value| value.as_object().is_some_and(|object| !object.is_empty()));
        let has_text = self
            .q
            .as_ref()
            .is_some_and(|value| !value.trim().is_empty());
        if !(has_service || has_capabilities || has_constraints || has_text) {
            return Err(
                "discovery query must include a service name, capability, constraint or text query"
                    .into(),
            );
        }
        if let Some(service_name) = &self.service_name {
            if service_name.trim().is_empty() || service_name.len() > 253 {
                return Err("service_name must contain 1 to 253 characters".into());
            }
        }
        if self.capabilities.len() > MAX_DISCOVERY_CAPABILITIES {
            return Err("too many required capabilities".into());
        }
        let mut seen = HashSet::new();
        for capability in &self.capabilities {
            if capability.trim().is_empty()
                || capability.len() > MAX_DISCOVERY_CAPABILITY_BYTES
                || !seen.insert(capability)
            {
                return Err("capabilities must be non-empty, bounded and unique".into());
            }
        }
        if let Some(constraints) = &self.constraints {
            let object = constraints
                .as_object()
                .ok_or_else(|| "constraints must be a non-empty JSON object".to_string())?;
            if object.is_empty() {
                return Err("constraints must be a non-empty JSON object".into());
            }
            if serde_json::to_vec(constraints)
                .map_err(|error| error.to_string())?
                .len()
                > MAX_DISCOVERY_CONSTRAINT_BYTES
            {
                return Err("constraints exceed the maximum serialized size".into());
            }
            validate_constraint_depth(constraints, 1)?;
        }
        if let Some(query) = &self.q {
            if query.trim().is_empty()
                || query.len() > MAX_DISCOVERY_QUERY_TEXT_BYTES
                || tokenize(query).is_empty()
            {
                return Err("q must contain searchable text of 1 to 256 bytes".into());
            }
        }
        Ok(())
    }

    /// Return None when the route fails any required filter or has no text
    /// relevance. Otherwise return deterministic relevance and match evidence.
    pub fn match_route(
        &self,
        service_name: &str,
        capabilities: &[String],
        constraints: &Value,
    ) -> Option<RouteDiscoveryMatch> {
        if self
            .service_name
            .as_deref()
            .is_some_and(|required| required != service_name)
        {
            return None;
        }

        let matched_capabilities = self
            .capabilities
            .iter()
            .filter(|required| capabilities.iter().any(|candidate| candidate == *required))
            .cloned()
            .collect::<Vec<_>>();
        if matched_capabilities.len() != self.capabilities.len() {
            return None;
        }

        if self
            .constraints
            .as_ref()
            .is_some_and(|required| !constraint_subset_matches(required, constraints))
        {
            return None;
        }
        let constraints_matched = self.constraints.is_some();

        let matched_query_terms = if let Some(query) = &self.q {
            let searchable = format!("{} {}", service_name, capabilities.join(" "));
            let haystack = tokenize(&searchable);
            let terms = tokenize(query);
            let matched = terms
                .into_iter()
                .filter(|term| haystack.contains(term))
                .collect::<Vec<_>>();
            if matched.is_empty() {
                return None;
            }
            matched
        } else {
            Vec::new()
        };

        let relevance_score = if self.q.is_some() {
            let total_terms = tokenize(self.q.as_deref().unwrap_or_default()).len().max(1);
            700 + ((300 * matched_query_terms.len()) / total_terms) as u32
        } else {
            1_000
        };

        Some(RouteDiscoveryMatch {
            relevance_score,
            matched_capabilities,
            constraints_matched,
            matched_query_terms,
        })
    }
}

fn tokenize(value: &str) -> Vec<String> {
    value
        .split(|character: char| {
            !character.is_ascii_alphanumeric()
                && character != '_'
                && character != '-'
        })
        .filter(|term| !term.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn constraint_subset_matches(required: &Value, candidate: &Value) -> bool {
    match (required, candidate) {
        (Value::Object(required), Value::Object(candidate)) => {
            required.iter().all(|(key, value)| {
                candidate.get(key).is_some_and(|candidate_value| {
                    constraint_subset_matches(value, candidate_value)
                })
            })
        }
        _ => required == candidate,
    }
}

fn validate_constraint_depth(value: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_DISCOVERY_CONSTRAINT_DEPTH {
        return Err("constraints exceed the maximum nesting depth".into());
    }
    match value {
        Value::Object(object) => {
            for child in object.values() {
                validate_constraint_depth(child, depth + 1)?;
            }
        }
        Value::Array(array) => {
            for child in array {
                validate_constraint_depth(child, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn required_capabilities_use_and_semantics() {
        let query = RouteDiscoveryQuery {
            capabilities: vec!["weather".into(), "forecasting".into()],
            ..RouteDiscoveryQuery::default()
        };
        query.validate().unwrap();
        assert!(
            query
                .match_route(
                    "weather.lookup",
                    &["weather".into(), "forecasting".into(), "geospatial".into()],
                    &json!({})
                )
                .is_some()
        );
        assert!(
            query
                .match_route("weather.lookup", &["weather".into()], &json!({}))
                .is_none()
        );
    }

    #[test]
    fn constraints_match_recursively_as_a_subset() {
        let query = RouteDiscoveryQuery {
            constraints: Some(json!({"region":"eu","runtime":{"gpu":true}})),
            ..RouteDiscoveryQuery::default()
        };
        query.validate().unwrap();
        assert!(
            query
                .match_route(
                    "forecast",
                    &[],
                    &json!({"region":"eu","runtime":{"gpu":true,"memory_gb":64},"extra":1})
                )
                .is_some()
        );
        assert!(
            query
                .match_route(
                    "forecast",
                    &[],
                    &json!({"region":"us","runtime":{"gpu":true}})
                )
                .is_none()
        );
    }

    #[test]
    fn service_name_and_text_filters_compose_with_capabilities() {
        let query = RouteDiscoveryQuery {
            service_name: Some("weather.lookup".into()),
            capabilities: vec!["weather".into()],
            q: Some("weather forecast".into()),
            ..RouteDiscoveryQuery::default()
        };
        let matched = query
            .match_route(
                "weather.lookup",
                &["weather".into(), "forecasting".into()],
                &json!({}),
            )
            .unwrap();
        assert_eq!(matched.matched_query_terms, vec!["weather"]);
        assert_eq!(matched.relevance_score, 850);
        assert!(
            query
                .match_route("weather.other", &["weather".into()], &json!({}))
                .is_none()
        );
    }

    #[test]
    fn rejects_empty_duplicate_oversized_and_deep_queries() {
        assert!(RouteDiscoveryQuery::default().validate().is_err());
        assert!(
            RouteDiscoveryQuery {
                capabilities: vec!["weather".into(), "weather".into()],
                ..RouteDiscoveryQuery::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            RouteDiscoveryQuery {
                q: Some(" ".into()),
                ..RouteDiscoveryQuery::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            RouteDiscoveryQuery {
                q: Some("!!!".into()),
                ..RouteDiscoveryQuery::default()
            }
            .validate()
            .is_err()
        );
        let mut nested = json!({"a":{}});
        for _ in 0..MAX_DISCOVERY_CONSTRAINT_DEPTH {
            nested = json!({"a":nested});
        }
        assert!(
            RouteDiscoveryQuery {
                constraints: Some(nested),
                ..RouteDiscoveryQuery::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn text_query_matches_terms_in_dotted_service_names() {
        let query = RouteDiscoveryQuery {
            q: Some("forecast".into()),
            ..RouteDiscoveryQuery::default()
        };
        let matched = query
            .match_route("weather.forecast", &[], &json!({}))
            .unwrap();
        assert_eq!(matched.matched_query_terms, vec!["forecast"]);
        assert_eq!(matched.relevance_score, 1_000);
    }

    #[test]
    fn query_text_matching_and_scores_are_deterministic() {
        let query = RouteDiscoveryQuery {
            q: Some("weather forecast".into()),
            ..RouteDiscoveryQuery::default()
        };
        let route_caps = vec!["weather".into(), "forecasting".into()];
        let first = query
            .match_route("weather.lookup", &route_caps, &json!({}))
            .unwrap();
        let second = query
            .match_route("weather.lookup", &route_caps, &json!({}))
            .unwrap();
        assert_eq!(first, second);
        assert_eq!(first.relevance_score, 850);
    }
}
