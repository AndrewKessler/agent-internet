use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const PROVIDER_SCORE_SCALE: u32 = 1_000;

/// Independently sourced evidence supplied by a trusted selection adapter.
/// These values are not read from self-asserted descriptor metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderCandidate {
    pub provider_id: String,
    pub relevance_score: u32,
    /// Policy-derived trust score in the range 0..=1000.
    pub trust_score: u32,
    /// Independently observed provider endpoint availability in basis points,
    /// 0..=10000. None means endpoint availability has not been measured.
    /// Peer-to-peer neighbour liveness is not a substitute for this value.
    pub availability_basis_points: Option<u32>,
    /// Comparable quoted price in the caller-defined smallest currency unit.
    pub price_microunits: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderSelectionPolicy {
    pub relevance_weight: u16,
    pub trust_weight: u16,
    pub availability_weight: u16,
    pub price_weight: u16,
    pub minimum_trust_score: u32,
    pub minimum_availability_basis_points: u32,
    pub require_price: bool,
}

impl Default for ProviderSelectionPolicy {
    fn default() -> Self {
        Self {
            relevance_weight: 400,
            trust_weight: 250,
            availability_weight: 250,
            price_weight: 100,
            minimum_trust_score: 0,
            minimum_availability_basis_points: 0,
            require_price: false,
        }
    }
}

impl ProviderSelectionPolicy {
    pub fn validate(&self) -> Result<(), String> {
        let total = u32::from(self.relevance_weight)
            + u32::from(self.trust_weight)
            + u32::from(self.availability_weight)
            + u32::from(self.price_weight);
        if total != PROVIDER_SCORE_SCALE {
            return Err("provider selection weights must sum to 1000".into());
        }
        if self.minimum_trust_score > PROVIDER_SCORE_SCALE {
            return Err("minimum trust score must be between 0 and 1000".into());
        }
        if self.minimum_availability_basis_points > 10_000 {
            return Err("minimum availability must be between 0 and 10000 basis points".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderScoreBreakdown {
    pub relevance: u32,
    pub trust: u32,
    /// None means endpoint availability was not independently measured.
    pub availability: Option<u32>,
    pub price: u32,
    pub total: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RankedProvider {
    pub provider_id: String,
    pub score: ProviderScoreBreakdown,
    pub price_microunits: Option<u64>,
}

pub fn rank_providers(
    candidates: &[ProviderCandidate],
    policy: &ProviderSelectionPolicy,
) -> Result<Vec<RankedProvider>, String> {
    policy.validate()?;
    let mut ids = HashSet::new();
    for candidate in candidates {
        if candidate.provider_id.trim().is_empty() || candidate.provider_id.len() > 253 {
            return Err("provider_id must contain 1 to 253 characters".into());
        }
        if !ids.insert(candidate.provider_id.as_str()) {
            return Err("provider candidate IDs must be unique".into());
        }
        if candidate.relevance_score > PROVIDER_SCORE_SCALE
            || candidate.trust_score > PROVIDER_SCORE_SCALE
            || candidate
                .availability_basis_points
                .is_some_and(|value| value > 10_000)
        {
            return Err("provider evidence score is outside its supported range".into());
        }
    }

    // Apply hard eligibility filters before computing relative prices. An
    // ineligible provider must not distort the price score of eligible offers.
    let eligible: Vec<&ProviderCandidate> = candidates
        .iter()
        .filter(|candidate| {
            candidate.trust_score >= policy.minimum_trust_score
                && (policy.minimum_availability_basis_points == 0
                    || candidate
                        .availability_basis_points
                        .is_some_and(|value| value >= policy.minimum_availability_basis_points))
                && (!policy.require_price || candidate.price_microunits.is_some())
        })
        .collect();
    let cheapest = eligible
        .iter()
        .filter_map(|candidate| candidate.price_microunits)
        .min();

    let mut ranked = Vec::new();
    for candidate in eligible {
        let availability = candidate.availability_basis_points.map(|value| value / 10);
        let price = match (candidate.price_microunits, cheapest) {
            (Some(0), _) => PROVIDER_SCORE_SCALE,
            (Some(_), Some(0)) => 0,
            (Some(value), Some(minimum)) => {
                ((u128::from(minimum) * u128::from(PROVIDER_SCORE_SCALE)) / u128::from(value))
                    .min(u128::from(PROVIDER_SCORE_SCALE)) as u32
            }
            _ => 0,
        };

        // Missing optional price evidence is neutral, not a zero-price score.
        // Remove its weight from the denominator so free/unpriced discovery
        // remains useful without pretending that an unknown price is cheap.
        let mut weighted = u128::from(candidate.relevance_score)
            * u128::from(policy.relevance_weight)
            + u128::from(candidate.trust_score) * u128::from(policy.trust_weight);
        let mut active_weight = u32::from(policy.relevance_weight) + u32::from(policy.trust_weight);
        if let Some(availability_score) = availability {
            weighted += u128::from(availability_score) * u128::from(policy.availability_weight);
            active_weight += u32::from(policy.availability_weight);
        }
        if candidate.price_microunits.is_some() {
            weighted += u128::from(price) * u128::from(policy.price_weight);
            active_weight += u32::from(policy.price_weight);
        }
        let total = if active_weight == 0 {
            0
        } else {
            (weighted / u128::from(active_weight)) as u32
        };

        ranked.push(RankedProvider {
            provider_id: candidate.provider_id.clone(),
            score: ProviderScoreBreakdown {
                relevance: candidate.relevance_score,
                trust: candidate.trust_score,
                availability,
                price,
                total,
            },
            price_microunits: candidate.price_microunits,
        });
    }

    ranked.sort_by(|left, right| {
        right
            .score
            .total
            .cmp(&left.score.total)
            .then_with(|| left.provider_id.cmp(&right.provider_id))
    });
    Ok(ranked)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(
        id: &str,
        relevance: u32,
        trust: u32,
        availability: u32,
        price: Option<u64>,
    ) -> ProviderCandidate {
        ProviderCandidate {
            provider_id: id.into(),
            relevance_score: relevance,
            trust_score: trust,
            availability_basis_points: Some(availability),
            price_microunits: price,
        }
    }

    fn candidate_without_endpoint_health(
        id: &str,
        relevance: u32,
        trust: u32,
        price: Option<u64>,
    ) -> ProviderCandidate {
        ProviderCandidate {
            provider_id: id.into(),
            relevance_score: relevance,
            trust_score: trust,
            availability_basis_points: None,
            price_microunits: price,
        }
    }

    #[test]
    fn ranks_using_relevance_trust_availability_and_relative_price() {
        let candidates = vec![
            candidate("provider-expensive", 900, 900, 9_900, Some(200)),
            candidate("provider-balanced", 850, 950, 9_950, Some(100)),
        ];
        let ranked = rank_providers(&candidates, &ProviderSelectionPolicy::default()).unwrap();
        assert_eq!(ranked[0].provider_id, "provider-balanced");
        assert_eq!(ranked[0].score.price, 1_000);
        assert!(ranked[0].score.total > ranked[1].score.total);
    }

    #[test]
    fn hard_trust_availability_and_price_requirements_filter_candidates() {
        let policy = ProviderSelectionPolicy {
            minimum_trust_score: 700,
            minimum_availability_basis_points: 9_900,
            require_price: true,
            ..ProviderSelectionPolicy::default()
        };
        let candidates = vec![
            candidate("trusted", 800, 900, 9_950, Some(100)),
            candidate("untrusted", 900, 600, 9_990, Some(10)),
            candidate("unavailable", 900, 900, 8_000, Some(10)),
            candidate("unpriced", 900, 900, 9_990, None),
        ];
        let ranked = rank_providers(&candidates, &policy).unwrap();
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].provider_id, "trusted");
    }

    #[test]
    fn rejects_invalid_weights_ranges_and_duplicate_ids() {
        let invalid = ProviderSelectionPolicy {
            price_weight: 99,
            ..ProviderSelectionPolicy::default()
        };
        assert!(rank_providers(&[], &invalid).is_err());
        assert!(
            rank_providers(
                &[candidate("same", 1_001, 500, 9_000, None)],
                &ProviderSelectionPolicy::default()
            )
            .is_err()
        );
        assert!(
            rank_providers(
                &[
                    candidate("same", 500, 500, 9_000, None),
                    candidate("same", 500, 500, 9_000, None),
                ],
                &ProviderSelectionPolicy::default()
            )
            .is_err()
        );
    }

    #[test]
    fn ties_are_broken_by_provider_id_and_missing_price_is_visible() {
        let policy = ProviderSelectionPolicy {
            relevance_weight: 500,
            trust_weight: 500,
            availability_weight: 0,
            price_weight: 0,
            ..ProviderSelectionPolicy::default()
        };
        let ranked = rank_providers(
            &[
                candidate("provider-b", 800, 800, 10_000, None),
                candidate("provider-a", 800, 800, 10_000, None),
            ],
            &policy,
        )
        .unwrap();
        assert_eq!(ranked[0].provider_id, "provider-a");
        assert_eq!(ranked[0].price_microunits, None);
    }

    #[test]
    fn missing_optional_price_does_not_penalize_free_or_unpriced_discovery() {
        let policy = ProviderSelectionPolicy::default();
        let candidates = [
            candidate("unpriced", 900, 900, 10_000, None),
            candidate("priced", 900, 900, 10_000, Some(100)),
        ];
        let ranked = rank_providers(&candidates, &policy).unwrap();
        let unpriced = ranked
            .iter()
            .find(|item| item.provider_id == "unpriced")
            .unwrap();
        let priced = ranked
            .iter()
            .find(|item| item.provider_id == "priced")
            .unwrap();

        // Missing optional price removes the price weight and renormalizes
        // the remaining evidence dimensions. The unpriced provider therefore
        // receives its non-price evidence score (927), rather than a zero
        // price score being included in the weighted total. The priced
        // provider receives an additional benefit from its competitive quote.
        assert_eq!(unpriced.score.total, 927);
        assert_eq!(priced.score.total, 935);
        assert_eq!(unpriced.score.price, 0);
        assert_eq!(unpriced.price_microunits, None);
    }

    #[test]
    fn unknown_endpoint_availability_is_neutral_when_no_minimum_is_required() {
        let candidate = candidate_without_endpoint_health("unknown-health", 800, 900, Some(100));
        let ranked = rank_providers(&[candidate], &ProviderSelectionPolicy::default()).unwrap();

        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].score.availability, None);
        // Relevance, trust and price are scored; the unmeasured availability
        // weight is removed from the denominator rather than scored as zero.
        assert_eq!(ranked[0].score.total, 860);
    }

    #[test]
    fn positive_availability_minimum_excludes_unmeasured_endpoints() {
        let policy = ProviderSelectionPolicy {
            minimum_availability_basis_points: 9_000,
            ..ProviderSelectionPolicy::default()
        };
        let candidates = [
            candidate_without_endpoint_health("unknown-health", 900, 900, None),
            candidate("measured-healthy", 900, 900, 9_500, None),
        ];
        let ranked = rank_providers(&candidates, &policy).unwrap();

        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].provider_id, "measured-healthy");
        assert_eq!(ranked[0].score.availability, Some(950));
    }

    #[test]
    fn ineligible_low_price_does_not_distort_eligible_price_scores() {
        let policy = ProviderSelectionPolicy {
            minimum_trust_score: 700,
            ..ProviderSelectionPolicy::default()
        };
        let candidates = [
            candidate("eligible", 900, 900, 10_000, Some(100)),
            candidate("ineligible-cheap", 900, 100, 10_000, Some(1)),
        ];
        let ranked = rank_providers(&candidates, &policy).unwrap();
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].score.price, 1_000);
    }
}
