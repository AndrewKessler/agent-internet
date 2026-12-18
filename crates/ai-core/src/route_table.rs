use std::collections::BTreeMap;

use uuid::Uuid;

use crate::routing::{SignedRouteAnnouncement, SignedRouteWithdrawal};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteUpdate {
    Inserted,
    Updated,
    Withdrawn,
}

/// In-memory route state with per-origin/per-route sequence enforcement.
///
/// Persistence and peer transport are intentionally left to the next M3
/// implementation slice. The table provides deterministic local semantics
/// that can be reused by the server and its database-backed adapter.
#[derive(Debug, Default)]
pub struct RouteTable {
    routes: BTreeMap<(Uuid, String), RouteState>,
}

#[derive(Debug)]
struct RouteState {
    service_name: String,
    origin_public_key: String,
    origin_signature_algorithm: String,
    latest_sequence: u64,
    announcement: Option<SignedRouteAnnouncement>,
}

impl RouteTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn apply_announcement(
        &mut self,
        signed: SignedRouteAnnouncement,
        now: i64,
    ) -> Result<RouteUpdate, String> {
        signed.validate_at(now)?;
        let route = &signed.announcement;
        let key = (route.route_id, route.origin_id.clone());

        if let Some(current) = self.routes.get(&key) {
            if current.service_name != route.service_name {
                return Err("route ID cannot be reused for a different service".into());
            }
            if current.origin_public_key != route.origin_public_key
                || current.origin_signature_algorithm != route.origin_signature_algorithm
            {
                return Err("route origin signing key or algorithm cannot change".into());
            }
            if route.sequence <= current.latest_sequence {
                return Err("stale route announcement sequence".into());
            }
        }

        let update = if self.routes.contains_key(&key) {
            RouteUpdate::Updated
        } else {
            RouteUpdate::Inserted
        };
        self.routes.insert(
            key,
            RouteState {
                service_name: route.service_name.clone(),
                origin_public_key: route.origin_public_key.clone(),
                origin_signature_algorithm: route.origin_signature_algorithm.clone(),
                latest_sequence: route.sequence,
                announcement: Some(signed),
            },
        );
        Ok(update)
    }

    pub fn apply_withdrawal(
        &mut self,
        signed: SignedRouteWithdrawal,
        now: i64,
    ) -> Result<RouteUpdate, String> {
        signed.validate_at(now)?;
        let withdrawal = &signed.withdrawal;
        let key = (withdrawal.route_id, withdrawal.origin_id.clone());
        let current = self
            .routes
            .get_mut(&key)
            .ok_or_else(|| "cannot withdraw an unknown route".to_string())?;

        if current.service_name != withdrawal.service_name {
            return Err("withdrawal service name does not match route".into());
        }
        if current.origin_public_key != withdrawal.origin_public_key
            || current.origin_signature_algorithm != withdrawal.origin_signature_algorithm
        {
            return Err("withdrawal signing key or algorithm does not own this route".into());
        }
        if withdrawal.sequence <= current.latest_sequence {
            return Err("stale route withdrawal sequence".into());
        }

        current.latest_sequence = withdrawal.sequence;
        current.announcement = None;
        Ok(RouteUpdate::Withdrawn)
    }

    /// Return all currently valid candidate routes for a service in a stable order.
    pub fn candidates(&self, service_name: &str, now: i64) -> Vec<&SignedRouteAnnouncement> {
        self.routes
            .values()
            .filter_map(|state| {
                let announcement = state.announcement.as_ref()?;
                (state.service_name == service_name && announcement.announcement.expires_at > now)
                    .then_some(announcement)
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        self.routes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::{
        RouteAnnouncement, RouteWithdrawal, SignedRouteAnnouncement, SignedRouteWithdrawal,
    };
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    fn announcement(
        key: &SigningKey,
        route_id: Uuid,
        origin_id: &str,
        sequence: u64,
        now: i64,
    ) -> SignedRouteAnnouncement {
        let record = RouteAnnouncement {
            route_id,
            service_name: "weather.lookup".into(),
            endpoint: format!("https://{origin_id}.example.test/mcp"),
            capabilities: vec!["weather".into()],
            constraints: json!({"region":"global"}),
            origin_id: origin_id.into(),
            origin_signature_algorithm: "ed25519".into(),
            origin_public_key: hex::encode(key.verifying_key().to_bytes()),
            sequence,
            issued_at: now,
            expires_at: now + 3600,
        };
        SignedRouteAnnouncement::sign(record, key).unwrap()
    }

    fn withdrawal(
        key: &SigningKey,
        route_id: Uuid,
        origin_id: &str,
        sequence: u64,
        now: i64,
    ) -> SignedRouteWithdrawal {
        let value = RouteWithdrawal {
            route_id,
            service_name: "weather.lookup".into(),
            origin_id: origin_id.into(),
            origin_signature_algorithm: "ed25519".into(),
            origin_public_key: hex::encode(key.verifying_key().to_bytes()),
            sequence,
            withdrawn_at: now,
        };
        SignedRouteWithdrawal::sign(value, key).unwrap()
    }

    #[test]
    fn retains_multiple_candidate_routes_for_one_service() {
        let now = 1_800_000_000;
        let mut table = RouteTable::new();
        let first = SigningKey::from_bytes(&[41u8; 32]);
        let second = SigningKey::from_bytes(&[42u8; 32]);
        table
            .apply_announcement(
                announcement(&first, Uuid::from_u128(1), "operator-a", 1, now),
                now,
            )
            .unwrap();
        table
            .apply_announcement(
                announcement(&second, Uuid::from_u128(2), "operator-b", 1, now),
                now,
            )
            .unwrap();

        assert_eq!(table.candidates("weather.lookup", now).len(), 2);
    }

    #[test]
    fn rejects_stale_announcements_and_withdrawals() {
        let now = 1_800_000_000;
        let key = SigningKey::from_bytes(&[43u8; 32]);
        let id = Uuid::from_u128(3);
        let mut table = RouteTable::new();
        table
            .apply_announcement(announcement(&key, id, "operator-a", 2, now), now)
            .unwrap();

        let stale = announcement(&key, id, "operator-a", 1, now);
        assert!(
            table
                .apply_announcement(stale, now)
                .unwrap_err()
                .contains("stale")
        );

        table
            .apply_withdrawal(withdrawal(&key, id, "operator-a", 3, now), now)
            .unwrap();
        let stale_withdrawal = withdrawal(&key, id, "operator-a", 2, now);
        assert!(
            table
                .apply_withdrawal(stale_withdrawal, now)
                .unwrap_err()
                .contains("stale")
        );
        assert!(table.candidates("weather.lookup", now).is_empty());
    }

    #[test]
    fn a_newer_announcement_can_refresh_a_route_but_not_resurrect_after_withdrawal() {
        let now = 1_800_000_000;
        let key = SigningKey::from_bytes(&[44u8; 32]);
        let id = Uuid::from_u128(4);
        let mut table = RouteTable::new();
        table
            .apply_announcement(announcement(&key, id, "operator-a", 1, now), now)
            .unwrap();
        table
            .apply_announcement(announcement(&key, id, "operator-a", 2, now), now)
            .unwrap();
        table
            .apply_withdrawal(withdrawal(&key, id, "operator-a", 3, now), now)
            .unwrap();

        let stale_refresh = announcement(&key, id, "operator-a", 2, now);
        assert!(table.apply_announcement(stale_refresh, now).is_err());
        assert!(table.candidates("weather.lookup", now).is_empty());
    }

    #[test]
    fn expired_routes_are_not_returned_as_candidates() {
        let now = 1_800_000_000;
        let key = SigningKey::from_bytes(&[45u8; 32]);
        let mut route = RouteAnnouncement {
            route_id: Uuid::from_u128(5),
            service_name: "weather.lookup".into(),
            endpoint: "https://operator-a.example.test/mcp".into(),
            capabilities: vec!["weather".into()],
            constraints: json!({}),
            origin_id: "operator-a".into(),
            origin_signature_algorithm: "ed25519".into(),
            origin_public_key: hex::encode(key.verifying_key().to_bytes()),
            sequence: 1,
            issued_at: now,
            expires_at: now + 10,
        };
        route.expires_at = now + 10;
        let signed = SignedRouteAnnouncement::sign(route, &key).unwrap();
        let mut table = RouteTable::new();
        table.apply_announcement(signed, now).unwrap();

        assert!(table.candidates("weather.lookup", now + 10).is_empty());
    }
}
