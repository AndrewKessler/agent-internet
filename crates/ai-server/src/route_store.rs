use ai_core::{
    route_table::RouteUpdate,
    routing::{SignedRouteAnnouncement, SignedRouteWithdrawal},
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{path::Path, sync::Mutex};
use uuid::Uuid;

/// Durable route state. Withdrawn rows are retained as sequence tombstones so
/// an old announcement cannot resurrect a route after a restart.
pub struct RouteStore {
    db: Mutex<Connection>,
}

impl RouteStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS route_state (
                 route_id TEXT NOT NULL,
                 origin_id TEXT NOT NULL,
                 service_name TEXT NOT NULL,
                 origin_public_key TEXT NOT NULL,
                 origin_signature_algorithm TEXT NOT NULL DEFAULT 'ed25519',
                 sequence INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 withdrawn INTEGER NOT NULL DEFAULT 0,
                 payload TEXT,
                 PRIMARY KEY (route_id, origin_id)
             );
             CREATE INDEX IF NOT EXISTS route_state_service_active
                 ON route_state(service_name, withdrawn, expires_at);",
        )?;
        let columns = {
            let mut statement = db.prepare("PRAGMA table_info(route_state)")?;
            let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        if !columns
            .iter()
            .any(|column| column == "origin_signature_algorithm")
        {
            db.execute(
                "ALTER TABLE route_state ADD COLUMN origin_signature_algorithm TEXT NOT NULL DEFAULT 'ed25519'",
                [],
            )?;
        }
        Ok(Self { db: Mutex::new(db) })
    }

    pub fn apply_announcement(
        &self,
        signed: &SignedRouteAnnouncement,
        now: i64,
    ) -> Result<RouteUpdate, String> {
        signed.validate_at(now)?;
        let route = &signed.announcement;
        if route.sequence > i64::MAX as u64 {
            return Err("route sequence exceeds the supported storage range".into());
        }
        let mut db = self
            .db
            .lock()
            .map_err(|_| "route database lock poisoned".to_string())?;
        let transaction = db.transaction().map_err(|error| error.to_string())?;
        let current: Option<(String, String, String, i64)> = transaction
            .query_row(
                "SELECT service_name, origin_public_key, origin_signature_algorithm, sequence FROM route_state
                 WHERE route_id = ?1 AND origin_id = ?2",
                params![route.route_id.to_string(), route.origin_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|error| error.to_string())?;

        let update = match current {
            Some((service_name, public_key, signature_algorithm, sequence)) => {
                if service_name != route.service_name {
                    return Err("route ID cannot be reused for a different service".into());
                }
                if public_key != route.origin_public_key
                    || signature_algorithm != route.origin_signature_algorithm
                {
                    return Err("route origin signing key or algorithm cannot change".into());
                }
                if route.sequence <= sequence as u64 {
                    return Err("stale route announcement sequence".into());
                }
                RouteUpdate::Updated
            }
            None => RouteUpdate::Inserted,
        };
        let payload = serde_json::to_string(signed).map_err(|error| error.to_string())?;
        transaction
            .execute(
                "INSERT INTO route_state
                 (route_id, origin_id, service_name, origin_public_key, origin_signature_algorithm, sequence, expires_at, withdrawn, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)
                 ON CONFLICT(route_id, origin_id) DO UPDATE SET
                    service_name = excluded.service_name,
                    sequence = excluded.sequence,
                    expires_at = excluded.expires_at,
                    withdrawn = 0,
                    payload = excluded.payload",
                params![
                    route.route_id.to_string(),
                    route.origin_id,
                    route.service_name,
                    route.origin_public_key,
                    route.origin_signature_algorithm,
                    route.sequence as i64,
                    route.expires_at,
                    payload
                ],
            )
            .map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(update)
    }

    pub fn apply_withdrawal(
        &self,
        signed: &SignedRouteWithdrawal,
        now: i64,
    ) -> Result<RouteUpdate, String> {
        signed.validate_at(now)?;
        let withdrawal = &signed.withdrawal;
        if withdrawal.sequence > i64::MAX as u64 {
            return Err("withdrawal sequence exceeds the supported storage range".into());
        }
        let mut db = self
            .db
            .lock()
            .map_err(|_| "route database lock poisoned".to_string())?;
        let transaction = db.transaction().map_err(|error| error.to_string())?;
        let current: Option<(String, String, String, i64)> = transaction
            .query_row(
                "SELECT service_name, origin_public_key, origin_signature_algorithm, sequence FROM route_state
                 WHERE route_id = ?1 AND origin_id = ?2",
                params![withdrawal.route_id.to_string(), withdrawal.origin_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let (service_name, public_key, signature_algorithm, sequence) =
            current.ok_or_else(|| "cannot withdraw an unknown route".to_string())?;
        if service_name != withdrawal.service_name {
            return Err("withdrawal service name does not match route".into());
        }
        if public_key != withdrawal.origin_public_key
            || signature_algorithm != withdrawal.origin_signature_algorithm
        {
            return Err("withdrawal signing key or algorithm does not own this route".into());
        }
        if withdrawal.sequence <= sequence as u64 {
            return Err("stale route withdrawal sequence".into());
        }
        transaction
            .execute(
                "UPDATE route_state SET sequence = ?3, withdrawn = 1, payload = NULL
                 WHERE route_id = ?1 AND origin_id = ?2",
                params![
                    withdrawal.route_id.to_string(),
                    withdrawal.origin_id,
                    withdrawal.sequence as i64
                ],
            )
            .map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(RouteUpdate::Withdrawn)
    }

    pub fn candidates(
        &self,
        service_name: &str,
        now: i64,
    ) -> Result<Vec<SignedRouteAnnouncement>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "route database lock poisoned".to_string())?;
        let mut statement = db
            .prepare(
                "SELECT payload FROM route_state
                 WHERE service_name = ?1 AND withdrawn = 0 AND expires_at > ?2
                 ORDER BY origin_id, route_id",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![service_name, now], |row| row.get::<_, String>(0))
            .map_err(|error| error.to_string())?;
        rows.map(|row| {
            let payload = row.map_err(|error| error.to_string())?;
            let signed: SignedRouteAnnouncement =
                serde_json::from_str(&payload).map_err(|error| error.to_string())?;
            signed.validate_at(now)?;
            Ok(signed)
        })
        .collect()
    }

    pub fn retained_route_count(&self) -> Result<usize, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "route database lock poisoned".to_string())?;
        let count: i64 = db
            .query_row("SELECT COUNT(*) FROM route_state", [], |row| row.get(0))
            .map_err(|error| error.to_string())?;
        Ok(count as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_core::peer_crypto::{PeerCryptoRegistry, PeerSigningKey};
    use ai_core::routing::{
        RouteAnnouncement, RouteWithdrawal, SignedRouteAnnouncement, SignedRouteWithdrawal,
    };
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    fn announcement(
        key: &SigningKey,
        route_id: u128,
        sequence: u64,
        now: i64,
    ) -> SignedRouteAnnouncement {
        let route = RouteAnnouncement {
            route_id: Uuid::from_u128(route_id),
            service_name: "weather.lookup".into(),
            endpoint: "https://node.example.test/mcp".into(),
            capabilities: vec!["weather".into()],
            constraints: json!({"region":"global"}),
            origin_id: "node-a".into(),
            origin_signature_algorithm: "ed25519".into(),
            origin_public_key: hex::encode(key.verifying_key().to_bytes()),
            sequence,
            issued_at: now,
            expires_at: now + 3600,
        };
        SignedRouteAnnouncement::sign(route, key).unwrap()
    }

    fn withdrawal(
        key: &SigningKey,
        route_id: u128,
        sequence: u64,
        now: i64,
    ) -> SignedRouteWithdrawal {
        let value = RouteWithdrawal {
            route_id: Uuid::from_u128(route_id),
            service_name: "weather.lookup".into(),
            origin_id: "node-a".into(),
            origin_signature_algorithm: "ed25519".into(),
            origin_public_key: hex::encode(key.verifying_key().to_bytes()),
            sequence,
            withdrawn_at: now,
        };
        SignedRouteWithdrawal::sign(value, key).unwrap()
    }


    #[test]
    fn ml_dsa_route_signature_algorithm_persists_across_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pq-routes.sqlite3");
        let now = 1_800_000_000;
        let registry = PeerCryptoRegistry::with_builtin_providers();
        let signer =
            PeerSigningKey::from_secret(&registry, "ml-dsa-65", vec![0x71; 32]).unwrap();
        let route = RouteAnnouncement {
            route_id: Uuid::from_u128(71),
            service_name: "pq.weather".into(),
            endpoint: "https://pq-node.example.test/mcp".into(),
            capabilities: vec!["weather".into()],
            constraints: json!({}),
            origin_id: "pq-node".into(),
            origin_signature_algorithm: "ml-dsa-65".into(),
            origin_public_key: signer.public_key_hex().unwrap(),
            sequence: 1,
            issued_at: now,
            expires_at: now + 3600,
        };
        let signed = SignedRouteAnnouncement::sign_with(route, &signer).unwrap();

        {
            let store = RouteStore::open(&path).unwrap();
            assert_eq!(
                store.apply_announcement(&signed, now).unwrap(),
                RouteUpdate::Inserted
            );
        }

        let reopened = RouteStore::open(&path).unwrap();
        let candidates = reopened.candidates("pq.weather", now).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].announcement.origin_signature_algorithm,
            "ml-dsa-65"
        );
        assert!(candidates[0].verify().is_ok());
    }

    #[test]
    fn route_store_adds_algorithm_column_to_legacy_schema() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("legacy-routes.sqlite3");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE route_state (
                route_id TEXT NOT NULL,
                origin_id TEXT NOT NULL,
                service_name TEXT NOT NULL,
                origin_public_key TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                withdrawn INTEGER NOT NULL DEFAULT 0,
                payload TEXT,
                PRIMARY KEY (route_id, origin_id)
            );",
        )
        .unwrap();
        drop(db);

        let store = RouteStore::open(&path).unwrap();
        assert_eq!(store.retained_route_count().unwrap(), 0);
    }

    #[test]
    fn announcements_persist_and_sequence_rules_survive_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("routes.sqlite3");
        let now = 1_800_000_000;
        let key = SigningKey::from_bytes(&[131u8; 32]);
        {
            let store = RouteStore::open(&path).unwrap();
            assert_eq!(
                store
                    .apply_announcement(&announcement(&key, 1, 1, now), now)
                    .unwrap(),
                RouteUpdate::Inserted
            );
            assert_eq!(store.candidates("weather.lookup", now).unwrap().len(), 1);
            assert_eq!(
                store
                    .apply_announcement(&announcement(&key, 1, 2, now), now)
                    .unwrap(),
                RouteUpdate::Updated
            );
        }
        let reopened = RouteStore::open(&path).unwrap();
        assert_eq!(
            reopened.candidates("weather.lookup", now).unwrap()[0]
                .announcement
                .sequence,
            2
        );
        assert!(
            reopened
                .apply_announcement(&announcement(&key, 1, 1, now), now)
                .is_err()
        );
    }

    #[test]
    fn withdrawal_tombstones_survive_restart_and_block_resurrection() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("routes.sqlite3");
        let now = 1_800_000_000;
        let key = SigningKey::from_bytes(&[132u8; 32]);
        {
            let store = RouteStore::open(&path).unwrap();
            store
                .apply_announcement(&announcement(&key, 2, 1, now), now)
                .unwrap();
            assert_eq!(
                store
                    .apply_withdrawal(&withdrawal(&key, 2, 2, now), now)
                    .unwrap(),
                RouteUpdate::Withdrawn
            );
            assert!(store.candidates("weather.lookup", now).unwrap().is_empty());
        }
        let reopened = RouteStore::open(&path).unwrap();
        assert_eq!(reopened.retained_route_count().unwrap(), 1);
        assert!(
            reopened
                .apply_announcement(&announcement(&key, 2, 1, now), now)
                .is_err()
        );
        assert!(
            reopened
                .candidates("weather.lookup", now)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn route_store_keeps_multiple_candidates_for_a_service() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("routes.sqlite3");
        let now = 1_800_000_000;
        let first = SigningKey::from_bytes(&[133u8; 32]);
        let second = SigningKey::from_bytes(&[134u8; 32]);
        let store = RouteStore::open(&path).unwrap();
        store
            .apply_announcement(&announcement(&first, 3, 1, now), now)
            .unwrap();
        let mut second_route = announcement(&second, 4, 1, now);
        second_route.announcement.origin_id = "node-b".into();
        // Re-sign after changing the signed origin identity.
        second_route = SignedRouteAnnouncement::sign(second_route.announcement, &second).unwrap();
        store.apply_announcement(&second_route, now).unwrap();
        assert_eq!(store.candidates("weather.lookup", now).unwrap().len(), 2);
    }
}
