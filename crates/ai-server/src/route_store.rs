use ai_core::{
    forwarding::SignedRouteEnvelope,
    peer::{PeerRecord, PeerStatus},
    peer_crypto::PeerCryptoRegistry,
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
                 learned_from TEXT NOT NULL DEFAULT '',
                 withdrawal_payload TEXT,
                 PRIMARY KEY (route_id, origin_id)
             );
             CREATE INDEX IF NOT EXISTS route_state_service_active
                 ON route_state(service_name, withdrawn, expires_at);
",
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
        let columns = {
            let mut statement = db.prepare("PRAGMA table_info(route_state)")?;
            let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        if !columns.iter().any(|column| column == "learned_from") {
            db.execute(
                "ALTER TABLE route_state ADD COLUMN learned_from TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        if !columns.iter().any(|column| column == "withdrawal_payload") {
            db.execute(
                "ALTER TABLE route_state ADD COLUMN withdrawal_payload TEXT",
                [],
            )?;
        }
        db.execute(
            "UPDATE route_state SET learned_from = origin_id WHERE learned_from = ''",
            [],
        )?;
        db.execute(
            "CREATE INDEX IF NOT EXISTS route_state_learned_from_active
             ON route_state(learned_from, withdrawn, expires_at)",
            [],
        )?;
        Ok(Self { db: Mutex::new(db) })
    }

    /// Compatibility path for locally originated announcements and existing tests.
    /// Network imports must use apply_envelope so advertiser identity and quotas
    /// are checked against the authenticated peer record.
    pub fn apply_announcement(
        &self,
        signed: &SignedRouteAnnouncement,
        now: i64,
    ) -> Result<RouteUpdate, String> {
        let envelope = SignedRouteEnvelope::from_origin(signed.clone())?;
        let origin_id = signed.announcement.origin_id.clone();
        self.apply_envelope_inner(&envelope, &origin_id, usize::MAX, usize::MAX, now)
    }

    /// Apply a route envelope received on an authenticated peer channel.
    /// The envelope's immediate advertiser must exactly match the approved
    /// peer's configured identity, and import quotas are enforced transactionally.
    pub fn apply_envelope(
        &self,
        envelope: &SignedRouteEnvelope,
        peer: &PeerRecord,
        receiver_id: &str,
        registry: &PeerCryptoRegistry,
        now: i64,
    ) -> Result<RouteUpdate, String> {
        peer.validate()?;
        if peer.status != PeerStatus::Approved || !peer.permissions.import_routes {
            return Err("peer is not approved to import routes".into());
        }
        envelope.validate_for(receiver_id, now)?;
        let (advertiser_id, advertiser_algorithm, advertiser_key) = envelope.immediate_advertiser();
        if advertiser_id != peer.peer_id
            || advertiser_algorithm != peer.signature_algorithm
            || advertiser_key != peer.public_key
        {
            return Err("route immediate advertiser does not match the authenticated peer".into());
        }
        registry.provider(
            &envelope
                .announcement
                .announcement
                .origin_signature_algorithm,
        )?;
        for hop in &envelope.hops {
            registry.provider(&hop.signature_algorithm)?;
        }
        self.apply_envelope_inner(
            envelope,
            &peer.peer_id,
            peer.max_imported_routes as usize,
            MAX_ACTIVE_IMPORTED_ROUTES,
            now,
        )
    }

    fn apply_envelope_inner(
        &self,
        envelope: &SignedRouteEnvelope,
        learned_from: &str,
        per_peer_limit: usize,
        global_limit: usize,
        now: i64,
    ) -> Result<RouteUpdate, String> {
        envelope.announcement.validate_at(now)?;
        envelope.verify()?;
        let route = &envelope.announcement.announcement;
        if route.sequence > i64::MAX as u64 {
            return Err("route sequence exceeds the supported storage range".into());
        }
        let mut db = self
            .db
            .lock()
            .map_err(|_| "route database lock poisoned".to_string())?;
        let transaction = db.transaction().map_err(|error| error.to_string())?;
        let current: Option<(String, String, String, i64, String)> = transaction
            .query_row(
                "SELECT service_name, origin_public_key, origin_signature_algorithm, sequence, learned_from
                 FROM route_state WHERE route_id = ?1 AND origin_id = ?2",
                params![route.route_id.to_string(), route.origin_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            )
            .optional()
            .map_err(|error| error.to_string())?;

        let update = match current {
            Some((
                service_name,
                public_key,
                signature_algorithm,
                sequence,
                existing_advertiser,
            )) => {
                if service_name != route.service_name {
                    return Err("route ID cannot be reused for a different service".into());
                }
                if public_key != route.origin_public_key
                    || signature_algorithm != route.origin_signature_algorithm
                {
                    return Err("route origin signing key or algorithm cannot change".into());
                }
                if existing_advertiser != learned_from {
                    return Err(
                        "route is already retained through a different immediate advertiser".into(),
                    );
                }
                if route.sequence <= sequence as u64 {
                    return Err("stale route announcement sequence".into());
                }
                RouteUpdate::Updated
            }
            None => {
                let peer_count: i64 = transaction
                    .query_row(
                        "SELECT COUNT(*) FROM route_state
                         WHERE learned_from = ?1 AND withdrawn = 0 AND expires_at > ?2",
                        params![learned_from, now],
                        |row| row.get(0),
                    )
                    .map_err(|error| error.to_string())?;
                if peer_count as usize >= per_peer_limit {
                    return Err("per-peer imported route quota reached".into());
                }
                let global_count: i64 = transaction
                    .query_row(
                        "SELECT COUNT(*) FROM route_state
                         WHERE withdrawn = 0 AND expires_at > ?1",
                        [now],
                        |row| row.get(0),
                    )
                    .map_err(|error| error.to_string())?;
                if global_count as usize >= global_limit {
                    return Err("global imported route limit reached".into());
                }
                RouteUpdate::Inserted
            }
        };

        let payload = serde_json::to_string(envelope).map_err(|error| error.to_string())?;
        transaction
            .execute(
                "INSERT INTO route_state
                 (route_id, origin_id, service_name, origin_public_key, origin_signature_algorithm,
                  sequence, expires_at, withdrawn, payload, learned_from, withdrawal_payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, NULL)
                 ON CONFLICT(route_id, origin_id) DO UPDATE SET
                    service_name = excluded.service_name,
                    sequence = excluded.sequence,
                    expires_at = excluded.expires_at,
                    withdrawn = 0,
                    payload = excluded.payload,
                    withdrawal_payload = NULL",
                params![
                    route.route_id.to_string(),
                    route.origin_id,
                    route.service_name,
                    route.origin_public_key,
                    route.origin_signature_algorithm,
                    route.sequence as i64,
                    route.expires_at,
                    payload,
                    learned_from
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
                "UPDATE route_state SET sequence = ?3, withdrawn = 1, payload = NULL, withdrawal_payload = ?4
                 WHERE route_id = ?1 AND origin_id = ?2",
                params![
                    withdrawal.route_id.to_string(),
                    withdrawal.origin_id,
                    withdrawal.sequence as i64,
                    serde_json::to_string(signed).map_err(|error| error.to_string())?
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
        Ok(self
            .candidate_envelopes(service_name, now)?
            .into_iter()
            .map(|envelope| envelope.announcement)
            .collect())
    }

    pub fn candidate_envelopes(
        &self,
        service_name: &str,
        now: i64,
    ) -> Result<Vec<SignedRouteEnvelope>, String> {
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
            decode_envelope(&payload, now)
        })
        .collect()
    }

    pub fn all_candidate_envelopes(
        &self,
        now: i64,
        limit: usize,
    ) -> Result<Vec<SignedRouteEnvelope>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "route database lock poisoned".to_string())?;
        let mut statement = db
            .prepare(
                "SELECT payload FROM route_state
                 WHERE withdrawn = 0 AND expires_at > ?1
                 ORDER BY service_name, origin_id, route_id LIMIT ?2",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![now, limit as i64], |row| row.get::<_, String>(0))
            .map_err(|error| error.to_string())?;
        rows.map(|row| {
            let payload = row.map_err(|error| error.to_string())?;
            decode_envelope(&payload, now)
        })
        .collect()
    }

    pub fn all_candidate_envelopes_for_peer(
        &self,
        now: i64,
        limit: usize,
        exclude_peer_id: &str,
        offset: usize,
    ) -> Result<Vec<SignedRouteEnvelope>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "route database lock poisoned".to_string())?;
        let mut statement = db
            .prepare(
                "SELECT payload FROM route_state
                 WHERE withdrawn = 0 AND expires_at > ?1 AND learned_from != ?2
                 ORDER BY service_name, origin_id, route_id LIMIT ?3 OFFSET ?4",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(
                params![now, exclude_peer_id, limit as i64, offset as i64],
                |row| row.get::<_, String>(0),
            )
            .map_err(|error| error.to_string())?;
        rows.map(|row| {
            let payload = row.map_err(|error| error.to_string())?;
            decode_envelope(&payload, now)
        })
        .collect()
    }

    pub fn local_withdrawals(
        &self,
        local_peer_id: &str,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<SignedRouteWithdrawal>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "route database lock poisoned".to_string())?;
        let mut statement = db
            .prepare(
                "SELECT withdrawal_payload FROM route_state
                 WHERE withdrawn = 1 AND origin_id = ?1 AND withdrawal_payload IS NOT NULL
                 ORDER BY route_id LIMIT ?2 OFFSET ?3",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![local_peer_id, limit as i64, offset as i64], |row| {
                row.get::<_, String>(0)
            })
            .map_err(|error| error.to_string())?;
        rows.map(|row| {
            let payload = row.map_err(|error| error.to_string())?;
            serde_json::from_str(&payload).map_err(|error| error.to_string())
        })
        .collect()
    }

    /// Invalidate all routes learned directly through a suspended or revoked
    /// peer. Sequence tombstones remain so stale announcements cannot revive them.
    pub fn invalidate_peer_routes(&self, peer_id: &str) -> Result<usize, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "route database lock poisoned".to_string())?;
        db.execute(
            "UPDATE route_state SET withdrawn = 1, payload = NULL
             WHERE learned_from = ?1 AND withdrawn = 0",
            [peer_id],
        )
        .map_err(|error| error.to_string())
    }

    /// Accept a withdrawal only from its origin peer in this first exchange
    /// slice. Forwarded withdrawal envelopes are a subsequent protocol step.
    pub fn apply_withdrawal_from(
        &self,
        signed: &SignedRouteWithdrawal,
        peer: &PeerRecord,
        now: i64,
    ) -> Result<RouteUpdate, String> {
        if peer.status != PeerStatus::Approved || !peer.permissions.import_routes {
            return Err("peer is not approved to import route withdrawals".into());
        }
        if signed.withdrawal.origin_id != peer.peer_id
            || signed.withdrawal.origin_public_key != peer.public_key
            || signed.withdrawal.origin_signature_algorithm != peer.signature_algorithm
        {
            return Err(
                "only the configured route origin may withdraw it in this protocol version".into(),
            );
        }
        let db = self
            .db
            .lock()
            .map_err(|_| "route database lock poisoned".to_string())?;
        let learned_from: Option<String> = db
            .query_row(
                "SELECT learned_from FROM route_state WHERE route_id = ?1 AND origin_id = ?2",
                params![
                    signed.withdrawal.route_id.to_string(),
                    signed.withdrawal.origin_id
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        if learned_from.as_deref() != Some(peer.peer_id.as_str()) {
            return Err(
                "withdrawal was not received from the peer that advertised this route".into(),
            );
        }
        drop(db);
        self.apply_withdrawal(signed, now)
    }

    pub fn candidate_for_origin(
        &self,
        route_id: uuid::Uuid,
        origin_id: &str,
        now: i64,
    ) -> Result<Option<SignedRouteAnnouncement>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "route database lock poisoned".to_string())?;
        let payload: Option<String> = db
            .query_row(
                "SELECT payload FROM route_state
                 WHERE route_id = ?1 AND origin_id = ?2
                   AND withdrawn = 0 AND expires_at > ?3",
                params![route_id.to_string(), origin_id, now],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        payload
            .map(|raw| decode_envelope(&raw, now).map(|envelope| envelope.announcement))
            .transpose()
    }

    pub fn latest_sequence(
        &self,
        route_id: uuid::Uuid,
        origin_id: &str,
    ) -> Result<Option<u64>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "route database lock poisoned".to_string())?;
        let sequence: Option<i64> = db
            .query_row(
                "SELECT sequence FROM route_state WHERE route_id = ?1 AND origin_id = ?2",
                params![route_id.to_string(), origin_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        sequence
            .map(|value| {
                u64::try_from(value).map_err(|_| "stored route sequence is negative".to_string())
            })
            .transpose()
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

const MAX_ACTIVE_IMPORTED_ROUTES: usize = 10_000;

fn decode_envelope(payload: &str, now: i64) -> Result<SignedRouteEnvelope, String> {
    if let Ok(envelope) = serde_json::from_str::<SignedRouteEnvelope>(payload) {
        envelope.announcement.validate_at(now)?;
        envelope.verify()?;
        return Ok(envelope);
    }
    let announcement: SignedRouteAnnouncement =
        serde_json::from_str(payload).map_err(|error| error.to_string())?;
    SignedRouteEnvelope::from_origin(announcement)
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
        let signer = PeerSigningKey::from_secret(&registry, "ml-dsa-65", vec![0x71; 32]).unwrap();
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
    fn approved_peer(key: &SigningKey, peer_id: &str, max_imported_routes: u32) -> PeerRecord {
        PeerRecord {
            peer_id: peer_id.into(),
            signature_algorithm: "ed25519".into(),
            public_key: hex::encode(key.verifying_key().to_bytes()),
            endpoint: format!("https://{peer_id}.example.test"),
            status: PeerStatus::Approved,
            permissions: ai_core::peer::PeerPermissions::default(),
            max_imported_routes,
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn authenticated_import_checks_advertiser_and_per_peer_quota() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("federated-routes.sqlite3");
        let now = 1_800_000_000;
        let origin_key = SigningKey::from_bytes(&[171u8; 32]);
        let other_key = SigningKey::from_bytes(&[172u8; 32]);
        let peer = approved_peer(&origin_key, "node-a", 1);
        let registry = PeerCryptoRegistry::with_builtin_providers();
        let store = RouteStore::open(&path).unwrap();

        let first =
            SignedRouteEnvelope::from_origin(announcement(&origin_key, 101, 1, now)).unwrap();
        assert_eq!(
            store
                .apply_envelope(&first, &peer, "node-b", &registry, now)
                .unwrap(),
            RouteUpdate::Inserted
        );

        let refreshed =
            SignedRouteEnvelope::from_origin(announcement(&origin_key, 101, 2, now)).unwrap();
        assert_eq!(
            store
                .apply_envelope(&refreshed, &peer, "node-b", &registry, now)
                .unwrap(),
            RouteUpdate::Updated
        );

        let second =
            SignedRouteEnvelope::from_origin(announcement(&origin_key, 102, 1, now)).unwrap();
        assert!(
            store
                .apply_envelope(&second, &peer, "node-b", &registry, now)
                .unwrap_err()
                .contains("quota")
        );

        let forwarded_by_other = first.append_hop("node-c", &other_key).unwrap();
        assert!(
            store
                .apply_envelope(&forwarded_by_other, &peer, "node-b", &registry, now)
                .unwrap_err()
                .contains("immediate advertiser")
        );
    }

    #[test]
    fn imported_routes_are_invalidated_when_the_advertising_peer_is_removed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("federated-routes.sqlite3");
        let now = 1_800_000_000;
        let origin_key = SigningKey::from_bytes(&[173u8; 32]);
        let peer = approved_peer(&origin_key, "node-a", 10);
        let registry = PeerCryptoRegistry::with_builtin_providers();
        let store = RouteStore::open(&path).unwrap();
        let envelope =
            SignedRouteEnvelope::from_origin(announcement(&origin_key, 103, 1, now)).unwrap();

        store
            .apply_envelope(&envelope, &peer, "node-b", &registry, now)
            .unwrap();
        assert_eq!(store.candidates("weather.lookup", now).unwrap().len(), 1);
        assert_eq!(store.invalidate_peer_routes("node-a").unwrap(), 1);
        assert!(store.candidates("weather.lookup", now).unwrap().is_empty());
        assert_eq!(store.retained_route_count().unwrap(), 1);
    }
}
