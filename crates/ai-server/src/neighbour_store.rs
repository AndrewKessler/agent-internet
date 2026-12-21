//! Persistent local neighbour selection and liveness state.
//!
//! Only locally configured, operator-approved peers are eligible. Remote
//! membership claims are never used to populate this table.

use ai_core::peer::{PeerRecord, PeerStatus};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::{collections::HashSet, path::Path, sync::Mutex};

pub const MAX_ACTIVE_NEIGHBOURS: usize = 8;
pub const PEER_FAILURE_THRESHOLD: u32 = 3;
pub const BASE_RETRY_BACKOFF_SECS: i64 = 5;
pub const MAX_RETRY_BACKOFF_SECS: i64 = 300;

#[derive(Debug, Clone, Serialize)]
pub struct NeighbourRecord {
    pub peer_id: String,
    pub active: bool,
    pub last_success_at: Option<i64>,
    pub last_failure_at: Option<i64>,
    pub consecutive_failures: u32,
    pub next_attempt_at: i64,
    pub last_error: Option<String>,
}

pub struct NeighbourStore {
    db: Mutex<Connection>,
}

impl NeighbourStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS peer_neighbours (
                 peer_id TEXT PRIMARY KEY NOT NULL,
                 active INTEGER NOT NULL DEFAULT 0,
                 last_success_at INTEGER,
                 last_failure_at INTEGER,
                 consecutive_failures INTEGER NOT NULL DEFAULT 0,
                 next_attempt_at INTEGER NOT NULL DEFAULT 0,
                 last_error TEXT
             );
             CREATE INDEX IF NOT EXISTS peer_neighbours_active
                 ON peer_neighbours(active, next_attempt_at);",
        )?;
        Ok(Self { db: Mutex::new(db) })
    }

    pub fn list(&self) -> Result<Vec<NeighbourRecord>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "neighbour database lock poisoned".to_string())?;
        let mut statement = db
            .prepare(
                "SELECT peer_id, active, last_success_at, last_failure_at,
                        consecutive_failures, next_attempt_at, last_error
                 FROM peer_neighbours ORDER BY peer_id",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], row_to_neighbour)
            .map_err(|error| error.to_string())?;
        rows.map(|row| row.map_err(|error| error.to_string()))
            .collect()
    }

    pub fn deactivate(&self, peer_id: &str) -> Result<(), String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "neighbour database lock poisoned".to_string())?;
        db.execute(
            "INSERT INTO peer_neighbours (peer_id, active, next_attempt_at)
             VALUES (?1, 0, 0)
             ON CONFLICT(peer_id) DO UPDATE SET active = 0, next_attempt_at = 0",
            [peer_id],
        )
        .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Clear retry backoff for an operator-requested recovery attempt.
    /// This never activates a neighbour or performs network I/O; the normal
    /// sync loop may select the peer on its next refresh if it remains eligible.
    pub fn request_retry(&self, peer_id: &str, now: i64) -> Result<NeighbourRecord, String> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| "neighbour database lock poisoned".to_string())?;
        let transaction = db.transaction().map_err(|error| error.to_string())?;
        let active: bool = transaction
            .query_row(
                "SELECT active FROM peer_neighbours WHERE peer_id = ?1",
                [peer_id],
                |row| row.get::<_, i64>(0).map(|value| value != 0),
            )
            .optional()
            .map_err(|error| error.to_string())?
            .unwrap_or(false);
        if active {
            return Err("peer is already an active neighbour".into());
        }
        transaction
            .execute(
                "INSERT INTO peer_neighbours
                 (peer_id, active, consecutive_failures, next_attempt_at)
                 VALUES (?1, 0, 0, ?2)
                 ON CONFLICT(peer_id) DO UPDATE SET
                    consecutive_failures = 0,
                    next_attempt_at = ?2",
                params![peer_id, now],
            )
            .map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())?;
        drop(db);
        self.get(peer_id)?
            .ok_or_else(|| "neighbour record disappeared after retry request".into())
    }

    pub fn record_success(&self, peer_id: &str, now: i64) -> Result<bool, String> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| "neighbour database lock poisoned".to_string())?;
        let transaction = db.transaction().map_err(|error| error.to_string())?;
        // Contact success is health information, not an authorization or
        // neighbour-selection decision. Preserve the current selection state;
        // refresh() alone activates peers that are still approved and
        // permissioned. This also prevents a late response from reactivating a
        // peer that an operator has just suspended or revoked.
        let active: bool = transaction
            .query_row(
                "SELECT active FROM peer_neighbours WHERE peer_id = ?1",
                [peer_id],
                |row| row.get::<_, i64>(0).map(|value| value != 0),
            )
            .optional()
            .map_err(|error| error.to_string())?
            .unwrap_or(false);
        transaction
            .execute(
                "INSERT INTO peer_neighbours
                 (peer_id, active, last_success_at, consecutive_failures, next_attempt_at, last_error)
                 VALUES (?1, ?2, ?3, 0, ?3, NULL)
                 ON CONFLICT(peer_id) DO UPDATE SET
                    last_success_at = ?3,
                    consecutive_failures = 0,
                    next_attempt_at = ?3,
                    last_error = NULL",
                params![peer_id, if active { 1_i64 } else { 0_i64 }, now],
            )
            .map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(active)
    }

    pub fn record_failure(
        &self,
        peer_id: &str,
        now: i64,
        reason: &str,
    ) -> Result<NeighbourRecord, String> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| "neighbour database lock poisoned".to_string())?;
        let transaction = db.transaction().map_err(|error| error.to_string())?;
        let current: Option<(i64, i64)> = transaction
            .query_row(
                "SELECT active, consecutive_failures FROM peer_neighbours WHERE peer_id = ?1",
                [peer_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let (was_active, previous_failures) = current.unwrap_or((0, 0));
        let failures = (previous_failures as u32).saturating_add(1);
        let active = was_active != 0 && failures < PEER_FAILURE_THRESHOLD;
        let backoff = if active { 0 } else { retry_backoff(failures) };
        let next_attempt = now.saturating_add(backoff);
        let error_text: String = reason.chars().take(256).collect();
        transaction
            .execute(
                "INSERT INTO peer_neighbours
                 (peer_id, active, last_failure_at, consecutive_failures, next_attempt_at, last_error)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(peer_id) DO UPDATE SET
                    active = ?2,
                    last_failure_at = ?3,
                    consecutive_failures = ?4,
                    next_attempt_at = ?5,
                    last_error = ?6",
                params![
                    peer_id,
                    if active { 1_i64 } else { 0_i64 },
                    now,
                    failures,
                    next_attempt,
                    error_text
                ],
            )
            .map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())?;
        drop(db);
        self.get(peer_id)?
            .ok_or_else(|| "neighbour record disappeared after failure update".into())
    }

    pub fn refresh(
        &self,
        peers: &[PeerRecord],
        local_peer_id: &str,
        now: i64,
    ) -> Result<Vec<String>, String> {
        let eligible: HashSet<String> = peers
            .iter()
            .filter(|peer| {
                peer.status == PeerStatus::Approved
                    && peer.peer_id != local_peer_id
                    && (peer.permissions.import_routes
                        || peer.permissions.export_routes
                        || peer.permissions.membership_gossip
                        || peer.permissions.import_agent_descriptors
                        || peer.permissions.export_agent_descriptors)
            })
            .map(|peer| peer.peer_id.clone())
            .collect();

        let current = self.list()?;
        for neighbour in &current {
            if neighbour.active && !eligible.contains(&neighbour.peer_id) {
                self.deactivate(&neighbour.peer_id)?;
            }
        }

        let mut active: HashSet<String> = self
            .list()?
            .into_iter()
            .filter(|neighbour| neighbour.active && eligible.contains(&neighbour.peer_id))
            .map(|neighbour| neighbour.peer_id)
            .collect();

        if active.len() < MAX_ACTIVE_NEIGHBOURS {
            let mut candidates = Vec::new();
            for peer in peers {
                if !eligible.contains(&peer.peer_id) || active.contains(&peer.peer_id) {
                    continue;
                }
                if self
                    .get(&peer.peer_id)?
                    .is_none_or(|record| record.next_attempt_at <= now)
                {
                    candidates.push(peer);
                }
            }
            candidates.sort_by_key(|peer| selection_score(local_peer_id, &peer.peer_id));

            for peer in candidates {
                if active.len() >= MAX_ACTIVE_NEIGHBOURS {
                    break;
                }
                if self.activate(&peer.peer_id, now)? {
                    active.insert(peer.peer_id.clone());
                }
            }
        }

        let mut active: Vec<_> = active.into_iter().collect();
        active.sort();
        Ok(active)
    }

    pub fn get(&self, peer_id: &str) -> Result<Option<NeighbourRecord>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "neighbour database lock poisoned".to_string())?;
        db.query_row(
            "SELECT peer_id, active, last_success_at, last_failure_at,
                    consecutive_failures, next_attempt_at, last_error
             FROM peer_neighbours WHERE peer_id = ?1",
            [peer_id],
            row_to_neighbour,
        )
        .optional()
        .map_err(|error| error.to_string())
    }

    fn activate(&self, peer_id: &str, now: i64) -> Result<bool, String> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| "neighbour database lock poisoned".to_string())?;
        let transaction = db.transaction().map_err(|error| error.to_string())?;
        let active_count: i64 = transaction
            .query_row(
                "SELECT COUNT(*) FROM peer_neighbours WHERE active = 1",
                [],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;
        if active_count as usize >= MAX_ACTIVE_NEIGHBOURS {
            transaction.commit().map_err(|error| error.to_string())?;
            return Ok(false);
        }
        transaction
            .execute(
                "INSERT INTO peer_neighbours (peer_id, active, next_attempt_at)
                 VALUES (?1, 1, ?2)
                 ON CONFLICT(peer_id) DO UPDATE SET active = 1",
                params![peer_id, now],
            )
            .map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(true)
    }
}

fn row_to_neighbour(row: &rusqlite::Row<'_>) -> rusqlite::Result<NeighbourRecord> {
    Ok(NeighbourRecord {
        peer_id: row.get(0)?,
        active: row.get::<_, i64>(1)? != 0,
        last_success_at: row.get(2)?,
        last_failure_at: row.get(3)?,
        consecutive_failures: row.get::<_, i64>(4)? as u32,
        next_attempt_at: row.get(5)?,
        last_error: row.get(6)?,
    })
}

fn retry_backoff(failures: u32) -> i64 {
    if failures < PEER_FAILURE_THRESHOLD {
        return 0;
    }
    let exponent = failures.saturating_sub(PEER_FAILURE_THRESHOLD).min(10);
    (BASE_RETRY_BACKOFF_SECS * (1_i64 << exponent)).min(MAX_RETRY_BACKOFF_SECS)
}

fn selection_score(local_peer_id: &str, peer_id: &str) -> u64 {
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in local_peer_id.bytes().chain([0xff]).chain(peer_id.bytes()) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_core::peer::PeerPermissions;
    use tempfile::tempdir;

    fn peer(peer_id: &str, status: PeerStatus) -> PeerRecord {
        PeerRecord {
            peer_id: peer_id.into(),
            signature_algorithm: "ed25519".into(),
            public_key: "11".repeat(32),
            endpoint: format!("https://{peer_id}.example.test"),
            status,
            permissions: PeerPermissions::default(),
            max_imported_routes: 10,
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn operator_retry_clears_backoff_without_activating_neighbour() {
        let directory = tempdir().unwrap();
        let store = NeighbourStore::open(&directory.path().join("retry.sqlite3")).unwrap();
        store.record_failure("node-b", 100, "timeout").unwrap();
        store.record_failure("node-b", 110, "timeout").unwrap();
        store.record_failure("node-b", 120, "timeout").unwrap();

        let retry = store.request_retry("node-b", 125).unwrap();
        assert!(!retry.active);
        assert_eq!(retry.consecutive_failures, 0);
        assert_eq!(retry.next_attempt_at, 125);
        assert_eq!(retry.last_error.as_deref(), Some("timeout"));
    }

    #[test]
    fn operator_retry_does_not_deactivate_an_active_neighbour() {
        let directory = tempdir().unwrap();
        let store = NeighbourStore::open(&directory.path().join("active-retry.sqlite3")).unwrap();
        let mut approved = peer("node-b", PeerStatus::Approved);
        approved.permissions.export_routes = true;
        store.refresh(&[approved], "node-a", 100).unwrap();
        assert!(store.get("node-b").unwrap().unwrap().active);
        assert!(
            store
                .request_retry("node-b", 101)
                .unwrap_err()
                .contains("already an active")
        );
        assert!(store.get("node-b").unwrap().unwrap().active);
    }

    #[test]
    fn selection_is_local_approved_and_bounded() {
        let directory = tempdir().unwrap();
        let store = NeighbourStore::open(&directory.path().join("neighbours.sqlite3")).unwrap();
        let mut peers: Vec<_> = (0..20)
            .map(|index| peer(&format!("node-{index:02}"), PeerStatus::Approved))
            .collect();
        peers.push(peer("pending-node", PeerStatus::Pending));
        peers.push(peer("local-node", PeerStatus::Approved));

        let first = store.refresh(&peers, "local-node", 100).unwrap();
        assert_eq!(first.len(), MAX_ACTIVE_NEIGHBOURS);
        assert!(
            !first
                .iter()
                .any(|id| id == "pending-node" || id == "local-node")
        );
        let second = store.refresh(&peers, "local-node", 101).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn membership_gossip_permission_alone_makes_peer_eligible() {
        let directory = tempdir().unwrap();
        let store =
            NeighbourStore::open(&directory.path().join("membership-only.sqlite3")).unwrap();
        let mut membership_peer = peer("membership-node", PeerStatus::Approved);
        membership_peer.permissions.import_routes = false;
        membership_peer.permissions.export_routes = false;
        membership_peer.permissions.membership_gossip = true;

        let active = store
            .refresh(&[membership_peer], "local-node", 100)
            .unwrap();
        assert_eq!(active, vec!["membership-node"]);
    }

    #[test]
    fn three_failures_deactivate_peer_and_apply_bounded_backoff() {
        let directory = tempdir().unwrap();
        let store = NeighbourStore::open(&directory.path().join("liveness.sqlite3")).unwrap();
        let peers = vec![peer("node-a", PeerStatus::Approved)];
        assert_eq!(
            store.refresh(&peers, "node-local", 100).unwrap(),
            vec!["node-a"]
        );
        store.record_failure("node-a", 101, "timeout").unwrap();
        assert!(store.get("node-a").unwrap().unwrap().active);
        store.record_failure("node-a", 102, "timeout").unwrap();
        assert!(store.get("node-a").unwrap().unwrap().active);
        let failed = store.record_failure("node-a", 103, "timeout").unwrap();
        assert!(!failed.active);
        assert_eq!(failed.next_attempt_at, 108);
        assert!(store.refresh(&peers, "node-local", 107).unwrap().is_empty());
        assert_eq!(
            store.refresh(&peers, "node-local", 108).unwrap(),
            vec!["node-a"]
        );
    }

    #[test]
    fn successful_contact_does_not_activate_an_unselected_peer() {
        let directory = tempdir().unwrap();
        let store = NeighbourStore::open(&directory.path().join("unselected.sqlite3")).unwrap();

        assert!(!store.record_success("unknown-node", 100).unwrap());
        let record = store.get("unknown-node").unwrap().unwrap();
        assert!(!record.active);
        assert_eq!(record.last_success_at, Some(100));
    }

    #[test]
    fn successful_contact_does_not_reactivate_a_suspended_peer() {
        let directory = tempdir().unwrap();
        let store = NeighbourStore::open(&directory.path().join("suspended.sqlite3")).unwrap();
        let approved = vec![peer("node-a", PeerStatus::Approved)];
        store.refresh(&approved, "node-local", 100).unwrap();
        store.deactivate("node-a").unwrap();

        assert!(!store.record_success("node-a", 101).unwrap());
        assert!(!store.get("node-a").unwrap().unwrap().active);

        let suspended = vec![peer("node-a", PeerStatus::Suspended)];
        assert!(
            store
                .refresh(&suspended, "node-local", 102)
                .unwrap()
                .is_empty()
        );
        assert!(!store.get("node-a").unwrap().unwrap().active);
    }

    #[test]
    fn liveness_and_retry_deadline_survive_reopening_the_database() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("persistent-liveness.sqlite3");
        let peers = vec![peer("node-a", PeerStatus::Approved)];
        {
            let store = NeighbourStore::open(&path).unwrap();
            store.refresh(&peers, "node-local", 100).unwrap();
            store.record_failure("node-a", 101, "timeout").unwrap();
            store.record_failure("node-a", 102, "timeout").unwrap();
            let failed = store.record_failure("node-a", 103, "timeout").unwrap();
            assert!(!failed.active);
            assert_eq!(failed.next_attempt_at, 108);
        }

        let reopened = NeighbourStore::open(&path).unwrap();
        let restored = reopened.get("node-a").unwrap().unwrap();
        assert_eq!(restored.consecutive_failures, 3);
        assert_eq!(restored.next_attempt_at, 108);
        assert!(
            reopened
                .refresh(&peers, "node-local", 107)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            reopened.refresh(&peers, "node-local", 108).unwrap(),
            vec!["node-a"]
        );
    }

    #[test]
    fn successful_contact_resets_failures_and_revocation_deactivates() {
        let directory = tempdir().unwrap();
        let store = NeighbourStore::open(&directory.path().join("recovery.sqlite3")).unwrap();
        let peers = vec![peer("node-a", PeerStatus::Approved)];
        store.refresh(&peers, "node-local", 100).unwrap();
        store.record_failure("node-a", 101, "timeout").unwrap();
        let recovered = store.record_success("node-a", 102).unwrap();
        assert!(recovered);
        let record = store.get("node-a").unwrap().unwrap();
        assert_eq!(record.consecutive_failures, 0);
        assert!(record.active);

        store.deactivate("node-a").unwrap();
        assert!(!store.get("node-a").unwrap().unwrap().active);
        let revoked = vec![peer("node-a", PeerStatus::Revoked)];
        assert!(
            store
                .refresh(&revoked, "node-local", 103)
                .unwrap()
                .is_empty()
        );
    }
}
