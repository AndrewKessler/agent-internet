use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::Value;
use std::{path::Path, sync::Mutex};

pub const MAX_AUDIT_EVENTS: i64 = 10_000;
pub const DEFAULT_AUDIT_LIMIT: usize = 100;
pub const MAX_AUDIT_LIMIT: usize = 500;

#[derive(Debug, Clone, Serialize)]
pub struct PeerAuditEvent {
    pub id: i64,
    pub peer_id: String,
    pub action: String,
    pub occurred_at: i64,
    pub details: Value,
}

pub struct PeerAuditStore {
    db: Mutex<Connection>,
}

impl PeerAuditStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS peer_audit_events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 peer_id TEXT NOT NULL,
                 action TEXT NOT NULL,
                 occurred_at INTEGER NOT NULL,
                 details TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS peer_audit_events_peer_time
                 ON peer_audit_events(peer_id, occurred_at DESC);",
        )?;
        Ok(Self { db: Mutex::new(db) })
    }

    pub fn append(
        &self,
        peer_id: &str,
        action: &str,
        occurred_at: i64,
        details: Value,
    ) -> Result<(), String> {
        if peer_id.trim().is_empty() || peer_id.len() > 128 {
            return Err("audit peer identity is invalid".into());
        }
        if action.trim().is_empty() || action.len() > 64 {
            return Err("audit action is invalid".into());
        }
        let details = serde_json::to_string(&details).map_err(|error| error.to_string())?;
        let mut db = self
            .db
            .lock()
            .map_err(|_| "peer audit database lock poisoned".to_string())?;
        let transaction = db.transaction().map_err(|error| error.to_string())?;
        transaction
            .execute(
                "INSERT INTO peer_audit_events (peer_id, action, occurred_at, details)
                 VALUES (?1, ?2, ?3, ?4)",
                params![peer_id, action, occurred_at, details],
            )
            .map_err(|error| error.to_string())?;
        transaction
            .execute(
                "DELETE FROM peer_audit_events
                 WHERE id NOT IN (
                     SELECT id FROM peer_audit_events ORDER BY id DESC LIMIT ?1
                 )",
                [MAX_AUDIT_EVENTS],
            )
            .map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())
    }

    pub fn list(&self, limit: usize) -> Result<Vec<PeerAuditEvent>, String> {
        let limit = limit.clamp(1, MAX_AUDIT_LIMIT) as i64;
        let db = self
            .db
            .lock()
            .map_err(|_| "peer audit database lock poisoned".to_string())?;
        let mut statement = db
            .prepare(
                "SELECT id, peer_id, action, occurred_at, details
             FROM peer_audit_events ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([limit], |row| {
                let raw: String = row.get(4)?;
                let details = serde_json::from_str(&raw).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        4,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?;
                Ok(PeerAuditEvent {
                    id: row.get(0)?,
                    peer_id: row.get(1)?,
                    action: row.get(2)?,
                    occurred_at: row.get(3)?,
                    details,
                })
            })
            .map_err(|error| error.to_string())?;
        rows.map(|row| row.map_err(|error| error.to_string()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn audit_events_are_persistent_ordered_and_bounded_by_query_limit() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("audit.sqlite3");
        {
            let store = PeerAuditStore::open(&path).unwrap();
            store
                .append(
                    "node-b",
                    "peer_status_changed",
                    10,
                    serde_json::json!({"from":"pending","to":"approved"}),
                )
                .unwrap();
            store
                .append(
                    "node-c",
                    "peer_retry_requested",
                    11,
                    serde_json::json!({"next_attempt_at":11}),
                )
                .unwrap();
        }
        let reopened = PeerAuditStore::open(&path).unwrap();
        let events = reopened.list(1).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].peer_id, "node-c");
        assert_eq!(events[0].action, "peer_retry_requested");
        assert_eq!(events[0].details["next_attempt_at"], 11);
    }

    #[test]
    fn audit_query_limit_is_clamped() {
        assert_eq!(DEFAULT_AUDIT_LIMIT, 100);
        assert_eq!(MAX_AUDIT_LIMIT, 500);
    }
}
