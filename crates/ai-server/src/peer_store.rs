use ai_core::peer::{MAX_CONFIGURED_PEERS, PeerRecord, PeerStatus};
use rusqlite::{Connection, OptionalExtension, params};
use std::{path::Path, sync::Mutex};

/// SQLite-backed local peer configuration. This is deliberately not exposed
/// through public HTTP routes; operator authentication is a separate concern.
pub struct PeerStore {
    db: Mutex<Connection>,
}

impl PeerStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
            }
        }
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS peers (
                 peer_id TEXT PRIMARY KEY NOT NULL,
                 public_key TEXT NOT NULL,
                 status TEXT NOT NULL,
                 payload TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS peers_status ON peers(status);",
        )?;
        Ok(Self { db: Mutex::new(db) })
    }

    pub fn insert(&self, peer: &PeerRecord) -> Result<(), String> {
        peer.validate()?;
        let mut db = self
            .db
            .lock()
            .map_err(|_| "peer database lock poisoned".to_string())?;
        let transaction = db.transaction().map_err(|error| error.to_string())?;
        let existing: Option<(String, String, String)> = transaction
            .query_row(
                "SELECT public_key, status, payload FROM peers WHERE peer_id = ?1",
                [&peer.peer_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|error| error.to_string())?;

        if let Some((public_key, status, payload)) = existing.as_ref() {
            let previous: PeerRecord =
                serde_json::from_str(payload).map_err(|error| error.to_string())?;
            if public_key != &peer.public_key
                || previous.signature_algorithm != peer.signature_algorithm
            {
                return Err("peer public key or signature algorithm cannot be changed by an ordinary update".into());
            }
            if status == "revoked" && peer.status != PeerStatus::Revoked {
                return Err("revoked peer cannot be reactivated".into());
            }
        } else {
            let count: i64 = transaction
                .query_row("SELECT COUNT(*) FROM peers", [], |row| row.get(0))
                .map_err(|error| error.to_string())?;
            if count as usize >= MAX_CONFIGURED_PEERS {
                return Err("configured peer limit reached".into());
            }
        }

        let status = serde_json::to_value(peer.status)
            .map_err(|error| error.to_string())?
            .as_str()
            .ok_or_else(|| "invalid peer status".to_string())?
            .to_string();
        let payload = serde_json::to_string(peer).map_err(|error| error.to_string())?;
        transaction
            .execute(
                "INSERT INTO peers (peer_id, public_key, status, payload)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(peer_id) DO UPDATE SET
                    public_key = excluded.public_key,
                    status = excluded.status,
                    payload = excluded.payload",
                params![peer.peer_id, peer.public_key, status, payload],
            )
            .map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())
    }

    pub fn get(&self, peer_id: &str) -> Result<Option<PeerRecord>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "peer database lock poisoned".to_string())?;
        let payload: Option<String> = db
            .query_row(
                "SELECT payload FROM peers WHERE peer_id = ?1",
                [peer_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        payload
            .map(|raw| serde_json::from_str(&raw).map_err(|error| error.to_string()))
            .transpose()
    }

    pub fn list(&self) -> Result<Vec<PeerRecord>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "peer database lock poisoned".to_string())?;
        let mut statement = db
            .prepare("SELECT payload FROM peers ORDER BY peer_id")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|error| error.to_string())?;
        rows.map(|row| {
            let raw = row.map_err(|error| error.to_string())?;
            serde_json::from_str(&raw).map_err(|error| error.to_string())
        })
        .collect()
    }

    pub fn set_status(
        &self,
        peer_id: &str,
        status: PeerStatus,
        now: i64,
    ) -> Result<PeerRecord, String> {
        let mut peer = self
            .get(peer_id)?
            .ok_or_else(|| "peer not found".to_string())?;
        if peer.status == PeerStatus::Revoked && status != PeerStatus::Revoked {
            return Err("revoked peer cannot be reactivated".into());
        }
        peer.status = status;
        peer.updated_at = now.max(peer.created_at);
        self.insert(&peer)?;
        Ok(peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn peer(key: &SigningKey, peer_id: &str) -> PeerRecord {
        PeerRecord {
            peer_id: peer_id.into(),
            signature_algorithm: "ed25519".into(),
            public_key: hex::encode(key.verifying_key().to_bytes()),
            endpoint: format!("https://{peer_id}.example.test"),
            status: PeerStatus::Pending,
            permissions: Default::default(),
            max_imported_routes: 500,
            created_at: 100,
            updated_at: 100,
        }
    }

    #[test]
    fn peer_records_survive_reopening_the_database() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("peers.sqlite3");
        let key = SigningKey::from_bytes(&[91u8; 32]);
        {
            let store = PeerStore::open(&path).unwrap();
            store.insert(&peer(&key, "node-b")).unwrap();
            store
                .set_status("node-b", PeerStatus::Approved, 110)
                .unwrap();
        }
        let reopened = PeerStore::open(&path).unwrap();
        let restored = reopened.get("node-b").unwrap().unwrap();
        assert_eq!(restored.status, PeerStatus::Approved);
        assert_eq!(
            restored.public_key,
            hex::encode(key.verifying_key().to_bytes())
        );
    }

    #[test]
    fn peer_store_preserves_key_continuity_and_revocation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("peers.sqlite3");
        let store = PeerStore::open(&path).unwrap();
        let key = SigningKey::from_bytes(&[92u8; 32]);
        let other = SigningKey::from_bytes(&[93u8; 32]);
        store.insert(&peer(&key, "node-b")).unwrap();

        assert!(
            store
                .insert(&peer(&other, "node-b"))
                .unwrap_err()
                .contains("cannot be changed")
        );

        let mut algorithm_change = peer(&key, "node-b");
        algorithm_change.signature_algorithm = "ml-dsa-65".into();
        algorithm_change.updated_at = 101;
        assert!(
            store
                .insert(&algorithm_change)
                .unwrap_err()
                .contains("signature algorithm")
        );
        store
            .set_status("node-b", PeerStatus::Revoked, 120)
            .unwrap();
        assert!(
            store
                .set_status("node-b", PeerStatus::Approved, 130)
                .is_err()
        );
        assert_eq!(store.list().unwrap().len(), 1);
    }

    #[test]
    fn peer_store_enforces_the_configured_peer_limit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("peers.sqlite3");
        let store = PeerStore::open(&path).unwrap();
        let key = SigningKey::from_bytes(&[94u8; 32]);
        for index in 0..MAX_CONFIGURED_PEERS {
            store.insert(&peer(&key, &format!("node-{index}"))).unwrap();
        }
        assert!(
            store
                .insert(&peer(&key, "node-over-limit"))
                .unwrap_err()
                .contains("limit")
        );
    }
}
