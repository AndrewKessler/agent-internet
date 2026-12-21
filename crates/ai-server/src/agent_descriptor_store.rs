use ai_core::agent_descriptor::SignedAgentDescriptor;
use rusqlite::{Connection, OptionalExtension, params};
use std::{path::Path, sync::Mutex};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub(super) struct AgentIdentityBinding {
    pub agent_id: String,
    pub signature_algorithm: String,
    pub public_key: String,
}

pub struct AgentDescriptorStore {
    db: Mutex<Connection>,
}

impl AgentDescriptorStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS agent_identity_bindings (
                 agent_id TEXT PRIMARY KEY NOT NULL,
                 signature_algorithm TEXT NOT NULL,
                 public_key TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS agent_descriptors (
                 agent_id TEXT PRIMARY KEY NOT NULL,
                 payload TEXT NOT NULL,
                 updated_at INTEGER NOT NULL,
                 FOREIGN KEY(agent_id) REFERENCES agent_identity_bindings(agent_id)
             );",
        )?;
        Ok(Self { db: Mutex::new(db) })
    }

    pub fn register_identity(&self, binding: &AgentIdentityBinding) -> Result<(), String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "agent descriptor database lock poisoned".to_string())?;
        let existing: Option<(String, String)> = db.query_row(
            "SELECT signature_algorithm, public_key FROM agent_identity_bindings WHERE agent_id = ?1",
            [&binding.agent_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional().map_err(|error| error.to_string())?;
        if let Some((algorithm, public_key)) = existing {
            if algorithm != binding.signature_algorithm || public_key != binding.public_key {
                return Err("agent identity binding already exists and cannot be changed".into());
            }
            return Ok(());
        }
        db.execute(
            "INSERT INTO agent_identity_bindings (agent_id, signature_algorithm, public_key) VALUES (?1, ?2, ?3)",
            params![binding.agent_id, binding.signature_algorithm, binding.public_key],
        ).map_err(|error| error.to_string())?;
        Ok(())
    }

    pub fn identity(&self, agent_id: &str) -> Result<Option<AgentIdentityBinding>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "agent descriptor database lock poisoned".to_string())?;
        db.query_row(
            "SELECT agent_id, signature_algorithm, public_key FROM agent_identity_bindings WHERE agent_id = ?1",
            [agent_id],
            |row| Ok(AgentIdentityBinding {
                agent_id: row.get(0)?,
                signature_algorithm: row.get(1)?,
                public_key: row.get(2)?,
            }),
        ).optional().map_err(|error| error.to_string())
    }

    pub fn put_descriptor(
        &self,
        agent_id: &str,
        signed: &SignedAgentDescriptor,
    ) -> Result<(), String> {
        if signed.descriptor.agent_id != agent_id {
            return Err("descriptor agent_id does not match identity binding".into());
        }
        let payload = serde_json::to_string(signed).map_err(|error| error.to_string())?;
        let db = self
            .db
            .lock()
            .map_err(|_| "agent descriptor database lock poisoned".to_string())?;
        db.execute(
            "INSERT INTO agent_descriptors (agent_id, payload, updated_at) VALUES (?1, ?2, unixepoch())
             ON CONFLICT(agent_id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at",
            params![agent_id, payload],
        ).map_err(|error| error.to_string())?;
        Ok(())
    }

    pub fn descriptor(&self, agent_id: &str) -> Result<Option<SignedAgentDescriptor>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "agent descriptor database lock poisoned".to_string())?;
        let payload: Option<String> = db
            .query_row(
                "SELECT payload FROM agent_descriptors WHERE agent_id = ?1",
                [agent_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        payload
            .map(|raw| serde_json::from_str(&raw).map_err(|error| error.to_string()))
            .transpose()
    }

    pub fn list_descriptors(&self) -> Result<Vec<SignedAgentDescriptor>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "agent descriptor database lock poisoned".to_string())?;
        let mut statement = db
            .prepare("SELECT payload FROM agent_descriptors ORDER BY agent_id")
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_binding_persists_and_cannot_be_reassigned() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("agents.sqlite3");
        let binding = AgentIdentityBinding {
            agent_id: "agent:example:1".into(),
            signature_algorithm: "ed25519".into(),
            public_key: "11".repeat(32),
        };
        {
            let store = AgentDescriptorStore::open(&path).unwrap();
            store.register_identity(&binding).unwrap();
            store.register_identity(&binding).unwrap();
            let mut replacement = binding.clone();
            replacement.public_key = "22".repeat(32);
            assert!(
                store
                    .register_identity(&replacement)
                    .unwrap_err()
                    .contains("cannot be changed")
            );
        }
        let reopened = AgentDescriptorStore::open(&path).unwrap();
        assert_eq!(reopened.identity("agent:example:1").unwrap(), Some(binding));
    }
}
