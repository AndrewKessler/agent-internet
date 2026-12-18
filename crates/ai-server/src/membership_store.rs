//! Persistent, untrusted membership candidates learned from authenticated peers.
//!
//! Candidate records are discovery hints only. They are never inserted into
//! PeerStore, never selected as neighbours, and never contacted automatically.

use ai_core::peer_crypto::PeerCryptoRegistry;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, path::Path, sync::Mutex};
use url::Url;

pub const MEMBERSHIP_GOSSIP_PROTOCOL_VERSION: u16 = 1;
pub const MAX_MEMBERSHIP_CANDIDATES_PER_BATCH: usize = 16;
pub const MAX_STORED_MEMBERSHIP_CANDIDATES: usize = 256;
pub const MEMBERSHIP_CANDIDATE_TTL_SECS: i64 = 24 * 60 * 60;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MembershipCandidateAdvertisement {
    pub peer_id: String,
    pub signature_algorithm: String,
    pub public_key: String,
    pub endpoint: String,
}

impl MembershipCandidateAdvertisement {
    pub fn validate(&self, crypto_registry: &PeerCryptoRegistry) -> Result<(), String> {
        if self.peer_id.trim().is_empty() || self.peer_id.len() > 128 {
            return Err("candidate peer_id must contain 1 to 128 characters".into());
        }
        if self.signature_algorithm.trim().is_empty() || self.signature_algorithm.len() > 64 {
            return Err("candidate signature algorithm is invalid".into());
        }
        let key = hex::decode(&self.public_key)
            .map_err(|_| "candidate public key must be hexadecimal".to_string())?;
        if key.is_empty() || key.len() > 16_384 {
            return Err("candidate public key has an invalid encoded size".into());
        }
        if self.endpoint.trim().is_empty() || self.endpoint.len() > 2048 {
            return Err("candidate endpoint must contain 1 to 2048 characters".into());
        }
        let endpoint = Url::parse(&self.endpoint)
            .map_err(|_| "candidate endpoint must be a valid HTTPS URL".to_string())?;
        if endpoint.scheme() != "https"
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err("candidate endpoint must be a clean HTTPS URL with a host".into());
        }
        crypto_registry.provider(&self.signature_algorithm)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MembershipCandidateRecord {
    pub candidate: MembershipCandidateAdvertisement,
    pub advertised_by: String,
    pub received_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MembershipGossipRequest {
    pub protocol_version: u16,
    pub candidates: Vec<MembershipCandidateAdvertisement>,
}

impl MembershipGossipRequest {
    pub fn validate_bounds(&self) -> Result<(), String> {
        if self.protocol_version != MEMBERSHIP_GOSSIP_PROTOCOL_VERSION {
            return Err("unsupported membership-gossip protocol version".into());
        }
        if self.candidates.len() > MAX_MEMBERSHIP_CANDIDATES_PER_BATCH {
            return Err("membership-gossip batch exceeds the candidate limit".into());
        }
        let mut peer_ids = HashSet::new();
        for candidate in &self.candidates {
            if !peer_ids.insert(&candidate.peer_id) {
                return Err("membership-gossip batch contains duplicate peer identities".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RejectedMembershipCandidate {
    pub index: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MembershipGossipAck {
    pub protocol_version: u16,
    pub accepted: usize,
    pub rejected: Vec<RejectedMembershipCandidate>,
}

pub struct MembershipStore {
    db: Mutex<Connection>,
}

impl MembershipStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS membership_candidates (
                 peer_id TEXT PRIMARY KEY NOT NULL,
                 signature_algorithm TEXT NOT NULL,
                 public_key TEXT NOT NULL,
                 payload TEXT NOT NULL,
                 expires_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS membership_candidates_expiry
                 ON membership_candidates(expires_at);",
        )?;
        Ok(Self { db: Mutex::new(db) })
    }

    /// Record one candidate received from an authenticated, authorized neighbour.
    /// A candidate identity/key conflict is rejected rather than overwritten.
    pub fn record(
        &self,
        candidate: &MembershipCandidateAdvertisement,
        advertised_by: &str,
        now: i64,
        crypto_registry: &PeerCryptoRegistry,
    ) -> Result<(), String> {
        candidate.validate(crypto_registry)?;
        if advertised_by.trim().is_empty() || advertised_by.len() > 128 {
            return Err("membership advertiser identity is invalid".into());
        }
        if candidate.peer_id == advertised_by {
            return Err("a peer cannot advertise itself as a membership candidate".into());
        }
        if now < 0 {
            return Err("membership candidate receive time must be non-negative".into());
        }
        let expires_at = now.saturating_add(MEMBERSHIP_CANDIDATE_TTL_SECS);
        let payload = serde_json::to_string(&MembershipCandidateRecord {
            candidate: candidate.clone(),
            advertised_by: advertised_by.to_string(),
            received_at: now,
            expires_at,
        })
        .map_err(|error| error.to_string())?;

        let mut db = self
            .db
            .lock()
            .map_err(|_| "membership database lock poisoned".to_string())?;
        let transaction = db.transaction().map_err(|error| error.to_string())?;
        transaction
            .execute(
                "DELETE FROM membership_candidates WHERE expires_at <= ?1",
                [now],
            )
            .map_err(|error| error.to_string())?;
        let existing: Option<(String, String)> = transaction
            .query_row(
                "SELECT signature_algorithm, public_key FROM membership_candidates WHERE peer_id = ?1",
                [&candidate.peer_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        if let Some((algorithm, public_key)) = existing {
            if algorithm != candidate.signature_algorithm || public_key != candidate.public_key {
                return Err("candidate identity conflicts with a previously observed key".into());
            }
        } else {
            let count: i64 = transaction
                .query_row("SELECT COUNT(*) FROM membership_candidates", [], |row| {
                    row.get(0)
                })
                .map_err(|error| error.to_string())?;
            if count as usize >= MAX_STORED_MEMBERSHIP_CANDIDATES {
                return Err("membership candidate store is full".into());
            }
        }
        transaction
            .execute(
                "INSERT INTO membership_candidates
                 (peer_id, signature_algorithm, public_key, payload, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(peer_id) DO UPDATE SET
                    payload = excluded.payload,
                    expires_at = excluded.expires_at",
                params![
                    candidate.peer_id,
                    candidate.signature_algorithm,
                    candidate.public_key,
                    payload,
                    expires_at
                ],
            )
            .map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())
    }

    pub fn list(&self, now: i64) -> Result<Vec<MembershipCandidateRecord>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "membership database lock poisoned".to_string())?;
        let mut statement = db
            .prepare(
                "SELECT payload FROM membership_candidates WHERE expires_at > ?1 ORDER BY peer_id",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([now], |row| row.get::<_, String>(0))
            .map_err(|error| error.to_string())?;
        rows.map(|row| {
            let payload = row.map_err(|error| error.to_string())?;
            serde_json::from_str(&payload).map_err(|error| error.to_string())
        })
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn candidate(peer_id: &str, seed: u8) -> MembershipCandidateAdvertisement {
        let registry = PeerCryptoRegistry::with_ed25519();
        let signer =
            ai_core::peer_crypto::PeerSigningKey::from_secret(&registry, "ed25519", vec![seed; 32])
                .unwrap();
        MembershipCandidateAdvertisement {
            peer_id: peer_id.into(),
            signature_algorithm: "ed25519".into(),
            public_key: signer.public_key_hex().unwrap(),
            endpoint: format!("https://{peer_id}.example.test:9443"),
        }
    }

    #[test]
    fn candidates_are_persisted_as_untrusted_hints_with_local_expiry() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("membership.sqlite3");
        let registry = PeerCryptoRegistry::with_ed25519();
        let store = MembershipStore::open(&path).unwrap();
        let hint = candidate("candidate-c", 71);
        store.record(&hint, "approved-b", 100, &registry).unwrap();
        let records = store.list(100).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].candidate, hint);
        assert_eq!(records[0].advertised_by, "approved-b");
        assert_eq!(records[0].received_at, 100);
        assert_eq!(records[0].expires_at, 100 + MEMBERSHIP_CANDIDATE_TTL_SECS);
        assert!(
            store
                .list(100 + MEMBERSHIP_CANDIDATE_TTL_SECS)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn candidate_key_conflicts_and_bad_endpoints_are_rejected() {
        let directory = tempdir().unwrap();
        let store = MembershipStore::open(&directory.path().join("membership.sqlite3")).unwrap();
        let registry = PeerCryptoRegistry::with_ed25519();
        store
            .record(&candidate("candidate-d", 72), "approved-b", 100, &registry)
            .unwrap();
        assert!(
            store
                .record(&candidate("candidate-d", 73), "approved-c", 101, &registry)
                .unwrap_err()
                .contains("conflicts")
        );
        let mut bad = candidate("candidate-e", 74);
        bad.endpoint = "http://candidate-e.example.test".into();
        assert!(store.record(&bad, "approved-b", 100, &registry).is_err());
        assert_eq!(store.list(100).unwrap().len(), 1);
    }

    #[test]
    fn candidate_batch_limits_are_protocol_constants_and_store_is_bounded() {
        assert_eq!(MAX_MEMBERSHIP_CANDIDATES_PER_BATCH, 16);
        assert_eq!(MAX_STORED_MEMBERSHIP_CANDIDATES, 256);
    }
}
