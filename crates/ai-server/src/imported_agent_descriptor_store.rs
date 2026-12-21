//! Durable storage for signed agent descriptors advertised by authenticated peers.
//!
//! Imported descriptors are kept separate from locally registered identities and
//! locally published descriptors. The advertiser is part of the primary key so
//! multiple peers may independently advertise the same agent identity.

use ai_core::{
    agent_descriptor::SignedAgentDescriptor,
    peer::{PeerRecord, PeerStatus},
    peer_crypto::PeerCryptoRegistry,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{path::Path, sync::Mutex};

pub const MAX_IMPORTED_AGENT_DESCRIPTORS_PER_PEER: usize = 500;
pub const MAX_IMPORTED_AGENT_DESCRIPTORS_GLOBAL: usize = 10_000;
pub const MAX_IMPORTED_AGENT_DESCRIPTOR_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct ImportedAgentDescriptor {
    pub signed_descriptor: SignedAgentDescriptor,
    pub advertiser_peer_id: String,
    pub received_at: i64,
    pub expires_at: Option<i64>,
}

pub struct ImportedAgentDescriptorStore {
    db: Mutex<Connection>,
}

impl ImportedAgentDescriptorStore {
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
             CREATE TABLE IF NOT EXISTS imported_agent_descriptors (
                 agent_id TEXT NOT NULL,
                 advertiser_peer_id TEXT NOT NULL,
                 signature_algorithm TEXT NOT NULL,
                 public_key TEXT NOT NULL,
                 payload TEXT NOT NULL,
                 received_at INTEGER NOT NULL,
                 expires_at INTEGER,
                 PRIMARY KEY (agent_id, advertiser_peer_id)
             );
             CREATE INDEX IF NOT EXISTS imported_agent_descriptors_advertiser
                 ON imported_agent_descriptors(advertiser_peer_id, agent_id);
             CREATE INDEX IF NOT EXISTS imported_agent_descriptors_expiry
                 ON imported_agent_descriptors(expires_at);",
        )?;
        Ok(Self { db: Mutex::new(db) })
    }

    /// Verify and persist a descriptor received from its immediate authenticated
    /// advertiser. Re-advertisements may update that advertiser's row, but
    /// cannot change the descriptor signing identity.
    pub fn import_descriptor(
        &self,
        signed: &SignedAgentDescriptor,
        advertiser: &PeerRecord,
        registry: &PeerCryptoRegistry,
        now: i64,
    ) -> Result<(), String> {
        advertiser.validate()?;
        if advertiser.status != PeerStatus::Approved
            || !advertiser.permissions.import_agent_descriptors
        {
            return Err("peer is not approved to import agent descriptors".into());
        }
        signed.descriptor.validate()?;
        signed.verify(registry)?;
        if signed
            .descriptor
            .expires_at
            .is_some_and(|expiry| expiry <= now.max(0) as u64)
        {
            return Err("agent descriptor has expired".into());
        }

        let expires_at = signed
            .descriptor
            .expires_at
            .map(|expiry| {
                i64::try_from(expiry).map_err(|_| "descriptor expiry exceeds storage range")
            })
            .transpose()?;
        let payload = serde_json::to_string(signed).map_err(|error| error.to_string())?;
        if payload.len() > MAX_IMPORTED_AGENT_DESCRIPTOR_BYTES {
            return Err("imported agent descriptor exceeds the encoded byte limit".into());
        }

        let mut db = self
            .db
            .lock()
            .map_err(|_| "imported agent descriptor database lock poisoned".to_string())?;
        let transaction = db.transaction().map_err(|error| error.to_string())?;
        let agent_id = &signed.descriptor.agent_id;
        let existing: Option<(String, String)> = transaction
            .query_row(
                "SELECT signature_algorithm, public_key
                 FROM imported_agent_descriptors
                 WHERE agent_id = ?1 AND advertiser_peer_id = ?2",
                params![agent_id, advertiser.peer_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|error| error.to_string())?;

        if let Some((algorithm, public_key)) = existing {
            if algorithm != signed.signature_algorithm || public_key != signed.public_key {
                return Err(
                    "imported agent signing identity cannot be changed by an update".into(),
                );
            }
        } else {
            let peer_count: i64 = transaction
                .query_row(
                    "SELECT COUNT(*) FROM imported_agent_descriptors WHERE advertiser_peer_id = ?1",
                    [&advertiser.peer_id],
                    |row| row.get(0),
                )
                .map_err(|error| error.to_string())?;
            if peer_count as usize >= MAX_IMPORTED_AGENT_DESCRIPTORS_PER_PEER {
                return Err("per-peer imported agent descriptor quota reached".into());
            }
            let global_count: i64 = transaction
                .query_row(
                    "SELECT COUNT(*) FROM imported_agent_descriptors",
                    [],
                    |row| row.get(0),
                )
                .map_err(|error| error.to_string())?;
            if global_count as usize >= MAX_IMPORTED_AGENT_DESCRIPTORS_GLOBAL {
                return Err("global imported agent descriptor limit reached".into());
            }
        }

        transaction
            .execute(
                "INSERT INTO imported_agent_descriptors
                 (agent_id, advertiser_peer_id, signature_algorithm, public_key, payload, received_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(agent_id, advertiser_peer_id) DO UPDATE SET
                    payload = excluded.payload,
                    received_at = excluded.received_at,
                    expires_at = excluded.expires_at",
                params![
                    agent_id,
                    advertiser.peer_id,
                    signed.signature_algorithm,
                    signed.public_key,
                    payload,
                    now,
                    expires_at
                ],
            )
            .map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())
    }

    /// Return only unexpired records whose immediate advertiser is still
    /// approved and currently has descriptor-import permission.
    pub fn list_eligible(
        &self,
        peers: &[PeerRecord],
        registry: &PeerCryptoRegistry,
        now: i64,
    ) -> Result<Vec<ImportedAgentDescriptor>, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "imported agent descriptor database lock poisoned".to_string())?;
        let mut statement = db
            .prepare(
                "SELECT payload, advertiser_peer_id, received_at, expires_at
                 FROM imported_agent_descriptors
                 ORDER BY agent_id, advertiser_peer_id",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                ))
            })
            .map_err(|error| error.to_string())?;

        let mut eligible = Vec::new();
        for row in rows {
            let (payload, advertiser_peer_id, received_at, expires_at) =
                row.map_err(|error| error.to_string())?;
            let Some(peer) = peers.iter().find(|peer| peer.peer_id == advertiser_peer_id) else {
                continue;
            };
            if peer.status != PeerStatus::Approved || !peer.permissions.import_agent_descriptors {
                continue;
            }
            if expires_at.is_some_and(|expiry| expiry <= now) {
                continue;
            }
            let signed_descriptor: SignedAgentDescriptor =
                serde_json::from_str(&payload).map_err(|error| error.to_string())?;
            signed_descriptor.verify(registry)?;
            eligible.push(ImportedAgentDescriptor {
                signed_descriptor,
                advertiser_peer_id,
                received_at,
                expires_at,
            });
        }
        Ok(eligible)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_core::{
        agent_descriptor::{
            AGENT_DESCRIPTOR_VERSION, AgentCapability, AgentDescriptor, AgentInterface,
        },
        peer::PeerPermissions,
        peer_crypto::PeerSigningKey,
    };
    use serde_json::json;

    fn signed_descriptor(agent_id: &str, expiry: Option<u64>) -> SignedAgentDescriptor {
        let descriptor = AgentDescriptor {
            protocol_version: AGENT_DESCRIPTOR_VERSION,
            agent_id: agent_id.into(),
            name: format!("Agent {agent_id}"),
            description: None,
            capabilities: vec![AgentCapability {
                name: "market-analysis".into(),
                description: None,
            }],
            interfaces: vec![AgentInterface {
                protocol: "mcp".into(),
                endpoint: "https://agent.example.test/mcp".into(),
            }],
            metadata: json!({}),
            expires_at: expiry,
        };
        let registry = PeerCryptoRegistry::with_ed25519();
        let signer = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x71; 32]).unwrap();
        SignedAgentDescriptor::sign(descriptor, &signer).unwrap()
    }

    fn advertiser(peer_id: &str, status: PeerStatus, import: bool) -> PeerRecord {
        PeerRecord {
            peer_id: peer_id.into(),
            signature_algorithm: "ed25519".into(),
            public_key: "11".repeat(32),
            endpoint: format!("https://{peer_id}.example.test"),
            status,
            permissions: PeerPermissions {
                import_routes: false,
                export_routes: false,
                membership_gossip: false,
                import_agent_descriptors: import,
                export_agent_descriptors: false,
            },
            max_imported_routes: 100,
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn persists_multiple_advertisers_without_collapsing_agent_identity() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("imported-agents.sqlite3");
        let registry = PeerCryptoRegistry::with_ed25519();
        let signed = signed_descriptor("agent:remote:1", Some(2_000_000_000));
        {
            let store = ImportedAgentDescriptorStore::open(&path).unwrap();
            store
                .import_descriptor(
                    &signed,
                    &advertiser("peer-a", PeerStatus::Approved, true),
                    &registry,
                    1_900_000_000,
                )
                .unwrap();
            store
                .import_descriptor(
                    &signed,
                    &advertiser("peer-b", PeerStatus::Approved, true),
                    &registry,
                    1_900_000_001,
                )
                .unwrap();
        }
        let reopened = ImportedAgentDescriptorStore::open(&path).unwrap();
        let peers = vec![
            advertiser("peer-a", PeerStatus::Approved, true),
            advertiser("peer-b", PeerStatus::Approved, true),
        ];
        let records = reopened
            .list_eligible(&peers, &registry, 1_900_000_002)
            .unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(
            records[0].signed_descriptor.descriptor.agent_id,
            "agent:remote:1"
        );
        assert_ne!(records[0].advertiser_peer_id, records[1].advertiser_peer_id);
    }

    #[test]
    fn current_peer_approval_and_permission_are_rechecked_on_reads() {
        let directory = tempfile::tempdir().unwrap();
        let store =
            ImportedAgentDescriptorStore::open(&directory.path().join("imported-agents.sqlite3"))
                .unwrap();
        let registry = PeerCryptoRegistry::with_ed25519();
        let signed = signed_descriptor("agent:remote:2", None);
        store
            .import_descriptor(
                &signed,
                &advertiser("peer-a", PeerStatus::Approved, true),
                &registry,
                100,
            )
            .unwrap();

        assert!(
            store
                .list_eligible(
                    &[advertiser("peer-a", PeerStatus::Suspended, true)],
                    &registry,
                    101
                )
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .list_eligible(
                    &[advertiser("peer-a", PeerStatus::Approved, false)],
                    &registry,
                    101
                )
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .list_eligible(
                    &[advertiser("peer-a", PeerStatus::Revoked, true)],
                    &registry,
                    101
                )
                .unwrap()
                .is_empty(),
            "revoked advertisers must immediately become ineligible"
        );
    }

    #[test]
    fn rejects_unapproved_peers_and_expired_or_invalid_descriptors() {
        let directory = tempfile::tempdir().unwrap();
        let store =
            ImportedAgentDescriptorStore::open(&directory.path().join("imported-agents.sqlite3"))
                .unwrap();
        let registry = PeerCryptoRegistry::with_ed25519();
        let signed = signed_descriptor("agent:remote:3", Some(99));
        assert!(
            store
                .import_descriptor(
                    &signed,
                    &advertiser("peer-pending", PeerStatus::Pending, true),
                    &registry,
                    100
                )
                .unwrap_err()
                .contains("approved")
        );
        assert!(
            store
                .import_descriptor(
                    &signed,
                    &advertiser("peer-no-permission", PeerStatus::Approved, false),
                    &registry,
                    100
                )
                .unwrap_err()
                .contains("approved")
        );
        assert!(
            store
                .import_descriptor(
                    &signed,
                    &advertiser("peer-a", PeerStatus::Approved, true),
                    &registry,
                    100
                )
                .unwrap_err()
                .contains("expired")
        );

        let mut invalid = signed;
        invalid.signature = "00".repeat(64);
        assert!(
            store
                .import_descriptor(
                    &invalid,
                    &advertiser("peer-a", PeerStatus::Approved, true),
                    &registry,
                    1
                )
                .is_err()
        );
    }

    #[test]
    fn re_advertisement_cannot_change_the_agent_signing_identity() {
        let directory = tempfile::tempdir().unwrap();
        let store =
            ImportedAgentDescriptorStore::open(&directory.path().join("imported-agents.sqlite3"))
                .unwrap();
        let registry = PeerCryptoRegistry::with_ed25519();
        let signed = signed_descriptor("agent:remote:4", None);
        let peer = advertiser("peer-a", PeerStatus::Approved, true);
        store
            .import_descriptor(&signed, &peer, &registry, 100)
            .unwrap();

        let mut replacement = signed;
        replacement.public_key = "22".repeat(32);
        replacement.signature = "33".repeat(64);
        assert!(
            store
                .import_descriptor(&replacement, &peer, &registry, 101)
                .is_err()
        );
    }

    #[test]
    fn enforces_per_peer_quota_without_charging_for_readvertisements() {
        let directory = tempfile::tempdir().unwrap();
        let store =
            ImportedAgentDescriptorStore::open(&directory.path().join("peer-quota.sqlite3"))
                .unwrap();
        let registry = PeerCryptoRegistry::with_ed25519();
        let peer = advertiser("peer-a", PeerStatus::Approved, true);

        let existing = signed_descriptor("agent:quota:existing", None);
        store
            .import_descriptor(&existing, &peer, &registry, 100)
            .unwrap();

        // Seed the remaining quota slots with test records.
        {
            let db = store.db.lock().unwrap();
            for index in 1..MAX_IMPORTED_AGENT_DESCRIPTORS_PER_PEER {
                db.execute(
                    "INSERT INTO imported_agent_descriptors
                     (agent_id, advertiser_peer_id, signature_algorithm,
                      public_key, payload, received_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![
                        format!("agent:quota:{index}"),
                        "peer-a",
                        "ed25519",
                        "11".repeat(32),
                        "{}",
                        100,
                        Option::<i64>::None
                    ],
                )
                .unwrap();
            }
        }

        // Updating an existing advertisement must not consume another slot.
        store
            .import_descriptor(&existing, &peer, &registry, 101)
            .unwrap();

        let additional = signed_descriptor("agent:quota:additional", None);
        let error = store
            .import_descriptor(&additional, &peer, &registry, 102)
            .unwrap_err();

        assert!(error.contains("per-peer"));
    }

    #[test]
    fn enforces_global_imported_descriptor_limit() {
        let directory = tempfile::tempdir().unwrap();
        let store =
            ImportedAgentDescriptorStore::open(&directory.path().join("global-quota.sqlite3"))
                .unwrap();
        let registry = PeerCryptoRegistry::with_ed25519();

        // Seed the global store to its exact capacity.
        {
            let db = store.db.lock().unwrap();
            for index in 0..MAX_IMPORTED_AGENT_DESCRIPTORS_GLOBAL {
                db.execute(
                    "INSERT INTO imported_agent_descriptors
                     (agent_id, advertiser_peer_id, signature_algorithm,
                      public_key, payload, received_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![
                        format!("agent:global:{index}"),
                        format!("peer-{index}"),
                        "ed25519",
                        "11".repeat(32),
                        "{}",
                        100,
                        Option::<i64>::None
                    ],
                )
                .unwrap();
            }
        }

        let peer = advertiser("new-peer", PeerStatus::Approved, true);
        let signed = signed_descriptor("agent:global:additional", None);

        let error = store
            .import_descriptor(&signed, &peer, &registry, 101)
            .unwrap_err();

        assert!(error.contains("global"));
    }
}
