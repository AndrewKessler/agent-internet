//! Operator-pinned bootstrap peers loaded before network services start.
//!
//! Bootstrap configuration is a trust input, not peer discovery: every entry
//! must be explicitly approved and pinned by the local operator. Existing
//! peer records are never overwritten by this file.

use ai_core::peer::{MAX_CONFIGURED_PEERS, PeerRecord, PeerStatus};
use ai_core::peer_crypto::PeerCryptoRegistry;
use serde::Deserialize;
use std::{collections::HashSet, fs, path::Path};
use url::Url;

const MAX_BOOTSTRAP_FILE_BYTES: u64 = 256 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapConfig {
    peers: Vec<PeerRecord>,
}

/// Load operator-pinned bootstrap peers into the persistent peer store.
///
/// Repeated startup is idempotent for exact matches. A bootstrap file cannot
/// modify an existing peer, change its key, or reactivate a suspended/revoked
/// identity. All entries are validated before any are inserted.
pub fn load_bootstrap_peers(
    path: &Path,
    peer_store: &crate::peer_store::PeerStore,
    crypto_registry: &PeerCryptoRegistry,
) -> Result<usize, String> {
    let metadata = fs::metadata(path)
        .map_err(|error| format!("could not inspect bootstrap peer file: {error}"))?;
    if metadata.len() > MAX_BOOTSTRAP_FILE_BYTES {
        return Err("bootstrap peer file exceeds the 256 KiB limit".into());
    }
    let raw = fs::read_to_string(path)
        .map_err(|error| format!("could not read bootstrap peer file: {error}"))?;
    let config: BootstrapConfig = serde_json::from_str(&raw)
        .map_err(|error| format!("invalid bootstrap peer file: {error}"))?;
    if config.peers.len() > MAX_CONFIGURED_PEERS {
        return Err(format!(
            "bootstrap peer file exceeds the {MAX_CONFIGURED_PEERS}-peer limit"
        ));
    }

    let existing = peer_store.list()?;
    let mut ids = HashSet::new();
    let mut additions = Vec::new();
    for peer in config.peers {
        peer.validate()?;
        if !ids.insert(peer.peer_id.clone()) {
            return Err(format!(
                "duplicate bootstrap peer identity: {}",
                peer.peer_id
            ));
        }
        if peer.status != PeerStatus::Approved {
            return Err(format!(
                "bootstrap peer {} must be explicitly approved in local configuration",
                peer.peer_id
            ));
        }
        let endpoint = Url::parse(&peer.endpoint)
            .map_err(|_| format!("bootstrap peer {} has an invalid endpoint", peer.peer_id))?;
        if endpoint.scheme() != "https" || endpoint.host_str().is_none() {
            return Err(format!(
                "bootstrap peer {} endpoint must be an HTTPS URL with a host",
                peer.peer_id
            ));
        }
        crypto_registry.provider(&peer.signature_algorithm)?;

        if let Some(configured) = existing.iter().find(|item| item.peer_id == peer.peer_id) {
            if configured != &peer {
                return Err(format!(
                    "bootstrap peer {} already exists with different local state; refusing to overwrite it",
                    peer.peer_id
                ));
            }
        } else {
            additions.push(peer);
        }
    }

    if existing.len() + additions.len() > MAX_CONFIGURED_PEERS {
        return Err(format!(
            "loading bootstrap peers would exceed the {MAX_CONFIGURED_PEERS}-peer limit"
        ));
    }

    let added = additions.len();
    for peer in additions {
        peer_store.insert(&peer)?;
    }
    Ok(added)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_core::peer::PeerPermissions;
    use ed25519_dalek::SigningKey;
    use tempfile::tempdir;

    fn approved_peer(peer_id: &str, key: &SigningKey) -> PeerRecord {
        PeerRecord {
            peer_id: peer_id.into(),
            signature_algorithm: "ed25519".into(),
            public_key: hex::encode(key.verifying_key().to_bytes()),
            endpoint: format!("https://{peer_id}.example.test:9443"),
            status: PeerStatus::Approved,
            permissions: PeerPermissions::default(),
            max_imported_routes: 500,
            created_at: 100,
            updated_at: 100,
        }
    }

    #[test]
    fn bootstrap_peers_load_idempotently_as_explicitly_approved_trust() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("bootstrap.json");
        let store =
            crate::peer_store::PeerStore::open(&directory.path().join("peers.sqlite3")).unwrap();
        let registry = PeerCryptoRegistry::with_ed25519();
        let peer = approved_peer("bootstrap-a", &SigningKey::from_bytes(&[42; 32]));
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({"peers":[peer]})).unwrap(),
        )
        .unwrap();

        assert_eq!(load_bootstrap_peers(&path, &store, &registry).unwrap(), 1);
        assert_eq!(load_bootstrap_peers(&path, &store, &registry).unwrap(), 0);
        assert_eq!(store.list().unwrap().len(), 1);
        assert_eq!(
            store.get("bootstrap-a").unwrap().unwrap().status,
            PeerStatus::Approved
        );
    }

    #[test]
    fn bootstrap_rejects_unapproved_and_does_not_overwrite_existing_state() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("bootstrap.json");
        let store =
            crate::peer_store::PeerStore::open(&directory.path().join("peers.sqlite3")).unwrap();
        let registry = PeerCryptoRegistry::with_ed25519();
        let key = SigningKey::from_bytes(&[43; 32]);
        let mut peer = approved_peer("bootstrap-b", &key);
        peer.status = PeerStatus::Pending;
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({"peers":[peer]})).unwrap(),
        )
        .unwrap();
        assert!(load_bootstrap_peers(&path, &store, &registry).is_err());
        assert!(store.list().unwrap().is_empty());

        let approved = approved_peer("bootstrap-b", &key);
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({"peers":[approved]})).unwrap(),
        )
        .unwrap();
        assert_eq!(load_bootstrap_peers(&path, &store, &registry).unwrap(), 1);
        store
            .set_status("bootstrap-b", PeerStatus::Suspended, 110)
            .unwrap();
        assert!(
            load_bootstrap_peers(&path, &store, &registry)
                .unwrap_err()
                .contains("refusing to overwrite")
        );
        assert_eq!(
            store.get("bootstrap-b").unwrap().unwrap().status,
            PeerStatus::Suspended
        );
    }

    #[test]
    fn bootstrap_rejects_duplicate_ids_and_non_https_endpoints() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("bootstrap.json");
        let store = crate::peer_store::PeerStore::open(&directory.path().join("peers.sqlite3"))
            .unwrap();
        let registry = PeerCryptoRegistry::with_ed25519();
        let key = SigningKey::from_bytes(&[44; 32]);
        let peer = approved_peer("bootstrap-c", &key);
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({"peers":[peer.clone(),peer]})).unwrap(),
        )
        .unwrap();
        assert!(
            load_bootstrap_peers(&path, &store, &registry)
                .unwrap_err()
                .contains("duplicate")
        );

        let mut peer = approved_peer("bootstrap-c", &key);
        peer.endpoint = "http://bootstrap-c.example.test".into();
        fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({"peers":[peer]})).unwrap(),
        )
        .unwrap();
        assert!(
            load_bootstrap_peers(&path, &store, &registry)
                .unwrap_err()
                .contains("HTTPS")
        );
    }
}
