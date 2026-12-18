use ai_core::peer::{
    ChannelBoundPeerProof, PeerAuthenticator, PeerChallenge, PeerProof, PeerRecord, PeerStatus,
};
use ai_core::peer_crypto::{PeerCryptoRegistry, PeerSigningKey};
use std::{collections::HashMap, sync::Mutex};

pub const PEER_SESSION_TTL_SECS: i64 = 300;
pub const MAX_ACTIVE_PEER_SESSIONS: usize = 1_024;

#[derive(Debug, Clone, serde::Serialize)]
pub struct PeerSessionCredential {
    pub peer_id: String,
    pub token: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PeerSessionInfo {
    pub peer_id: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
struct ActiveSession {
    peer_id: String,
    issued_at: i64,
    expires_at: i64,
}

/// In-memory, short-lived sessions established by the signed peer challenge
/// protocol. The bearer token is returned once and is never persisted.
#[derive(Default)]
pub struct PeerSessions {
    authenticator: Mutex<PeerAuthenticator>,
    sessions: Mutex<HashMap<String, ActiveSession>>,
}

impl PeerSessions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn issue_challenge(
        &self,
        local_peer_id: &str,
        local_signer: &PeerSigningKey,
        peer: &PeerRecord,
        now: i64,
    ) -> Result<PeerChallenge, String> {
        if peer.status != PeerStatus::Approved {
            return Err("only an approved peer can establish a session".into());
        }
        self.authenticator
            .lock()
            .map_err(|_| "peer authenticator lock poisoned".to_string())?
            .issue_challenge(local_peer_id, local_signer, peer, now)
    }

    pub fn complete(
        &self,
        proof: &PeerProof,
        peer: &PeerRecord,
        registry: &PeerCryptoRegistry,
        now: i64,
    ) -> Result<PeerSessionCredential, String> {
        if peer.status != PeerStatus::Approved {
            return Err("peer is not approved".into());
        }
        self.authenticator
            .lock()
            .map_err(|_| "peer authenticator lock poisoned".to_string())?
            .verify_response(proof, peer, registry, now)?;

        self.issue_authenticated_session(peer, now)
    }

    /// Verify a proof bound to the exporter of the current TLS connection.
    /// Unlike the legacy bearer-session path, this does not mint a portable token:
    /// authorization remains attached to the caller's live TLS stream.
    pub fn complete_channel_bound(
        &self,
        bound_proof: &ChannelBoundPeerProof,
        peer: &PeerRecord,
        registry: &PeerCryptoRegistry,
        exporter_binding: &[u8],
        now: i64,
    ) -> Result<(), String> {
        if peer.status != PeerStatus::Approved {
            return Err("peer is not approved".into());
        }
        bound_proof.verify(peer, registry, exporter_binding)?;
        self.authenticator
            .lock()
            .map_err(|_| "peer authenticator lock poisoned".to_string())?
            .verify_response(&bound_proof.proof, peer, registry, now)
    }

    pub fn issue_authenticated_session(
        &self,
        peer: &PeerRecord,
        now: i64,
    ) -> Result<PeerSessionCredential, String> {
        if peer.status != PeerStatus::Approved {
            return Err("peer is not approved".into());
        }
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| "peer session lock poisoned".to_string())?;
        sessions.retain(|_, session| session.expires_at > now);
        if sessions.len() >= MAX_ACTIVE_PEER_SESSIONS {
            return Err("active peer session limit reached".into());
        }
        let token = UuidBytes::new().as_hex();
        let expires_at = now.saturating_add(PEER_SESSION_TTL_SECS);
        sessions.insert(
            token.clone(),
            ActiveSession {
                peer_id: peer.peer_id.clone(),
                issued_at: now,
                expires_at,
            },
        );
        Ok(PeerSessionCredential {
            peer_id: peer.peer_id.clone(),
            token,
            issued_at: now,
            expires_at,
        })
    }

    pub fn authenticate(&self, token: &str, now: i64) -> Result<Option<PeerSessionInfo>, String> {
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| "peer session lock poisoned".to_string())?;
        sessions.retain(|_, session| session.expires_at > now);
        Ok(sessions.get(token).map(|session| PeerSessionInfo {
            peer_id: session.peer_id.clone(),
            issued_at: session.issued_at,
            expires_at: session.expires_at,
        }))
    }

    pub fn revoke_peer_sessions(&self, peer_id: &str) -> Result<(), String> {
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| "peer session lock poisoned".to_string())?;
        sessions.retain(|_, session| session.peer_id != peer_id);
        Ok(())
    }

    #[cfg(test)]
    pub fn active_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }
}

struct UuidBytes([u8; 32]);

impl UuidBytes {
    fn new() -> Self {
        let mut bytes = [0u8; 32];
        bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        Self(bytes)
    }

    fn as_hex(&mut self) -> String {
        hex::encode(self.0)
    }
}

use uuid::Uuid;

#[cfg(test)]
mod tests {
    use super::*;
    use ai_core::peer::{PeerPermissions, PeerProof};
    use ed25519_dalek::SigningKey;

    fn peer(key: &SigningKey) -> PeerRecord {
        PeerRecord {
            peer_id: "node-b".into(),
            signature_algorithm: "ed25519".into(),
            public_key: hex::encode(key.verifying_key().to_bytes()),
            endpoint: "https://node-b.example.test".into(),
            status: PeerStatus::Approved,
            permissions: PeerPermissions::default(),
            max_imported_routes: 500,
            created_at: 1_000,
            updated_at: 1_000,
        }
    }

    #[test]
    fn session_requires_valid_one_time_proof_and_expires() {
        let key = SigningKey::from_bytes(&[151u8; 32]);
        let peer = peer(&key);
        let sessions = PeerSessions::new();
        let registry = PeerCryptoRegistry::with_ed25519();
        let signer =
            PeerSigningKey::from_secret(&registry, "ed25519", [150u8; 32].to_vec()).unwrap();
        let challenge = sessions
            .issue_challenge("node-a", &signer, &peer, 2_000)
            .unwrap();
        let proof = PeerProof::sign(&challenge, &key).unwrap();
        let credential = sessions.complete(&proof, &peer, &registry, 2_001).unwrap();

        assert_eq!(credential.peer_id, "node-b");
        assert_eq!(credential.expires_at, 2_001 + PEER_SESSION_TTL_SECS);
        assert_eq!(sessions.active_count(), 1);
        assert_eq!(
            sessions
                .authenticate(&credential.token, 2_002)
                .unwrap()
                .unwrap()
                .peer_id,
            "node-b"
        );
        assert!(
            sessions
                .authenticate(&credential.token, credential.expires_at)
                .unwrap()
                .is_none()
        );
        assert_eq!(sessions.active_count(), 0);
    }

    #[test]
    fn sessions_are_invalidated_when_a_peer_is_removed() {
        let key = SigningKey::from_bytes(&[152u8; 32]);
        let peer = peer(&key);
        let sessions = PeerSessions::new();
        let registry = PeerCryptoRegistry::with_ed25519();
        let signer =
            PeerSigningKey::from_secret(&registry, "ed25519", [150u8; 32].to_vec()).unwrap();
        let challenge = sessions
            .issue_challenge("node-a", &signer, &peer, 3_000)
            .unwrap();
        let proof = PeerProof::sign(&challenge, &key).unwrap();
        let credential = sessions.complete(&proof, &peer, &registry, 3_001).unwrap();

        sessions.revoke_peer_sessions("node-b").unwrap();
        assert!(
            sessions
                .authenticate(&credential.token, 3_002)
                .unwrap()
                .is_none()
        );
    }
}
