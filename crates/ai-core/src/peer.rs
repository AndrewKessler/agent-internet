use crate::peer_crypto::{PeerCryptoRegistry, PeerSigningKey};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;

pub const PEER_PROTOCOL_VERSION: u16 = 2;
pub const PEER_CHALLENGE_TTL_SECS: i64 = 60;
pub const MAX_PENDING_PEER_CHALLENGES: usize = 256;
pub const MAX_CONFIGURED_PEERS: usize = 32;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PeerStatus {
    Pending,
    Approved,
    Suspended,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PeerPermissions {
    pub import_routes: bool,
    pub export_routes: bool,
    pub membership_gossip: bool,
    /// Allows this peer to send signed agent descriptors to the local node.
    pub import_agent_descriptors: bool,
    /// Allows this peer to request signed agent descriptors from the local node.
    pub export_agent_descriptors: bool,
}

impl Default for PeerPermissions {
    fn default() -> Self {
        Self {
            import_routes: true,
            export_routes: true,
            membership_gossip: false,
            import_agent_descriptors: false,
            export_agent_descriptors: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerRecord {
    pub peer_id: String,
    #[serde(default = "default_signature_algorithm")]
    pub signature_algorithm: String,
    pub public_key: String,
    pub endpoint: String,
    pub status: PeerStatus,
    pub permissions: PeerPermissions,
    pub max_imported_routes: u32,
    pub created_at: i64,
    pub updated_at: i64,
}

fn default_signature_algorithm() -> String {
    "ed25519".into()
}

impl PeerRecord {
    pub fn validate(&self) -> Result<(), String> {
        if self.peer_id.trim().is_empty() || self.peer_id.len() > 128 {
            return Err("peer_id must contain 1 to 128 characters".into());
        }
        if self.endpoint.trim().is_empty() || self.endpoint.len() > 2048 {
            return Err("peer endpoint must contain 1 to 2048 characters".into());
        }
        if self.signature_algorithm.trim().is_empty() || self.signature_algorithm.len() > 64 {
            return Err("peer signature algorithm identifier is invalid".into());
        }
        let key = hex::decode(&self.public_key)
            .map_err(|_| "peer public key must be hexadecimal".to_string())?;
        if key.is_empty() || key.len() > 16_384 {
            return Err("peer public key has an invalid encoded size".into());
        }
        if self.max_imported_routes == 0 {
            return Err("max_imported_routes must be greater than zero".into());
        }
        if self.created_at < 0 || self.updated_at < self.created_at {
            return Err("peer timestamps are invalid".into());
        }
        Ok(())
    }

    pub fn may_import_routes(&self) -> bool {
        self.status == PeerStatus::Approved && self.permissions.import_routes
    }

    pub fn may_export_routes(&self) -> bool {
        self.status == PeerStatus::Approved && self.permissions.export_routes
    }
}

/// Local, in-memory peer policy registry. Persistence and operator-authenticated
/// management endpoints are deliberately handled by the server layer.
#[derive(Debug, Default, Clone)]
pub struct PeerRegistry {
    peers: BTreeMap<String, PeerRecord>,
}

impl PeerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, peer: PeerRecord) -> Result<(), String> {
        peer.validate()?;
        if !self.peers.contains_key(&peer.peer_id) && self.peers.len() >= MAX_CONFIGURED_PEERS {
            return Err("configured peer limit reached".into());
        }
        if let Some(existing) = self.peers.get(&peer.peer_id) {
            if existing.public_key != peer.public_key
                || existing.signature_algorithm != peer.signature_algorithm
            {
                return Err("peer public key or signature algorithm cannot be changed by an ordinary update".into());
            }
        }
        self.peers.insert(peer.peer_id.clone(), peer);
        Ok(())
    }

    pub fn get(&self, peer_id: &str) -> Option<&PeerRecord> {
        self.peers.get(peer_id)
    }

    pub fn approve(&mut self, peer_id: &str, now: i64) -> Result<(), String> {
        let peer = self
            .peers
            .get_mut(peer_id)
            .ok_or_else(|| "peer not found".to_string())?;
        if peer.status == PeerStatus::Revoked {
            return Err("revoked peer cannot be re-approved; create a new peer identity".into());
        }
        peer.status = PeerStatus::Approved;
        peer.updated_at = now.max(peer.created_at);
        Ok(())
    }

    pub fn suspend(&mut self, peer_id: &str, now: i64) -> Result<(), String> {
        let peer = self
            .peers
            .get_mut(peer_id)
            .ok_or_else(|| "peer not found".to_string())?;
        if peer.status == PeerStatus::Revoked {
            return Err("revoked peer cannot be suspended".into());
        }
        peer.status = PeerStatus::Suspended;
        peer.updated_at = now.max(peer.created_at);
        Ok(())
    }

    pub fn revoke(&mut self, peer_id: &str, now: i64) -> Result<(), String> {
        let peer = self
            .peers
            .get_mut(peer_id)
            .ok_or_else(|| "peer not found".to_string())?;
        peer.status = PeerStatus::Revoked;
        peer.updated_at = now.max(peer.created_at);
        Ok(())
    }

    pub fn may_import_routes(&self, peer_id: &str) -> bool {
        self.peers
            .get(peer_id)
            .is_some_and(PeerRecord::may_import_routes)
    }

    pub fn may_export_routes(&self, peer_id: &str) -> bool {
        self.peers
            .get(peer_id)
            .is_some_and(PeerRecord::may_export_routes)
    }

    pub fn iter(&self) -> impl Iterator<Item = &PeerRecord> {
        self.peers.values()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerChallenge {
    pub challenge_id: Uuid,
    pub challenger_id: String,
    pub challenger_algorithm: String,
    pub challenger_public_key: String,
    pub challenger_signature: String,
    pub peer_id: String,
    pub nonce: String,
    pub protocol_version: u16,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerProof {
    pub challenge_id: Uuid,
    pub challenger_id: String,
    pub challenger_signature: String,
    pub peer_id: String,
    pub signature_algorithm: String,
    pub public_key: String,
    pub nonce: String,
    pub protocol_version: u16,
    pub issued_at: i64,
    pub expires_at: i64,
    pub signature: String,
}

#[derive(Serialize)]
struct PeerChallengePayload<'a> {
    domain: &'static str,
    challenge_id: Uuid,
    challenger_id: &'a str,
    challenger_algorithm: &'a str,
    challenger_public_key: &'a str,
    peer_id: &'a str,
    nonce: &'a str,
    protocol_version: u16,
    issued_at: i64,
    expires_at: i64,
}

/// A peer proof additionally signed over TLS exporter material from the
/// exact connection carrying the proof. The inner PeerProof still needs to
/// pass the one-time challenge verifier.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChannelBoundPeerProof {
    pub proof: PeerProof,
    pub exporter_binding: String,
    pub signature: String,
}

#[derive(Serialize)]
struct ChannelBoundPeerProofPayload<'a> {
    domain: &'static str,
    proof: &'a PeerProof,
    exporter_binding: &'a str,
}

impl ChannelBoundPeerProof {
    pub fn sign(
        proof: PeerProof,
        exporter_binding: &[u8],
        signer: &PeerSigningKey,
    ) -> Result<Self, String> {
        if proof.signature_algorithm != signer.algorithm()
            || proof.public_key != signer.public_key_hex()?
        {
            return Err("channel-binding signer does not match peer proof identity".into());
        }
        if exporter_binding.len() != 32 {
            return Err("TLS exporter binding must be exactly 32 bytes".into());
        }
        let mut bound = Self {
            proof,
            exporter_binding: hex::encode(exporter_binding),
            signature: String::new(),
        };
        let bytes = bound.signing_bytes()?;
        bound.signature = signer.sign_hex(&bytes)?;
        Ok(bound)
    }

    fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        serde_jcs::to_vec(&ChannelBoundPeerProofPayload {
            domain: "agent-internet-peer-channel-bound-proof-v1",
            proof: &self.proof,
            exporter_binding: &self.exporter_binding,
        })
        .map_err(|error| format!("could not canonicalize channel-bound proof: {error}"))
    }

    /// Verify that the signed proof belongs to the configured approved peer
    /// and to the exporter binding of this live TLS connection.
    pub fn verify(
        &self,
        peer: &PeerRecord,
        registry: &PeerCryptoRegistry,
        expected_exporter_binding: &[u8],
    ) -> Result<(), String> {
        if peer.status != PeerStatus::Approved
            || peer.peer_id != self.proof.peer_id
            || peer.signature_algorithm != self.proof.signature_algorithm
            || peer.public_key != self.proof.public_key
        {
            return Err("channel-bound proof does not match an approved configured peer".into());
        }
        if expected_exporter_binding.len() != 32 {
            return Err("expected TLS exporter binding must be exactly 32 bytes".into());
        }
        let supplied = hex::decode(&self.exporter_binding)
            .map_err(|_| "channel exporter binding must be hexadecimal".to_string())?;
        let difference = supplied.iter().zip(expected_exporter_binding.iter()).fold(
            supplied.len() ^ expected_exporter_binding.len(),
            |acc, (a, b)| acc | usize::from(a ^ b),
        );
        if difference != 0 {
            return Err("peer proof is bound to a different TLS connection".into());
        }
        let provider = registry.provider(&peer.signature_algorithm)?;
        let public_key = hex::decode(&peer.public_key)
            .map_err(|_| "configured peer public key must be hexadecimal".to_string())?;
        let signature = hex::decode(&self.signature)
            .map_err(|_| "channel-bound proof signature must be hexadecimal".to_string())?;
        provider.verify(&public_key, &self.signing_bytes()?, &signature)
    }
}

#[derive(Serialize)]
struct PeerProofPayload<'a> {
    domain: &'static str,
    challenge_id: Uuid,
    challenger_id: &'a str,
    challenger_signature: &'a str,
    peer_id: &'a str,
    signature_algorithm: &'a str,
    public_key: &'a str,
    nonce: &'a str,
    protocol_version: u16,
    issued_at: i64,
    expires_at: i64,
}

impl PeerChallenge {
    fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        serde_jcs::to_vec(&PeerChallengePayload {
            domain: "agent-internet-peer-challenge-v2",
            challenge_id: self.challenge_id,
            challenger_id: &self.challenger_id,
            challenger_algorithm: &self.challenger_algorithm,
            challenger_public_key: &self.challenger_public_key,
            peer_id: &self.peer_id,
            nonce: &self.nonce,
            protocol_version: self.protocol_version,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        })
        .map_err(|error| format!("could not canonicalize peer challenge: {error}"))
    }

    pub fn verify_issuer(
        &self,
        configured_peer: &PeerRecord,
        registry: &PeerCryptoRegistry,
    ) -> Result<(), String> {
        if configured_peer.peer_id != self.challenger_id
            || configured_peer.signature_algorithm != self.challenger_algorithm
            || configured_peer.public_key != self.challenger_public_key
            || configured_peer.status != PeerStatus::Approved
        {
            return Err("challenge issuer does not match an approved configured peer".into());
        }
        let provider = registry.provider(&self.challenger_algorithm)?;
        let bytes = self.signing_bytes()?;
        let signature = hex::decode(&self.challenger_signature)
            .map_err(|_| "challenge signature must be hexadecimal".to_string())?;
        let public_key = hex::decode(&self.challenger_public_key)
            .map_err(|_| "challenge public key must be hexadecimal".to_string())?;
        provider.verify(&public_key, &bytes, &signature)
    }
}

impl PeerProof {
    pub fn sign_with(challenge: &PeerChallenge, key: &PeerSigningKey) -> Result<Self, String> {
        let public_key = key.public_key_hex()?;
        let mut proof = Self {
            challenge_id: challenge.challenge_id,
            challenger_id: challenge.challenger_id.clone(),
            challenger_signature: challenge.challenger_signature.clone(),
            peer_id: challenge.peer_id.clone(),
            signature_algorithm: key.algorithm().to_string(),
            public_key,
            nonce: challenge.nonce.clone(),
            protocol_version: challenge.protocol_version,
            issued_at: challenge.issued_at,
            expires_at: challenge.expires_at,
            signature: String::new(),
        };
        let payload = PeerProofPayload {
            domain: "agent-internet-peer-proof-v2",
            challenge_id: proof.challenge_id,
            challenger_id: &proof.challenger_id,
            challenger_signature: &proof.challenger_signature,
            peer_id: &proof.peer_id,
            signature_algorithm: &proof.signature_algorithm,
            public_key: &proof.public_key,
            nonce: &proof.nonce,
            protocol_version: proof.protocol_version,
            issued_at: proof.issued_at,
            expires_at: proof.expires_at,
        };
        let bytes = serde_jcs::to_vec(&payload)
            .map_err(|error| format!("could not canonicalize peer proof: {error}"))?;
        proof.signature = key.sign_hex(&bytes)?;
        Ok(proof)
    }

    /// Compatibility helper for callers using the original Ed25519 key type.
    pub fn sign(challenge: &PeerChallenge, key: &SigningKey) -> Result<Self, String> {
        let registry = PeerCryptoRegistry::with_ed25519();
        let signer = PeerSigningKey::from_secret(&registry, "ed25519", key.to_bytes().to_vec())?;
        Self::sign_with(challenge, &signer)
    }
}

/// Tracks one-time challenges issued by this node. A challenge is consumed
/// on the first verification attempt, including a failed attempt.
#[derive(Debug, Default)]
pub struct PeerAuthenticator {
    pending: HashMap<Uuid, PeerChallenge>,
}

impl PeerAuthenticator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn issue_challenge(
        &mut self,
        challenger_id: &str,
        challenger_signer: &PeerSigningKey,
        peer: &PeerRecord,
        now: i64,
    ) -> Result<PeerChallenge, String> {
        peer.validate()?;
        if now < 0 {
            return Err("challenge issue time must be non-negative".into());
        }
        if peer.status != PeerStatus::Approved {
            return Err("only an approved peer can be challenged".into());
        }
        if challenger_id.trim().is_empty() || challenger_id.len() > 128 {
            return Err("challenger_id must contain 1 to 128 characters".into());
        }
        self.pending
            .retain(|_, challenge| challenge.expires_at > now);
        if self.pending.len() >= MAX_PENDING_PEER_CHALLENGES {
            return Err("too many pending peer challenges".into());
        }

        let mut nonce = Uuid::new_v4().as_bytes().to_vec();
        nonce.extend_from_slice(Uuid::new_v4().as_bytes());
        let mut challenge = PeerChallenge {
            challenge_id: Uuid::new_v4(),
            challenger_id: challenger_id.to_string(),
            challenger_algorithm: challenger_signer.algorithm().to_string(),
            challenger_public_key: challenger_signer.public_key_hex()?,
            challenger_signature: String::new(),
            peer_id: peer.peer_id.clone(),
            nonce: hex::encode(nonce),
            protocol_version: PEER_PROTOCOL_VERSION,
            issued_at: now,
            expires_at: now.saturating_add(PEER_CHALLENGE_TTL_SECS),
        };
        let bytes = challenge.signing_bytes()?;
        challenge.challenger_signature = challenger_signer.sign_hex(&bytes)?;
        self.pending
            .insert(challenge.challenge_id, challenge.clone());
        Ok(challenge)
    }

    pub fn respond_to_challenge(
        challenge: &PeerChallenge,
        local_peer_id: &str,
        local_signer: &PeerSigningKey,
        challenger_record: &PeerRecord,
        registry: &PeerCryptoRegistry,
        now: i64,
    ) -> Result<PeerProof, String> {
        if challenge.peer_id != local_peer_id {
            return Err("challenge is addressed to a different peer identity".into());
        }
        if now < challenge.issued_at || now >= challenge.expires_at {
            return Err("peer challenge is not currently valid".into());
        }
        if challenge.expires_at.saturating_sub(challenge.issued_at) != PEER_CHALLENGE_TTL_SECS {
            return Err("peer challenge lifetime is invalid".into());
        }
        challenge.verify_issuer(challenger_record, registry)?;
        PeerProof::sign_with(challenge, local_signer)
    }

    pub fn verify_response(
        &mut self,
        proof: &PeerProof,
        peer: &PeerRecord,
        registry: &PeerCryptoRegistry,
        now: i64,
    ) -> Result<(), String> {
        let challenge = self
            .pending
            .remove(&proof.challenge_id)
            .ok_or_else(|| "peer challenge is unknown or has already been used".to_string())?;

        if peer.status != PeerStatus::Approved {
            return Err("peer is not approved".into());
        }
        if proof.peer_id != peer.peer_id || challenge.peer_id != peer.peer_id {
            return Err("peer identity does not match the configured peer".into());
        }
        if proof.public_key != peer.public_key
            || proof.signature_algorithm != peer.signature_algorithm
        {
            return Err(
                "peer proof key or algorithm does not match the configured identity".into(),
            );
        }
        if proof.challenge_id != challenge.challenge_id
            || proof.challenger_id != challenge.challenger_id
            || proof.challenger_signature != challenge.challenger_signature
            || proof.peer_id != challenge.peer_id
            || proof.nonce != challenge.nonce
            || proof.protocol_version != challenge.protocol_version
            || proof.issued_at != challenge.issued_at
            || proof.expires_at != challenge.expires_at
        {
            return Err("peer proof does not match the issued challenge".into());
        }
        if now < challenge.issued_at {
            return Err("local clock is earlier than the challenge issue time".into());
        }
        if now >= challenge.expires_at {
            return Err("peer challenge has expired".into());
        }
        let provider = registry.provider(&proof.signature_algorithm)?;
        let payload = PeerProofPayload {
            domain: "agent-internet-peer-proof-v2",
            challenge_id: proof.challenge_id,
            challenger_id: &proof.challenger_id,
            challenger_signature: &proof.challenger_signature,
            peer_id: &proof.peer_id,
            signature_algorithm: &proof.signature_algorithm,
            public_key: &proof.public_key,
            nonce: &proof.nonce,
            protocol_version: proof.protocol_version,
            issued_at: proof.issued_at,
            expires_at: proof.expires_at,
        };
        let bytes = serde_jcs::to_vec(&payload)
            .map_err(|error| format!("could not canonicalize peer proof: {error}"))?;
        let signature = hex::decode(&proof.signature)
            .map_err(|_| "peer proof signature must be hexadecimal".to_string())?;
        let public_key = hex::decode(&proof.public_key)
            .map_err(|_| "peer public key must be hexadecimal".to_string())?;
        provider.verify(&public_key, &bytes, &signature)
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_crypto::{PeerCryptoRegistry, PeerSigningKey};

    fn challenger() -> PeerSigningKey {
        let registry = PeerCryptoRegistry::with_ed25519();
        PeerSigningKey::from_secret(&registry, "ed25519", vec![88u8; 32]).unwrap()
    }

    fn peer(key: &SigningKey, status: PeerStatus) -> PeerRecord {
        PeerRecord {
            peer_id: "node-b".into(),
            signature_algorithm: "ed25519".into(),
            public_key: hex::encode(key.verifying_key().to_bytes()),
            endpoint: "https://node-b.example.test".into(),
            status,
            permissions: PeerPermissions::default(),
            max_imported_routes: 500,
            created_at: 100,
            updated_at: 100,
        }
    }

    #[test]
    fn channel_bound_proof_rejects_exporter_mismatch_and_tampering() {
        let registry = PeerCryptoRegistry::with_ed25519();
        let signing = PeerSigningKey::from_secret(&registry, "ed25519", vec![91; 32]).unwrap();
        let peer = PeerRecord {
            peer_id: "node-b".into(),
            signature_algorithm: "ed25519".into(),
            public_key: signing.public_key_hex().unwrap(),
            endpoint: "https://node-b.example.test".into(),
            status: PeerStatus::Approved,
            permissions: PeerPermissions::default(),
            max_imported_routes: 10,
            created_at: 1,
            updated_at: 1,
        };
        let proof = PeerProof {
            challenge_id: Uuid::new_v4(),
            challenger_id: "node-a".into(),
            challenger_signature: "00".into(),
            peer_id: "node-b".into(),
            signature_algorithm: "ed25519".into(),
            public_key: peer.public_key.clone(),
            nonce: "01".into(),
            protocol_version: PEER_PROTOCOL_VERSION,
            issued_at: 10,
            expires_at: 70,
            signature: "00".into(),
        };
        let binding = [0x5a; 32];
        let bound = ChannelBoundPeerProof::sign(proof, &binding, &signing).unwrap();
        bound.verify(&peer, &registry, &binding).unwrap();
        assert!(bound.verify(&peer, &registry, &[0x6b; 32]).is_err());

        let mut tampered = bound.clone();
        tampered.proof.peer_id = "node-c".into();
        assert!(tampered.verify(&peer, &registry, &binding).is_err());
    }

    #[test]
    fn old_peer_permission_payloads_default_agent_descriptor_permissions_to_false() {
        let permissions: PeerPermissions = serde_json::from_value(serde_json::json!({
            "import_routes": true,
            "export_routes": false,
            "membership_gossip": true
        }))
        .unwrap();
        assert!(permissions.import_routes);
        assert!(!permissions.export_routes);
        assert!(permissions.membership_gossip);
        assert!(!permissions.import_agent_descriptors);
        assert!(!permissions.export_agent_descriptors);

        let defaults = PeerPermissions::default();
        assert!(!defaults.import_agent_descriptors);
        assert!(!defaults.export_agent_descriptors);
    }

    #[test]
    fn peer_registry_enforces_approval_permissions_and_key_continuity() {
        let key = SigningKey::from_bytes(&[71u8; 32]);
        let other_key = SigningKey::from_bytes(&[72u8; 32]);
        let mut peers = PeerRegistry::new();
        peers.insert(peer(&key, PeerStatus::Pending)).unwrap();
        assert!(!peers.may_import_routes("node-b"));
        peers.approve("node-b", 110).unwrap();
        assert!(peers.may_import_routes("node-b"));
        assert!(peers.may_export_routes("node-b"));

        let mut replacement = peer(&other_key, PeerStatus::Approved);
        replacement.updated_at = 120;
        assert!(
            peers
                .insert(replacement)
                .unwrap_err()
                .contains("cannot be changed")
        );

        let mut algorithm_change = peer(&key, PeerStatus::Approved);
        algorithm_change.signature_algorithm = "ml-dsa-65".into();
        algorithm_change.updated_at = 121;
        assert!(
            peers
                .insert(algorithm_change)
                .unwrap_err()
                .contains("signature algorithm")
        );

        peers.suspend("node-b", 130).unwrap();
        assert!(!peers.may_import_routes("node-b"));
        peers.revoke("node-b", 140).unwrap();
        assert!(peers.approve("node-b", 150).is_err());
    }

    #[test]
    fn peer_registry_enforces_configured_peer_limit() {
        let key = SigningKey::from_bytes(&[70u8; 32]);
        let mut peers = PeerRegistry::new();
        for index in 0..MAX_CONFIGURED_PEERS {
            let mut record = peer(&key, PeerStatus::Pending);
            record.peer_id = format!("node-{index}");
            peers.insert(record).unwrap();
        }
        let mut extra = peer(&key, PeerStatus::Pending);
        extra.peer_id = "node-over-limit".into();
        assert!(peers.insert(extra).unwrap_err().contains("limit"));
    }

    #[test]
    fn challenge_response_proves_configured_peer_key_and_is_one_time() {
        let peer_key = SigningKey::from_bytes(&[74u8; 32]);
        let peer = peer(&peer_key, PeerStatus::Approved);
        let mut auth = PeerAuthenticator::new();
        let challenge = auth
            .issue_challenge("node-a", &challenger(), &peer, 1_000)
            .unwrap();
        let proof = PeerProof::sign(&challenge, &peer_key).unwrap();

        assert_eq!(challenge.expires_at, 1_000 + PEER_CHALLENGE_TTL_SECS);
        assert!(
            auth.verify_response(&proof, &peer, &PeerCryptoRegistry::with_ed25519(), 1_001)
                .is_ok()
        );
        assert_eq!(auth.pending_count(), 0);
        assert!(
            auth.verify_response(&proof, &peer, &PeerCryptoRegistry::with_ed25519(), 1_002)
                .is_err()
        );
    }

    #[test]
    fn challenge_rejects_wrong_key_expiry_and_unapproved_peers() {
        let peer_key = SigningKey::from_bytes(&[75u8; 32]);
        let attacker_key = SigningKey::from_bytes(&[76u8; 32]);
        let approved = peer(&peer_key, PeerStatus::Approved);
        let mut auth = PeerAuthenticator::new();

        let challenge = auth
            .issue_challenge("node-a", &challenger(), &approved, 2_000)
            .unwrap();
        let wrong_proof = PeerProof::sign(&challenge, &attacker_key).unwrap();
        assert!(
            auth.verify_response(
                &wrong_proof,
                &approved,
                &PeerCryptoRegistry::with_ed25519(),
                2_001
            )
            .is_err()
        );

        let challenge = auth
            .issue_challenge("node-a", &challenger(), &approved, 3_000)
            .unwrap();
        let proof = PeerProof::sign(&challenge, &peer_key).unwrap();
        assert!(
            auth.verify_response(
                &proof,
                &approved,
                &PeerCryptoRegistry::with_ed25519(),
                3_061
            )
            .unwrap_err()
            .contains("expired")
        );

        let pending = peer(&peer_key, PeerStatus::Pending);
        assert!(
            auth.issue_challenge("node-a", &challenger(), &pending, 4_000)
                .is_err()
        );
    }

    #[test]
    fn challenge_proof_is_bound_to_challenger_and_protocol() {
        let peer_key = SigningKey::from_bytes(&[77u8; 32]);
        let approved = peer(&peer_key, PeerStatus::Approved);
        let mut auth = PeerAuthenticator::new();
        let mut challenge = auth
            .issue_challenge("node-a", &challenger(), &approved, 5_000)
            .unwrap();
        challenge.challenger_id = "node-attacker".into();
        let proof = PeerProof::sign(&challenge, &peer_key).unwrap();
        assert!(
            auth.verify_response(
                &proof,
                &approved,
                &PeerCryptoRegistry::with_ed25519(),
                5_001
            )
            .is_err()
        );
    }
}
