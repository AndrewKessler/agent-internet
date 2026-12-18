use ed25519_dalek::SigningKey;
use crate::peer_crypto::{PeerCryptoRegistry, PeerSigningKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::routing::SignedRouteAnnouncement;

pub const MAX_ROUTE_HOPS: usize = 32;

/// A forwarding operator's signature over the route and all preceding hops.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignedRouteHop {
    pub peer_id: String,
    #[serde(default = "default_hop_signature_algorithm")]
    pub signature_algorithm: String,
    pub peer_public_key: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignedRouteEnvelope {
    pub announcement: SignedRouteAnnouncement,
    /// Ordered forwarding chain. The origin is authenticated by the
    /// announcement; each subsequent operator signs the preceding chain.
    pub hops: Vec<SignedRouteHop>,
}

#[derive(Serialize)]
struct HopSigningPayload {
    route_id: Uuid,
    origin_id: String,
    announcement_signature: String,
    previous_hops: Vec<SignedRouteHop>,
    peer_id: String,
    signature_algorithm: String,
    peer_public_key: String,
}

fn default_hop_signature_algorithm() -> String { "ed25519".into() }

impl SignedRouteEnvelope {
    pub fn from_origin(announcement: SignedRouteAnnouncement) -> Result<Self, String> {
        announcement.verify()?;
        Ok(Self {
            announcement,
            hops: Vec::new(),
        })
    }

    /// Compatibility helper for Ed25519 forwarding keys.
    pub fn append_hop(&self, peer_id: &str, key: &SigningKey) -> Result<Self, String> {
        let registry = PeerCryptoRegistry::with_builtin_providers();
        let signer = PeerSigningKey::from_secret(&registry, "ed25519", key.to_bytes().to_vec())?;
        self.append_hop_with(peer_id, &signer)
    }

    /// Append this operator using the configured signature provider.
    pub fn append_hop_with(
        &self,
        peer_id: &str,
        key: &PeerSigningKey,
    ) -> Result<Self, String> {
        self.verify()?;
        if peer_id.trim().is_empty() || peer_id.len() > 128 {
            return Err("peer_id must contain 1 to 128 characters".into());
        }
        if peer_id == self.announcement.announcement.origin_id {
            return Err("origin cannot be repeated in the forwarding path".into());
        }
        if self.hops.len() >= MAX_ROUTE_HOPS {
            return Err("route forwarding path exceeds maximum hop count".into());
        }
        if self.hops.iter().any(|hop| hop.peer_id == peer_id) {
            return Err("peer already appears in the forwarding path".into());
        }

        let peer_public_key = key.public_key_hex()?;
        let payload = HopSigningPayload {
            route_id: self.announcement.announcement.route_id,
            origin_id: self.announcement.announcement.origin_id.clone(),
            announcement_signature: self.announcement.signature.clone(),
            previous_hops: self.hops.clone(),
            peer_id: peer_id.to_string(),
            signature_algorithm: key.algorithm().to_string(),
            peer_public_key: peer_public_key.clone(),
        };
        let bytes = serde_jcs::to_vec(&payload)
            .map_err(|error| format!("could not canonicalize route hop: {error}"))?;
        let signature = key.sign_hex(&bytes)?;

        let mut forwarded = self.clone();
        forwarded.hops.push(SignedRouteHop {
            peer_id: peer_id.to_string(),
            signature_algorithm: key.algorithm().to_string(),
            peer_public_key,
            signature,
        });
        Ok(forwarded)
    }

    pub fn verify(&self) -> Result<(), String> {
        self.announcement.verify()?;
        if self.hops.len() > MAX_ROUTE_HOPS {
            return Err("route forwarding path exceeds maximum hop count".into());
        }

        let origin_id = &self.announcement.announcement.origin_id;
        let mut seen = std::collections::HashSet::new();
        seen.insert(origin_id.as_str());

        for (index, hop) in self.hops.iter().enumerate() {
            if hop.peer_id.trim().is_empty() || hop.peer_id.len() > 128 {
                return Err("forwarding peer ID must contain 1 to 128 characters".into());
            }
            if !seen.insert(hop.peer_id.as_str()) {
                return Err("route forwarding path contains a loop".into());
            }

            let registry = PeerCryptoRegistry::with_builtin_providers();
            let provider = registry.provider(&hop.signature_algorithm)?;
            let public_key_bytes = hex::decode(&hop.peer_public_key)
                .map_err(|_| "peer public key must be hexadecimal".to_string())?;
            let signature_bytes = hex::decode(&hop.signature)
                .map_err(|_| "hop signature must be hexadecimal".to_string())?;
            let payload = HopSigningPayload {
                route_id: self.announcement.announcement.route_id,
                origin_id: origin_id.clone(),
                announcement_signature: self.announcement.signature.clone(),
                previous_hops: self.hops[..index].to_vec(),
                peer_id: hop.peer_id.clone(),
                signature_algorithm: hop.signature_algorithm.clone(),
                peer_public_key: hop.peer_public_key.clone(),
            };
            let bytes = serde_jcs::to_vec(&payload)
                .map_err(|error| format!("could not canonicalize route hop: {error}"))?;
            provider.verify(&public_key_bytes, &bytes, &signature_bytes)?;
        }
        Ok(())
    }

    /// Validate freshness and reject an envelope that has already traversed
    /// the receiving operator. Peer allow-list/trust checks remain a caller duty.
    pub fn validate_for(&self, receiver_id: &str, now: i64) -> Result<(), String> {
        self.announcement.validate_at(now)?;
        self.verify()?;
        if receiver_id.trim().is_empty() {
            return Err("receiver_id must not be empty".into());
        }
        if receiver_id == self.announcement.announcement.origin_id
            || self.hops.iter().any(|hop| hop.peer_id == receiver_id)
        {
            return Err("route forwarding path already contains this receiver".into());
        }
        Ok(())
    }

    /// The direct advertiser is the last forwarding hop, or the origin when
    /// the route has not yet been forwarded. The caller must compare this
    /// identity/key with its configured peer record.
    pub fn immediate_advertiser(&self) -> (&str, &str, &str) {
        match self.hops.last() {
            Some(hop) => (&hop.peer_id, &hop.signature_algorithm, &hop.peer_public_key),
            None => (
                &self.announcement.announcement.origin_id,
                &self.announcement.announcement.origin_signature_algorithm,
                &self.announcement.announcement.origin_public_key,
            ),
        }
    }
}

fn decode_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(value).map_err(|_| format!("{label} must be hexadecimal"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be exactly {} bytes", N))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::{RouteAnnouncement, SignedRouteAnnouncement};
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    fn origin_announcement(key: &SigningKey, now: i64) -> SignedRouteAnnouncement {
        let announcement = RouteAnnouncement {
            route_id: Uuid::from_u128(900),
            service_name: "weather.lookup".into(),
            endpoint: "https://origin.example.test/mcp".into(),
            capabilities: vec!["weather".into()],
            constraints: json!({"region":"global"}),
            origin_id: "origin".into(),
            origin_signature_algorithm: "ed25519".into(),
            origin_public_key: hex::encode(key.verifying_key().to_bytes()),
            sequence: 1,
            issued_at: now,
            expires_at: now + 3600,
        };
        SignedRouteAnnouncement::sign(announcement, key).unwrap()
    }


    #[test]
    fn ml_dsa_65_route_origin_and_forwarding_hop_verify() {
        let registry = PeerCryptoRegistry::with_builtin_providers();
        let origin = PeerSigningKey::from_secret(&registry, "ml-dsa-65", vec![0x51; 32]).unwrap();
        let relay = PeerSigningKey::from_secret(&registry, "ml-dsa-65", vec![0x52; 32]).unwrap();
        let now = 1_800_000_000;
        let announcement = RouteAnnouncement {
            route_id: Uuid::from_u128(901),
            service_name: "pq.weather".into(),
            endpoint: "https://pq-origin.example.test/mcp".into(),
            capabilities: vec!["weather".into()],
            constraints: json!({}),
            origin_id: "pq-origin".into(),
            origin_signature_algorithm: "ml-dsa-65".into(),
            origin_public_key: origin.public_key_hex().unwrap(),
            sequence: 1,
            issued_at: now,
            expires_at: now + 3600,
        };
        let signed = SignedRouteAnnouncement::sign_with(announcement, &origin).unwrap();
        let envelope = SignedRouteEnvelope::from_origin(signed)
            .unwrap()
            .append_hop_with("pq-relay", &relay)
            .unwrap();
        assert!(envelope.validate_for("pq-receiver", now).is_ok());
        assert_eq!(envelope.immediate_advertiser().1, "ml-dsa-65");
    }

    #[test]
    fn forwarding_chain_verifies_and_rejects_a_receiver_already_in_the_path() {
        let now = 1_800_000_000;
        let origin_key = SigningKey::from_bytes(&[51u8; 32]);
        let peer_b_key = SigningKey::from_bytes(&[52u8; 32]);
        let peer_c_key = SigningKey::from_bytes(&[53u8; 32]);
        let route = SignedRouteEnvelope::from_origin(origin_announcement(&origin_key, now))
            .unwrap()
            .append_hop("peer-b", &peer_b_key)
            .unwrap()
            .append_hop("peer-c", &peer_c_key)
            .unwrap();

        assert!(route.verify().is_ok());
        assert!(route.validate_for("peer-d", now).is_ok());
        assert!(route.validate_for("peer-b", now).is_err());
        assert_eq!(route.immediate_advertiser().0, "peer-c");
    }

    #[test]
    fn forwarding_chain_detects_tampered_hops() {
        let now = 1_800_000_000;
        let origin_key = SigningKey::from_bytes(&[54u8; 32]);
        let peer_key = SigningKey::from_bytes(&[55u8; 32]);
        let mut route = SignedRouteEnvelope::from_origin(origin_announcement(&origin_key, now))
            .unwrap()
            .append_hop("peer-b", &peer_key)
            .unwrap();

        route.hops[0].peer_id = "peer-attacker".into();
        assert!(route.verify().is_err());
    }

    #[test]
    fn forwarding_chain_rejects_duplicate_peers() {
        let now = 1_800_000_000;
        let origin_key = SigningKey::from_bytes(&[56u8; 32]);
        let peer_key = SigningKey::from_bytes(&[57u8; 32]);
        let route = SignedRouteEnvelope::from_origin(origin_announcement(&origin_key, now))
            .unwrap()
            .append_hop("peer-b", &peer_key)
            .unwrap();
        assert!(route.append_hop("peer-b", &peer_key).is_err());
        assert!(route.append_hop("origin", &origin_key).is_err());
    }
}
