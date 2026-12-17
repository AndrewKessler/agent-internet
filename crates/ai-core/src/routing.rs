use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

pub const MAX_ROUTE_TTL_SECS: i64 = 24 * 60 * 60;
pub const MAX_CLOCK_SKEW_SECS: i64 = 5 * 60;

/// Origin-signed statement that an operator can serve a named service.
/// route_id remains stable across refreshes; sequence orders updates.
/// Forwarding metadata is intentionally separate from this origin statement.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RouteAnnouncement {
    pub route_id: Uuid,
    pub service_name: String,
    pub endpoint: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default = "empty_object")]
    pub constraints: Value,
    pub origin_id: String,
    pub origin_public_key: String,
    pub sequence: u64,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignedRouteAnnouncement {
    pub announcement: RouteAnnouncement,
    pub signature: String,
}

impl SignedRouteAnnouncement {
    pub fn sign(announcement: RouteAnnouncement, key: &SigningKey) -> Result<Self, String> {
        verify_origin_key(&announcement.origin_public_key, key)?;
        let bytes = serde_jcs::to_vec(&announcement)
            .map_err(|error| format!("could not canonicalize route announcement: {error}"))?;
        let signature = key.sign(&bytes);
        Ok(Self {
            announcement,
            signature: hex::encode(signature.to_bytes()),
        })
    }

    pub fn verify(&self) -> Result<(), String> {
        let key = decode_verifying_key(&self.announcement.origin_public_key)?;
        let signature = decode_signature(&self.signature)?;
        let bytes = serde_jcs::to_vec(&self.announcement)
            .map_err(|error| format!("could not canonicalize route announcement: {error}"))?;
        key.verify(&bytes, &signature)
            .map_err(|_| "route announcement signature verification failed".to_string())
    }

    pub fn validate_at(&self, now: i64) -> Result<(), String> {
        self.verify()?;
        let route = &self.announcement;
        if route.service_name.trim().is_empty() || route.service_name.len() > 253 {
            return Err("service_name must contain 1 to 253 characters".into());
        }
        if route.endpoint.trim().is_empty() {
            return Err("endpoint must not be empty".into());
        }
        if route.origin_id.trim().is_empty() || route.origin_id.len() > 128 {
            return Err("origin_id must contain 1 to 128 characters".into());
        }
        if route.sequence == 0 {
            return Err("route sequence must be greater than zero".into());
        }
        if route.issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err("route announcement issue time is too far in the future".into());
        }
        if route.expires_at <= route.issued_at {
            return Err("route expiry must be later than issue time".into());
        }
        if route.expires_at.saturating_sub(route.issued_at) > MAX_ROUTE_TTL_SECS {
            return Err("route lifetime exceeds the maximum allowed TTL".into());
        }
        if route.expires_at <= now {
            return Err("route announcement has expired".into());
        }
        if !route.constraints.is_object() {
            return Err("route constraints must be a JSON object".into());
        }
        if route.capabilities.iter().any(|item| item.trim().is_empty()) {
            return Err("route capabilities must not contain empty values".into());
        }
        Ok(())
    }
}

/// Origin-signed statement withdrawing a previously announced route.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RouteWithdrawal {
    pub route_id: Uuid,
    pub service_name: String,
    pub origin_id: String,
    pub origin_public_key: String,
    pub sequence: u64,
    pub withdrawn_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignedRouteWithdrawal {
    pub withdrawal: RouteWithdrawal,
    pub signature: String,
}

impl SignedRouteWithdrawal {
    pub fn sign(withdrawal: RouteWithdrawal, key: &SigningKey) -> Result<Self, String> {
        verify_origin_key(&withdrawal.origin_public_key, key)?;
        let bytes = serde_jcs::to_vec(&withdrawal)
            .map_err(|error| format!("could not canonicalize route withdrawal: {error}"))?;
        let signature = key.sign(&bytes);
        Ok(Self {
            withdrawal,
            signature: hex::encode(signature.to_bytes()),
        })
    }

    pub fn verify(&self) -> Result<(), String> {
        let key = decode_verifying_key(&self.withdrawal.origin_public_key)?;
        let signature = decode_signature(&self.signature)?;
        let bytes = serde_jcs::to_vec(&self.withdrawal)
            .map_err(|error| format!("could not canonicalize route withdrawal: {error}"))?;
        key.verify(&bytes, &signature)
            .map_err(|_| "route withdrawal signature verification failed".to_string())
    }

    pub fn validate_at(&self, now: i64) -> Result<(), String> {
        self.verify()?;
        let withdrawal = &self.withdrawal;
        if withdrawal.service_name.trim().is_empty() || withdrawal.service_name.len() > 253 {
            return Err("service_name must contain 1 to 253 characters".into());
        }
        if withdrawal.origin_id.trim().is_empty() || withdrawal.origin_id.len() > 128 {
            return Err("origin_id must contain 1 to 128 characters".into());
        }
        if withdrawal.sequence == 0 {
            return Err("withdrawal sequence must be greater than zero".into());
        }
        if withdrawal.withdrawn_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err("withdrawal time is too far in the future".into());
        }
        Ok(())
    }
}

fn empty_object() -> Value {
    Value::Object(Default::default())
}

fn decode_verifying_key(value: &str) -> Result<VerifyingKey, String> {
    let bytes = decode_hex::<32>(value, "origin public key")?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| "invalid Ed25519 origin public key".into())
}

fn decode_signature(value: &str) -> Result<Signature, String> {
    let bytes = decode_hex::<64>(value, "signature")?;
    Ok(Signature::from_bytes(&bytes))
}

fn decode_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(value).map_err(|_| format!("{label} must be hexadecimal"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be exactly {} bytes", N))
}

fn verify_origin_key(origin_public_key: &str, key: &SigningKey) -> Result<(), String> {
    let expected = hex::encode(key.verifying_key().to_bytes());
    if origin_public_key != expected {
        return Err("signing key does not match origin_public_key".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn announcement(key: &SigningKey, now: i64) -> RouteAnnouncement {
        RouteAnnouncement {
            route_id: Uuid::from_u128(42),
            service_name: "weather.lookup".into(),
            endpoint: "https://weather.example.test/mcp".into(),
            capabilities: vec!["weather".into(), "forecast".into()],
            constraints: serde_json::json!({"region":"global"}),
            origin_id: "operator-a".into(),
            origin_public_key: hex::encode(key.verifying_key().to_bytes()),
            sequence: 1,
            issued_at: now,
            expires_at: now + 3600,
        }
    }

    #[test]
    fn signs_and_verifies_a_route_announcement() {
        let key = SigningKey::from_bytes(&[31u8; 32]);
        let now = 1_800_000_000;
        let signed = SignedRouteAnnouncement::sign(announcement(&key, now), &key).unwrap();
        assert!(signed.verify().is_ok());
        assert!(signed.validate_at(now + 1).is_ok());
    }

    #[test]
    fn rejects_a_tampered_route_announcement() {
        let key = SigningKey::from_bytes(&[32u8; 32]);
        let now = 1_800_000_000;
        let mut signed = SignedRouteAnnouncement::sign(announcement(&key, now), &key).unwrap();
        signed.announcement.endpoint = "https://attacker.example.test/mcp".into();
        assert!(signed.verify().is_err());
    }

    #[test]
    fn rejects_a_route_with_an_excessive_lifetime() {
        let key = SigningKey::from_bytes(&[33u8; 32]);
        let now = 1_800_000_000;
        let mut route = announcement(&key, now);
        route.expires_at = now + MAX_ROUTE_TTL_SECS + 1;
        let signed = SignedRouteAnnouncement::sign(route, &key).unwrap();
        assert!(
            signed
                .validate_at(now)
                .unwrap_err()
                .contains("maximum allowed TTL")
        );
    }

    #[test]
    fn rejects_signing_with_a_non_origin_key() {
        let origin = SigningKey::from_bytes(&[34u8; 32]);
        let other = SigningKey::from_bytes(&[35u8; 32]);
        let route = announcement(&origin, 1_800_000_000);
        assert!(SignedRouteAnnouncement::sign(route, &other).is_err());
    }

    #[test]
    fn signs_and_verifies_a_route_withdrawal() {
        let key = SigningKey::from_bytes(&[36u8; 32]);
        let withdrawal = RouteWithdrawal {
            route_id: Uuid::from_u128(42),
            service_name: "weather.lookup".into(),
            origin_id: "operator-a".into(),
            origin_public_key: hex::encode(key.verifying_key().to_bytes()),
            sequence: 2,
            withdrawn_at: 1_800_000_100,
        };
        let signed = SignedRouteWithdrawal::sign(withdrawal, &key).unwrap();
        assert!(signed.verify().is_ok());
        assert!(signed.validate_at(1_800_000_100).is_ok());
    }

    #[test]
    fn rejects_a_tampered_route_withdrawal() {
        let key = SigningKey::from_bytes(&[37u8; 32]);
        let withdrawal = RouteWithdrawal {
            route_id: Uuid::from_u128(42),
            service_name: "weather.lookup".into(),
            origin_id: "operator-a".into(),
            origin_public_key: hex::encode(key.verifying_key().to_bytes()),
            sequence: 2,
            withdrawn_at: 1_800_000_100,
        };
        let mut signed = SignedRouteWithdrawal::sign(withdrawal, &key).unwrap();
        signed.withdrawal.sequence = 3;
        assert!(signed.verify().is_err());
    }
}
