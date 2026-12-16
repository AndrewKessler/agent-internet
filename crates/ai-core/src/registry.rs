use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// The canonical, signed description of a discoverable service.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServiceRecord {
    pub id: Uuid,
    pub name: String,
    pub endpoint: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default = "empty_object")]
    pub constraints: Value,
    /// Ed25519 public key, encoded as lowercase hexadecimal.
    pub public_key: String,
}

fn empty_object() -> Value {
    Value::Object(Default::default())
}

/// A service record and its Ed25519 signature over the JSON serialization of `record`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedServiceRecord {
    pub record: ServiceRecord,
    /// Ed25519 signature, encoded as lowercase hexadecimal.
    pub signature: String,
}

impl SignedServiceRecord {
    pub fn verify(&self) -> Result<(), String> {
        let public_key = decode_hex::<32>(&self.record.public_key, "public key")?;
        let signature = decode_hex::<64>(&self.signature, "signature")?;
        let key = VerifyingKey::from_bytes(&public_key)
            .map_err(|_| "invalid Ed25519 public key".to_string())?;
        let signature = Signature::from_bytes(&signature);
        let message = serde_json::to_vec(&self.record)
            .map_err(|error| format!("could not serialize record: {error}"))?;
        key.verify(&message, &signature)
            .map_err(|_| "record signature verification failed".to_string())
    }
}

/// A signed request to revoke a previously registered service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Revocation {
    pub id: Uuid,
    pub public_key: String,
    pub revoked_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRevocation {
    pub revocation: Revocation,
    pub signature: String,
}

impl SignedRevocation {
    pub fn verify(&self) -> Result<(), String> {
        let public_key = decode_hex::<32>(&self.revocation.public_key, "public key")?;
        let signature = decode_hex::<64>(&self.signature, "signature")?;
        let key = VerifyingKey::from_bytes(&public_key)
            .map_err(|_| "invalid Ed25519 public key".to_string())?;
        let signature = Signature::from_bytes(&signature);
        let message = serde_json::to_vec(&self.revocation)
            .map_err(|error| format!("could not serialize revocation: {error}"))?;
        key.verify(&message, &signature)
            .map_err(|_| "revocation signature verification failed".to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryEntry {
    pub signed_record: SignedServiceRecord,
    pub registered_at: i64,
    pub updated_at: i64,
    pub revoked_at: Option<i64>,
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
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn verifies_a_valid_service_record() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let record = ServiceRecord {
            id: Uuid::new_v4(),
            name: "weather.lookup".into(),
            endpoint: "https://example.test/mcp".into(),
            capabilities: vec!["weather".into()],
            constraints: empty_object(),
            public_key: hex::encode(signing_key.verifying_key().to_bytes()),
        };
        let signature = signing_key.sign(&serde_json::to_vec(&record).unwrap());
        let signed = SignedServiceRecord {
            record,
            signature: hex::encode(signature.to_bytes()),
        };

        assert!(signed.verify().is_ok());
    }

    #[test]
    fn rejects_a_tampered_service_record() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut record = ServiceRecord {
            id: Uuid::new_v4(),
            name: "weather.lookup".into(),
            endpoint: "https://example.test/mcp".into(),
            capabilities: vec!["weather".into()],
            constraints: empty_object(),
            public_key: hex::encode(signing_key.verifying_key().to_bytes()),
        };
        let signature = signing_key.sign(&serde_json::to_vec(&record).unwrap());
        record.endpoint = "https://attacker.test/mcp".into();

        let signed = SignedServiceRecord {
            record,
            signature: hex::encode(signature.to_bytes()),
        };

        assert!(signed.verify().is_err());
    }
}
