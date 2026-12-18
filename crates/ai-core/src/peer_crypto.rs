use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use std::{collections::HashMap, sync::Arc};

/// Pluggable peer-signature backend. Algorithm identifiers are carried in
/// peer records and handshake messages; implementations can add PQ schemes
/// without changing the handshake state machine.
pub trait PeerSignatureProvider: Send + Sync {
    fn algorithm(&self) -> &'static str;
    fn public_key(&self, secret: &[u8]) -> Result<Vec<u8>, String>;
    fn sign(&self, secret: &[u8], message: &[u8]) -> Result<Vec<u8>, String>;
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String>;
}

#[derive(Default, Clone)]
pub struct PeerCryptoRegistry {
    providers: HashMap<String, Arc<dyn PeerSignatureProvider>>,
}

impl PeerCryptoRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_ed25519() -> Self {
        let mut registry = Self::new();
        registry.register(Arc::new(Ed25519Provider));
        registry
    }

    pub fn register(&mut self, provider: Arc<dyn PeerSignatureProvider>) {
        self.providers
            .insert(provider.algorithm().to_string(), provider);
    }

    pub fn provider(&self, algorithm: &str) -> Result<Arc<dyn PeerSignatureProvider>, String> {
        self.providers
            .get(algorithm)
            .cloned()
            .ok_or_else(|| format!("unsupported peer signature algorithm: {algorithm}"))
    }

    pub fn algorithms(&self) -> Vec<String> {
        let mut algorithms: Vec<_> = self.providers.keys().cloned().collect();
        algorithms.sort();
        algorithms
    }
}

pub struct PeerSigningKey {
    algorithm: String,
    secret: Vec<u8>,
    provider: Arc<dyn PeerSignatureProvider>,
}

impl PeerSigningKey {
    pub fn from_secret(
        registry: &PeerCryptoRegistry,
        algorithm: &str,
        secret: Vec<u8>,
    ) -> Result<Self, String> {
        let provider = registry.provider(algorithm)?;
        // Validate the secret and ensure the provider can derive a public key.
        provider.public_key(&secret)?;
        Ok(Self {
            algorithm: algorithm.to_string(),
            secret,
            provider,
        })
    }

    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    pub fn public_key(&self) -> Result<Vec<u8>, String> {
        self.provider.public_key(&self.secret)
    }

    pub fn public_key_hex(&self) -> Result<String, String> {
        Ok(hex::encode(self.public_key()?))
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.provider.sign(&self.secret, message)
    }

    pub fn sign_hex(&self, message: &[u8]) -> Result<String, String> {
        Ok(hex::encode(self.sign(message)?))
    }
}

pub struct Ed25519Provider;

impl PeerSignatureProvider for Ed25519Provider {
    fn algorithm(&self) -> &'static str {
        "ed25519"
    }

    fn public_key(&self, secret: &[u8]) -> Result<Vec<u8>, String> {
        let seed: [u8; 32] = secret
            .try_into()
            .map_err(|_| "Ed25519 private seed must be exactly 32 bytes".to_string())?;
        Ok(SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes()
            .to_vec())
    }

    fn sign(&self, secret: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
        let seed: [u8; 32] = secret
            .try_into()
            .map_err(|_| "Ed25519 private seed must be exactly 32 bytes".to_string())?;
        Ok(SigningKey::from_bytes(&seed)
            .sign(message)
            .to_bytes()
            .to_vec())
    }

    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
        let key_bytes: [u8; 32] = public_key
            .try_into()
            .map_err(|_| "Ed25519 public key must be exactly 32 bytes".to_string())?;
        let key = VerifyingKey::from_bytes(&key_bytes)
            .map_err(|_| "invalid Ed25519 public key".to_string())?;
        let signature_bytes: [u8; 64] = signature
            .try_into()
            .map_err(|_| "Ed25519 signature must be exactly 64 bytes".to_string())?;
        let signature = ed25519_dalek::Signature::from_bytes(&signature_bytes);
        key.verify(message, &signature)
            .map_err(|_| "peer signature verification failed".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_selects_algorithm_and_rejects_unknown_provider() {
        let registry = PeerCryptoRegistry::with_ed25519();
        assert_eq!(registry.algorithms(), vec!["ed25519"]);
        assert!(registry.provider("ml-dsa-65").is_err());
    }

    #[test]
    fn ed25519_provider_signs_and_verifies() {
        let registry = PeerCryptoRegistry::with_ed25519();
        let key = PeerSigningKey::from_secret(&registry, "ed25519", vec![7; 32]).unwrap();
        let message = b"peer-authentication-test";
        let signature = key.sign(message).unwrap();
        let provider = registry.provider("ed25519").unwrap();
        provider
            .verify(&key.public_key().unwrap(), message, &signature)
            .unwrap();
        assert!(
            provider
                .verify(&key.public_key().unwrap(), b"different", &signature)
                .is_err()
        );
    }
}
