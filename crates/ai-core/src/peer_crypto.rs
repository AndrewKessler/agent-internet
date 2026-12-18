use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use ml_dsa::{
    B32, KeyInit, Keypair as MlDsaKeypair, MlDsa65, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
    signature::{Signer as MlDsaSigner, Verifier as MlDsaVerifier},
};
use std::{collections::HashMap, sync::Arc};
use zeroize::Zeroize;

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

    pub fn with_builtin_providers() -> Self {
        let mut registry = Self::with_ed25519();
        registry.register(Arc::new(MlDsa65Provider));
        registry
    }

    /// Build a registry containing exactly the explicitly allowed built-in
    /// algorithms. Unknown names fail closed.
    pub fn with_algorithms(algorithms: &[&str]) -> Result<Self, String> {
        let mut registry = Self::new();
        for algorithm in algorithms {
            match *algorithm {
                "ed25519" => registry.register(Arc::new(Ed25519Provider)),
                "ml-dsa-65" => registry.register(Arc::new(MlDsa65Provider)),
                other => return Err(format!("unsupported peer signature algorithm: {other}")),
            }
        }
        if registry.providers.is_empty() {
            return Err("at least one peer signature algorithm must be enabled".into());
        }
        Ok(registry)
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

impl Drop for PeerSigningKey {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl PeerSigningKey {
    pub fn from_secret(
        registry: &PeerCryptoRegistry,
        algorithm: &str,
        secret: Vec<u8>,
    ) -> Result<Self, String> {
        let provider = match registry.provider(algorithm) {
            Ok(provider) => provider,
            Err(error) => {
                let mut secret = secret;
                secret.zeroize();
                return Err(error);
            }
        };
        // Validate the secret and ensure the provider can derive a public key.
        if let Err(error) = provider.public_key(&secret) {
            let mut secret = secret;
            secret.zeroize();
            return Err(error);
        }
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

/// RustCrypto implementation of FIPS 204 ML-DSA-65 (NIST security category 3).
/// Private key material is represented by the 32-byte FIPS 204 seed.
pub struct MlDsa65Provider;

impl PeerSignatureProvider for MlDsa65Provider {
    fn algorithm(&self) -> &'static str {
        "ml-dsa-65"
    }

    fn public_key(&self, secret: &[u8]) -> Result<Vec<u8>, String> {
        let mut seed_bytes: [u8; 32] = secret
            .try_into()
            .map_err(|_| "ML-DSA-65 private seed must be exactly 32 bytes".to_string())?;
        let mut seed = B32::from(seed_bytes);
        seed_bytes.zeroize();
        let signing_key = MlDsaSigningKey::<MlDsa65>::from_seed(&seed);
        seed.as_mut_slice().zeroize();
        Ok(signing_key.verifying_key().encode().as_slice().to_vec())
    }

    fn sign(&self, secret: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
        let mut seed_bytes: [u8; 32] = secret
            .try_into()
            .map_err(|_| "ML-DSA-65 private seed must be exactly 32 bytes".to_string())?;
        let mut seed = B32::from(seed_bytes);
        seed_bytes.zeroize();
        let signing_key = MlDsaSigningKey::<MlDsa65>::from_seed(&seed);
        seed.as_mut_slice().zeroize();
        let signature = MlDsaSigner::try_sign(&signing_key, message)
            .map_err(|_| "ML-DSA-65 signing failed".to_string())?;
        Ok(signature.encode().as_slice().to_vec())
    }

    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
        let verifying_key = MlDsaVerifyingKey::<MlDsa65>::new_from_slice(public_key)
            .map_err(|_| "invalid ML-DSA-65 public key encoding".to_string())?;
        let signature = MlDsaSignature::<MlDsa65>::try_from(signature)
            .map_err(|_| "invalid ML-DSA-65 signature encoding".to_string())?;
        MlDsaVerifier::verify(&verifying_key, message, &signature)
            .map_err(|_| "ML-DSA-65 signature verification failed".to_string())
    }
}

pub struct Ed25519Provider;

impl PeerSignatureProvider for Ed25519Provider {
    fn algorithm(&self) -> &'static str {
        "ed25519"
    }

    fn public_key(&self, secret: &[u8]) -> Result<Vec<u8>, String> {
        let mut seed: [u8; 32] = secret
            .try_into()
            .map_err(|_| "Ed25519 private seed must be exactly 32 bytes".to_string())?;
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(key.verifying_key().to_bytes().to_vec())
    }

    fn sign(&self, secret: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
        let mut seed: [u8; 32] = secret
            .try_into()
            .map_err(|_| "Ed25519 private seed must be exactly 32 bytes".to_string())?;
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(key.sign(message).to_bytes().to_vec())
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
        assert_eq!(
            PeerCryptoRegistry::with_builtin_providers().algorithms(),
            vec!["ed25519", "ml-dsa-65"]
        );
        let pq_only = PeerCryptoRegistry::with_algorithms(&["ml-dsa-65"]).unwrap();
        assert_eq!(pq_only.algorithms(), vec!["ml-dsa-65"]);
        assert!(pq_only.provider("ed25519").is_err());
        assert!(PeerCryptoRegistry::with_algorithms(&["unknown"]).is_err());
    }

    #[test]
    fn ml_dsa_65_provider_signs_verifies_and_rejects_tampering() {
        let registry = PeerCryptoRegistry::with_builtin_providers();
        let key = PeerSigningKey::from_secret(&registry, "ml-dsa-65", vec![0x42; 32]).unwrap();
        let public_key = key.public_key().unwrap();
        let message = b"agent-internet-ml-dsa-65-test";
        let signature = key.sign(message).unwrap();

        assert_eq!(public_key.len(), 1952);
        assert_eq!(signature.len(), 3309);
        let provider = registry.provider("ml-dsa-65").unwrap();
        provider.verify(&public_key, message, &signature).unwrap();
        assert!(
            provider
                .verify(&public_key, b"tampered", &signature)
                .is_err()
        );

        let mut bad_signature = signature;
        bad_signature[0] ^= 1;
        assert!(
            provider
                .verify(&public_key, message, &bad_signature)
                .is_err()
        );
    }

    #[test]
    fn ml_dsa_65_rejects_invalid_seed_and_key_lengths() {
        let registry = PeerCryptoRegistry::with_builtin_providers();
        assert!(PeerSigningKey::from_secret(&registry, "ml-dsa-65", vec![1; 31]).is_err());
        let provider = registry.provider("ml-dsa-65").unwrap();
        assert!(provider.verify(&[0; 32], b"message", &[0; 64]).is_err());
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
