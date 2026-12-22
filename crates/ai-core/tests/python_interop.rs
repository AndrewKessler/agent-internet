use ai_core::{agent_descriptor::SignedAgentDescriptor, peer_crypto::PeerCryptoRegistry};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vector {
    algorithm: String,
    canonical_hex: String,
    signed: SignedAgentDescriptor,
}

#[test]
fn verifies_python_sdk_signatures_and_canonical_bytes() {
    let Ok(path) = std::env::var("AI_INTEROP_PYTHON_VECTORS") else {
        // The fixture is generated in the dedicated cross-language CI job.
        // Keep ordinary workspace test runs independent of generated files.
        return;
    };
    let vectors: Vec<Vector> =
        serde_json::from_slice(&std::fs::read(path).expect("read Python vectors"))
            .expect("parse Python vectors");
    let registry = PeerCryptoRegistry::with_builtin_providers();

    assert_eq!(vectors.len(), 2);
    for vector in vectors {
        assert_eq!(vector.algorithm, vector.signed.signature_algorithm);
        let canonical = serde_jcs::to_vec(&vector.signed.descriptor).unwrap();
        assert_eq!(hex::encode(canonical), vector.canonical_hex);
        vector.signed.verify(&registry).unwrap();
    }
}
