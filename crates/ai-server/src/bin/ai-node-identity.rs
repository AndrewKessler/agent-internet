use ai_core::peer_crypto::{PeerCryptoRegistry, PeerSigningKey};
use serde::Serialize;
use std::{env, fs, process};
use zeroize::Zeroize;

#[derive(Debug, Serialize, PartialEq, Eq)]
struct NodeIdentityExport {
    format_version: u16,
    node_id: String,
    signature_algorithm: String,
    public_key: String,
}

fn export_identity(
    node_id: &str,
    signature_algorithm: &str,
    private_key_path: &str,
) -> Result<NodeIdentityExport, String> {
    if node_id.trim().is_empty() || node_id.len() > 128 || node_id.trim() != node_id {
        return Err("NODE_ID must contain 1 to 128 non-whitespace characters without surrounding whitespace".into());
    }
    if signature_algorithm.trim().is_empty() || signature_algorithm.len() > 64 {
        return Err("NODE_SIGNATURE_ALGORITHM is invalid".into());
    }
    if private_key_path.trim().is_empty() {
        return Err("NODE_PRIVATE_KEY_PATH must not be empty".into());
    }

    let mut encoded_secret = fs::read_to_string(private_key_path)
        .map_err(|_| "could not read NODE_PRIVATE_KEY_PATH".to_string())?;
    let decoded_secret = hex::decode(encoded_secret.trim());
    encoded_secret.zeroize();
    let secret = decoded_secret
        .map_err(|_| "node signing key file must contain hexadecimal key material".to_string())?;

    let registry = PeerCryptoRegistry::with_algorithms(&[signature_algorithm])?;
    let signer = PeerSigningKey::from_secret(&registry, signature_algorithm, secret)?;
    let public_key = signer.public_key_hex()?;

    Ok(NodeIdentityExport {
        format_version: 1,
        node_id: node_id.to_string(),
        signature_algorithm: signature_algorithm.to_string(),
        public_key,
    })
}

fn run() -> Result<(), String> {
    let node_id = env::var("NODE_ID").map_err(|_| "NODE_ID is required".to_string())?;
    let algorithm = env::var("NODE_SIGNATURE_ALGORITHM")
        .unwrap_or_else(|_| "ed25519".to_string());
    let key_path = env::var("NODE_PRIVATE_KEY_PATH")
        .map_err(|_| "NODE_PRIVATE_KEY_PATH is required".to_string())?;

    let identity = export_identity(&node_id, &algorithm, &key_path)?;
    let output = serde_json::to_string_pretty(&identity)
        .map_err(|_| "could not serialize public node identity".to_string())?;
    println!("{output}");
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("Node identity export failed: {error}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn exports_only_public_identity_fields_for_ed25519() {
        let directory = tempdir().unwrap();
        let key_path = directory.path().join("node-key.hex");
        let mut file = fs::File::create(&key_path).unwrap();
        writeln!(file, "{}", hex::encode([0x42; 32])).unwrap();

        let identity = export_identity(
            "node-test",
            "ed25519",
            key_path.to_str().unwrap(),
        )
        .unwrap();

        let registry = PeerCryptoRegistry::with_ed25519();
        let expected = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x42; 32])
            .unwrap()
            .public_key_hex()
            .unwrap();

        assert_eq!(identity.format_version, 1);
        assert_eq!(identity.node_id, "node-test");
        assert_eq!(identity.signature_algorithm, "ed25519");
        assert_eq!(identity.public_key, expected);

        let json = serde_json::to_value(identity).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 4);
        assert!(json.get("private_key").is_none());
        assert!(json.get("seed").is_none());
    }

    #[test]
    fn exports_ml_dsa_65_public_identity() {
        let directory = tempdir().unwrap();
        let key_path = directory.path().join("node-key.hex");
        fs::write(&key_path, hex::encode([0x24; 32])).unwrap();

        let identity = export_identity(
            "node-pq",
            "ml-dsa-65",
            key_path.to_str().unwrap(),
        )
        .unwrap();

        assert_eq!(identity.signature_algorithm, "ml-dsa-65");
        assert_eq!(hex::decode(identity.public_key).unwrap().len(), 1952);
    }

    #[test]
    fn rejects_invalid_identity_and_key_material() {
        let directory = tempdir().unwrap();
        let key_path = directory.path().join("bad-key.hex");
        fs::write(&key_path, "not-hex").unwrap();

        assert!(export_identity("", "ed25519", key_path.to_str().unwrap()).is_err());
        assert!(export_identity(" node-a", "ed25519", key_path.to_str().unwrap()).is_err());
        assert!(export_identity("node-a", "unknown", key_path.to_str().unwrap()).is_err());
        assert!(export_identity("node-a", "ed25519", key_path.to_str().unwrap()).is_err());
    }
}
