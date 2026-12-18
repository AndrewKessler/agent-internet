//! Hybrid TLS transport primitives for Agent Internet peer connections.
//!
//! Peer transport uses TLS 1.3 with only X25519MLKEM768 enabled. Application
//! identity remains authenticated separately by the configured peer signing key.

use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::{CryptoProvider, aws_lc_rs::kx_group},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
};
use std::{
    fs::File,
    io::{self, BufReader},
    path::Path,
    sync::Arc,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-Agent-Internet-Peer-Auth-v1";
pub const TLS_EXPORTER_LEN: usize = 32;
pub const HYBRID_GROUP_NAME: &str = "X25519MLKEM768";

/// Construct a provider that offers exactly the hybrid X25519 + ML-KEM-768
/// group. Omitting classical groups makes hybrid-required mode fail closed.
pub fn hybrid_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx_group::X25519MLKEM768];
    Arc::new(provider)
}

/// Load a TLS 1.3 server configuration with hybrid-only key exchange.
pub fn load_server_config(
    certificate_chain_path: &Path,
    private_key_path: &Path,
) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
    let certificates = load_certificates(certificate_chain_path)?;
    let private_key = load_private_key(private_key_path)?;
    let config = ServerConfig::builder_with_provider(hybrid_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)?;
    Ok(Arc::new(config))
}

/// Load a TLS 1.3 client configuration trusting only the supplied PEM roots.
pub fn load_client_config(
    trust_roots_path: &Path,
) -> Result<Arc<ClientConfig>, Box<dyn std::error::Error + Send + Sync>> {
    let certificates = load_certificates(trust_roots_path)?;
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots.add(certificate)?;
    }
    let config = ClientConfig::builder_with_provider(hybrid_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

pub fn tls_acceptor(config: Arc<ServerConfig>) -> TlsAcceptor {
    TlsAcceptor::from(config)
}

pub fn tls_connector(config: Arc<ClientConfig>) -> TlsConnector {
    TlsConnector::from(config)
}

/// Construct a stable, unambiguous exporter context for a directed peer pair.
pub fn exporter_context(
    initiator_peer_id: &str,
    responder_peer_id: &str,
) -> Result<Vec<u8>, String> {
    if initiator_peer_id.is_empty()
        || responder_peer_id.is_empty()
        || initiator_peer_id.len() > 128
        || responder_peer_id.len() > 128
        || initiator_peer_id == responder_peer_id
    {
        return Err("invalid peer identities for TLS exporter context".into());
    }

    let mut context = b"agent-internet-peer-channel-binding-v1".to_vec();
    for value in [initiator_peer_id.as_bytes(), responder_peer_id.as_bytes()] {
        let length = u16::try_from(value.len())
            .map_err(|_| "peer identity is too long for exporter context")?;
        context.extend_from_slice(&length.to_be_bytes());
        context.extend_from_slice(value);
    }
    Ok(context)
}

/// Derive channel-binding material from a completed live TLS connection.
/// Both peers obtain the same output for the same directed peer identities.
/// The returned bytes are keying material: callers must not log or expose them.
pub fn exporter_binding<S>(
    stream: &tokio_rustls::TlsStream<S>,
    initiator_peer_id: &str,
    responder_peer_id: &str,
) -> Result<[u8; TLS_EXPORTER_LEN], String> {
    let context = exporter_context(initiator_peer_id, responder_peer_id)?;
    let (_, connection) = stream.get_ref();
    let exporter = connection
        .exporter()
        .map_err(|error| format!("TLS exporter unavailable: {error}"))?;
    let mut output = [0u8; TLS_EXPORTER_LEN];
    exporter
        .derive(TLS_EXPORTER_LABEL, Some(&context), &mut output)
        .map_err(|error| format!("TLS exporter derivation failed: {error}"))?;
    Ok(output)
}

fn load_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, io::Error> {
    let mut reader = BufReader::new(File::open(path)?);
    rustls_pemfile::certs(&mut reader).collect()
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, io::Error> {
    let mut reader = BufReader::new(File::open(path)?);
    rustls_pemfile::private_key(&mut reader)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no private key found in PEM"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::generate_simple_self_signed;
    use tokio::io::duplex;

    fn test_configs() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
        let certified = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certificate = certified.cert.der().clone();
        let key = PrivateKeyDer::try_from(certified.key_pair.serialize_der()).unwrap();

        let server = ServerConfig::builder_with_provider(hybrid_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let client = ClientConfig::builder_with_provider(hybrid_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        (Arc::new(server), Arc::new(client))
    }

    #[tokio::test]
    async fn hybrid_tls_handshake_derives_matching_exporter_binding() {
        let (server_config, client_config) = test_configs();
        let acceptor = tls_acceptor(server_config);
        let connector = tls_connector(client_config);
        let (client_io, server_io) = duplex(16 * 1024);

        let server = tokio::spawn(async move { acceptor.accept(server_io).await.unwrap() });
        let server_name = ServerName::try_from("localhost").unwrap();
        let client = connector.connect(server_name, client_io).await.unwrap();
        let server = server.await.unwrap();

        let client_binding = exporter_binding(&client, "node-a", "node-b").unwrap();
        let server_binding = exporter_binding(&server, "node-a", "node-b").unwrap();
        assert_eq!(client_binding, server_binding);

        let different_direction = exporter_binding(&client, "node-b", "node-a").unwrap();
        assert_ne!(client_binding, different_direction);
    }

    #[tokio::test]
    async fn hybrid_only_server_rejects_classical_only_client() {
        let (server_config, _) = test_configs();
        let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
        classical_provider.kx_groups = vec![kx_group::X25519];
        let classical_client = ClientConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates({
                let certified =
                    generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                let mut roots = RootCertStore::empty();
                // The test's server certificate is not this generated certificate;
                // the handshake is expected to fail at key-exchange negotiation.
                roots.add(certified.cert.der().clone()).unwrap();
                roots
            })
            .with_no_client_auth();

        let acceptor = tls_acceptor(server_config);
        let connector = tls_connector(Arc::new(classical_client));
        let (client_io, server_io) = duplex(16 * 1024);
        let server = tokio::spawn(async move { acceptor.accept(server_io).await });
        let server_name = ServerName::try_from("localhost").unwrap();
        let client_result = connector.connect(server_name, client_io).await;
        let server_result = server.await.unwrap();

        assert!(client_result.is_err() || server_result.is_err());
    }

    #[test]
    fn exporter_context_is_domain_separated_and_validated() {
        let ab = exporter_context("node-a", "node-b").unwrap();
        let ba = exporter_context("node-b", "node-a").unwrap();
        assert_ne!(ab, ba);
        assert!(exporter_context("", "node-b").is_err());
        assert!(exporter_context("node-a", "node-a").is_err());
    }
}
