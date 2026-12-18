//! Hybrid TLS transport primitives for Agent Internet peer connections.
//!
//! Peer transport uses TLS 1.3 with only X25519MLKEM768 enabled. Application
//! identity remains authenticated separately by the configured peer signing key.

use crate::{peer_sessions::PeerSessions, peer_store::PeerStore};
use ai_core::peer::{
    ChannelBoundPeerProof, PeerAuthenticator, PeerChallenge, PeerRecord, PeerStatus,
};
use ai_core::peer_crypto::{PeerCryptoRegistry, PeerSigningKey};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::{CryptoProvider, aws_lc_rs::kx_group},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
};
use serde::Serialize;
use std::{
    fs::File,
    io::{self, BufReader},
    path::Path,
    sync::Arc,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{Duration, timeout},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use url::Url;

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
pub trait TlsExporter {
    fn derive_exporter(&self, context: &[u8]) -> Result<[u8; TLS_EXPORTER_LEN], String>;
}

impl<S> TlsExporter for tokio_rustls::client::TlsStream<S> {
    fn derive_exporter(&self, context: &[u8]) -> Result<[u8; TLS_EXPORTER_LEN], String> {
        let (_, connection) = self.get_ref();
        connection
            .export_keying_material([0u8; TLS_EXPORTER_LEN], TLS_EXPORTER_LABEL, Some(context))
            .map_err(|error| format!("TLS exporter derivation failed: {error}"))
    }
}

impl<S> TlsExporter for tokio_rustls::server::TlsStream<S> {
    fn derive_exporter(&self, context: &[u8]) -> Result<[u8; TLS_EXPORTER_LEN], String> {
        let (_, connection) = self.get_ref();
        connection
            .export_keying_material([0u8; TLS_EXPORTER_LEN], TLS_EXPORTER_LABEL, Some(context))
            .map_err(|error| format!("TLS exporter derivation failed: {error}"))
    }
}

/// Derive channel-binding material from a completed live TLS connection.
/// Both peers obtain the same output for the same directed peer identities.
pub fn exporter_binding<T: TlsExporter>(
    stream: &T,
    initiator_peer_id: &str,
    responder_peer_id: &str,
) -> Result<[u8; TLS_EXPORTER_LEN], String> {
    let context = exporter_context(initiator_peer_id, responder_peer_id)?;
    stream.derive_exporter(&context)
}

const MAX_PEER_HANDSHAKE_FRAME_BYTES: usize = 64 * 1024;
const PEER_HANDSHAKE_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// A peer identity authenticated on this particular live TLS stream.
/// The stream is deliberately private so callers cannot substitute another
/// connection while retaining the authenticated peer context.
pub struct AuthenticatedPeerChannel<T> {
    stream: T,
    peer_id: String,
    exporter_binding: [u8; TLS_EXPORTER_LEN],
}

impl<T> AuthenticatedPeerChannel<T> {
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    pub fn exporter_binding(&self) -> &[u8; TLS_EXPORTER_LEN] {
        &self.exporter_binding
    }

    pub fn stream_mut(&mut self) -> &mut T {
        &mut self.stream
    }
}

/// Initiate mutual application-identity authentication over an already
/// established, certificate-validated hybrid TLS connection.
pub async fn initiate_peer_handshake<S>(
    mut stream: tokio_rustls::client::TlsStream<S>,
    local_peer_id: &str,
    local_signer: &PeerSigningKey,
    peer: &PeerRecord,
    sessions: &PeerSessions,
    crypto_registry: &PeerCryptoRegistry,
    now: i64,
) -> Result<AuthenticatedPeerChannel<tokio_rustls::client::TlsStream<S>>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if peer.status != PeerStatus::Approved {
        return Err("only an approved peer can be authenticated".into());
    }
    let binding = exporter_binding(&stream, local_peer_id, &peer.peer_id)?;
    let challenge = sessions.issue_challenge(local_peer_id, local_signer, peer, now)?;
    write_frame(&mut stream, &challenge).await?;
    let response: ChannelBoundPeerProof = read_frame(&mut stream).await?;
    sessions.complete_channel_bound(&response, peer, crypto_registry, &binding, now)?;
    Ok(AuthenticatedPeerChannel {
        stream,
        peer_id: peer.peer_id.clone(),
        exporter_binding: binding,
    })
}

/// Connect to a configured peer endpoint, validate its TLS certificate and
/// hostname, then authenticate the Agent Internet signing identity on the
/// resulting hybrid TLS channel.
pub async fn connect_and_authenticate_peer(
    peer: &PeerRecord,
    local_peer_id: &str,
    local_signer: &PeerSigningKey,
    sessions: &PeerSessions,
    crypto_registry: &PeerCryptoRegistry,
    client_config: Arc<ClientConfig>,
    now: i64,
) -> Result<AuthenticatedPeerChannel<tokio_rustls::client::TlsStream<TcpStream>>, String> {
    if peer.status != PeerStatus::Approved {
        return Err("only an approved peer can be contacted".into());
    }
    let endpoint = Url::parse(&peer.endpoint)
        .map_err(|_| "configured peer endpoint is not a valid URL".to_string())?;
    if endpoint.scheme() != "https"
        || endpoint.host_str().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
    {
        return Err("peer endpoint must be a clean HTTPS URL with a hostname".into());
    }
    let host = endpoint
        .host_str()
        .ok_or_else(|| "peer endpoint hostname is missing".to_string())?
        .to_string();
    let port = endpoint.port().unwrap_or(443);
    let tcp = timeout(
        Duration::from_secs(10),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    .map_err(|_| "peer TCP connection timed out".to_string())?
    .map_err(|error| format!("peer TCP connection failed: {error}"))?;
    let server_name = ServerName::try_from(host)
        .map_err(|_| "peer endpoint hostname is invalid for TLS".to_string())?;
    let connector = tls_connector(client_config);
    let tls = timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
        .await
        .map_err(|_| "peer TLS handshake timed out".to_string())?
        .map_err(|error| format!("peer TLS handshake failed: {error}"))?;
    initiate_peer_handshake(
        tls,
        local_peer_id,
        local_signer,
        peer,
        sessions,
        crypto_registry,
        now,
    )
    .await
}

/// Respond to an inbound peer challenge. The challenge issuer must already
/// exist in local peer configuration and be approved. Authentication is
/// bound to the exporter of this exact TLS stream.
pub async fn respond_peer_handshake<S>(
    mut stream: tokio_rustls::server::TlsStream<S>,
    local_peer_id: &str,
    local_signer: &PeerSigningKey,
    peer_store: &PeerStore,
    crypto_registry: &PeerCryptoRegistry,
    now: i64,
) -> Result<AuthenticatedPeerChannel<tokio_rustls::server::TlsStream<S>>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let challenge: PeerChallenge = read_frame(&mut stream).await?;
    respond_peer_handshake_with_challenge(
        stream,
        challenge,
        local_peer_id,
        local_signer,
        peer_store,
        crypto_registry,
        now,
    )
    .await
}

/// Complete the established-peer handshake after its first frame has already
/// been decoded by the listener's protocol discriminator.
pub async fn respond_peer_handshake_with_challenge<S>(
    mut stream: tokio_rustls::server::TlsStream<S>,
    challenge: PeerChallenge,
    local_peer_id: &str,
    local_signer: &PeerSigningKey,
    peer_store: &PeerStore,
    crypto_registry: &PeerCryptoRegistry,
    now: i64,
) -> Result<AuthenticatedPeerChannel<tokio_rustls::server::TlsStream<S>>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let challenger = peer_store
        .get(&challenge.challenger_id)?
        .ok_or_else(|| "challenge issuer is not a configured peer".to_string())?;
    if challenger.status != PeerStatus::Approved {
        return Err("challenge issuer is not approved".into());
    }
    let binding = exporter_binding(&stream, &challenge.challenger_id, local_peer_id)?;
    let proof = PeerAuthenticator::respond_to_challenge(
        &challenge,
        local_peer_id,
        local_signer,
        &challenger,
        crypto_registry,
        now,
    )?;
    let response = ChannelBoundPeerProof::sign(proof, &binding, local_signer)?;
    write_frame(&mut stream, &response).await?;
    Ok(AuthenticatedPeerChannel {
        stream,
        peer_id: challenger.peer_id,
        exporter_binding: binding,
    })
}

async fn write_frame<S, T>(stream: &mut S, value: &T) -> Result<(), String>
where
    S: AsyncWrite + Unpin,
    T: Serialize,
{
    write_frame_with_limit(stream, value, MAX_PEER_HANDSHAKE_FRAME_BYTES).await
}

pub const MAX_PEER_EXCHANGE_FRAME_BYTES: usize = 1024 * 1024;

pub async fn write_peer_frame<S, T>(stream: &mut S, value: &T) -> Result<(), String>
where
    S: AsyncWrite + Unpin,
    T: Serialize,
{
    write_frame_with_limit(stream, value, MAX_PEER_EXCHANGE_FRAME_BYTES).await
}

async fn write_frame_with_limit<S, T>(
    stream: &mut S,
    value: &T,
    max_bytes: usize,
) -> Result<(), String>
where
    S: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(value)
        .map_err(|error| format!("could not encode peer protocol frame: {error}"))?;
    if payload.is_empty() || payload.len() > max_bytes {
        return Err("peer protocol frame exceeds the configured size limit".into());
    }
    timeout(PEER_HANDSHAKE_IO_TIMEOUT, async {
        stream.write_u32(payload.len() as u32).await?;
        stream.write_all(&payload).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| "peer handshake write timed out".to_string())?
    .map_err(|error| format!("peer handshake write failed: {error}"))
}

async fn read_frame<S, T>(stream: &mut S) -> Result<T, String>
where
    S: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    read_frame_with_limit(stream, MAX_PEER_HANDSHAKE_FRAME_BYTES).await
}

pub async fn read_peer_frame<S, T>(stream: &mut S) -> Result<T, String>
where
    S: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    read_frame_with_limit(stream, MAX_PEER_EXCHANGE_FRAME_BYTES).await
}

/// Read the first handshake frame with the smaller handshake-specific bound.
pub async fn read_peer_handshake_frame<S, T>(stream: &mut S) -> Result<T, String>
where
    S: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    read_frame_with_limit(stream, MAX_PEER_HANDSHAKE_FRAME_BYTES).await
}

async fn read_frame_with_limit<S, T>(stream: &mut S, max_bytes: usize) -> Result<T, String>
where
    S: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    let payload = timeout(PEER_HANDSHAKE_IO_TIMEOUT, async {
        let length = stream.read_u32().await? as usize;
        if length == 0 || length > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "peer protocol frame length is invalid",
            ));
        }
        let mut payload = vec![0u8; length];
        stream.read_exact(&mut payload).await?;
        Ok::<_, io::Error>(payload)
    })
    .await
    .map_err(|_| "peer handshake read timed out".to_string())?
    .map_err(|error| format!("peer handshake read failed: {error}"))?;
    serde_json::from_slice(&payload)
        .map_err(|error| format!("peer handshake frame is invalid: {error}"))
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

    fn test_configs() -> (
        Arc<ServerConfig>,
        Arc<ClientConfig>,
        CertificateDer<'static>,
    ) {
        let certified = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certificate = certified.cert.der().clone();
        let key = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();

        let server = ServerConfig::builder_with_provider(hybrid_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let client = ClientConfig::builder_with_provider(hybrid_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        (Arc::new(server), Arc::new(client), certificate)
    }

    #[tokio::test]
    async fn hybrid_tls_handshake_derives_matching_exporter_binding() {
        let (server_config, client_config, _) = test_configs();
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
    async fn peer_identity_handshake_is_bound_to_the_live_hybrid_tls_stream() {
        use ai_core::peer::{PeerPermissions, PeerStatus};
        use tempfile::tempdir;

        let (server_config, client_config, _) = test_configs();
        let registry = PeerCryptoRegistry::with_ed25519();
        let key_a = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x31; 32]).unwrap();
        let key_b = PeerSigningKey::from_secret(&registry, "ed25519", vec![0x32; 32]).unwrap();
        let peer_a = PeerRecord {
            peer_id: "node-a".into(),
            signature_algorithm: "ed25519".into(),
            public_key: key_a.public_key_hex().unwrap(),
            endpoint: "https://node-a.example.test".into(),
            status: PeerStatus::Approved,
            permissions: PeerPermissions::default(),
            max_imported_routes: 100,
            created_at: 1,
            updated_at: 1,
        };
        let peer_b = PeerRecord {
            peer_id: "node-b".into(),
            signature_algorithm: "ed25519".into(),
            public_key: key_b.public_key_hex().unwrap(),
            endpoint: "https://localhost".into(),
            status: PeerStatus::Approved,
            permissions: PeerPermissions::default(),
            max_imported_routes: 100,
            created_at: 1,
            updated_at: 1,
        };

        let directory = tempdir().unwrap();
        let peer_store = PeerStore::open(&directory.path().join("node-b.sqlite3")).unwrap();
        peer_store.insert(&peer_a).unwrap();
        let sessions = PeerSessions::new();

        let acceptor = tls_acceptor(server_config);
        let connector = tls_connector(client_config);
        let (client_io, server_io) = duplex(64 * 1024);
        let server_tls = tokio::spawn(async move { acceptor.accept(server_io).await.unwrap() });
        let client_tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), client_io)
            .await
            .unwrap();
        let server_tls = server_tls.await.unwrap();

        let (initiator, responder) = tokio::join!(
            initiate_peer_handshake(
                client_tls, "node-a", &key_a, &peer_b, &sessions, &registry, 10,
            ),
            respond_peer_handshake(server_tls, "node-b", &key_b, &peer_store, &registry, 10,)
        );
        let initiator = initiator.unwrap();
        let responder = responder.unwrap();
        assert_eq!(initiator.peer_id(), "node-b");
        assert_eq!(responder.peer_id(), "node-a");
        assert_eq!(initiator.exporter_binding(), responder.exporter_binding());
    }

    #[tokio::test]
    async fn hybrid_only_server_rejects_classical_only_client() {
        let (server_config, _, server_certificate) = test_configs();
        let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
        classical_provider.kx_groups = vec![kx_group::X25519];
        let classical_client = ClientConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates({
                let mut roots = RootCertStore::empty();
                roots.add(server_certificate).unwrap();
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
