//! First-contact proof of possession for discovered membership candidates.
//!
//! This exchange authenticates only the advertised signing key. It does not
//! create a peer session, approve the peer, or grant any peer permissions.

use crate::{
    membership_store::MembershipCandidateAdvertisement,
    peer_transport::{exporter_binding, read_peer_frame, tls_connector, write_peer_frame},
    peer_wire::PeerWireMessage,
};
use ai_core::{
    peer::PEER_CHALLENGE_TTL_SECS,
    peer_crypto::{PeerCryptoRegistry, PeerSigningKey},
};
use serde::{Deserialize, Serialize};
use std::{net::TcpStream as StdTcpStream, sync::Arc};
use tokio::{net::TcpStream, time::{Duration, timeout}};
use tokio_rustls::TlsConnector;
use rustls::pki_types::ServerName;
use url::Url;
use uuid::Uuid;

pub const JOIN_VERIFICATION_PROTOCOL_VERSION: u16 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JoinVerificationChallenge {
    pub protocol_version: u16,
    pub challenge_id: Uuid,
    pub challenger_id: String,
    pub challenger_algorithm: String,
    pub challenger_public_key: String,
    pub target_peer_id: String,
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub signature: String,
}

#[derive(Serialize)]
struct ChallengePayload<'a> {
    domain: &'static str,
    protocol_version: u16,
    challenge_id: Uuid,
    challenger_id: &'a str,
    challenger_algorithm: &'a str,
    challenger_public_key: &'a str,
    target_peer_id: &'a str,
    nonce: &'a str,
    issued_at: i64,
    expires_at: i64,
}

impl JoinVerificationChallenge {
    pub fn issue(
        challenger_id: &str,
        signer: &PeerSigningKey,
        target_peer_id: &str,
        now: i64,
    ) -> Result<Self, String> {
        if challenger_id.trim().is_empty()
            || challenger_id.len() > 128
            || target_peer_id.trim().is_empty()
            || target_peer_id.len() > 128
            || challenger_id == target_peer_id
            || now < 0
        {
            return Err("join-verification identities or issue time are invalid".into());
        }
        let mut nonce = Uuid::new_v4().as_bytes().to_vec();
        nonce.extend_from_slice(Uuid::new_v4().as_bytes());
        let mut challenge = Self {
            protocol_version: JOIN_VERIFICATION_PROTOCOL_VERSION,
            challenge_id: Uuid::new_v4(),
            challenger_id: challenger_id.to_string(),
            challenger_algorithm: signer.algorithm().to_string(),
            challenger_public_key: signer.public_key_hex()?,
            target_peer_id: target_peer_id.to_string(),
            nonce: hex::encode(nonce),
            issued_at: now,
            expires_at: now.saturating_add(PEER_CHALLENGE_TTL_SECS),
            signature: String::new(),
        };
        challenge.signature = signer.sign_hex(&challenge.signing_bytes()?)?;
        Ok(challenge)
    }

    fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        serde_jcs::to_vec(&ChallengePayload {
            domain: "agent-internet-join-verification-challenge-v1",
            protocol_version: self.protocol_version,
            challenge_id: self.challenge_id,
            challenger_id: &self.challenger_id,
            challenger_algorithm: &self.challenger_algorithm,
            challenger_public_key: &self.challenger_public_key,
            target_peer_id: &self.target_peer_id,
            nonce: &self.nonce,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        })
        .map_err(|error| format!("could not canonicalize join challenge: {error}"))
    }

    pub fn verify_at(&self, registry: &PeerCryptoRegistry, now: i64) -> Result<(), String> {
        if self.protocol_version != JOIN_VERIFICATION_PROTOCOL_VERSION {
            return Err("unsupported join-verification protocol version".into());
        }
        if self.challenger_id.trim().is_empty()
            || self.challenger_id.len() > 128
            || self.target_peer_id.trim().is_empty()
            || self.target_peer_id.len() > 128
            || self.challenger_id == self.target_peer_id
            || self.nonce.len() != 64
            || self.issued_at < 0
            || self.expires_at.saturating_sub(self.issued_at) != PEER_CHALLENGE_TTL_SECS
        {
            return Err("join-verification challenge fields are invalid".into());
        }
        if now < self.issued_at || now >= self.expires_at {
            return Err("join-verification challenge is not currently valid".into());
        }
        let provider = registry.provider(&self.challenger_algorithm)?;
        let public_key = hex::decode(&self.challenger_public_key)
            .map_err(|_| "join challenger public key must be hexadecimal".to_string())?;
        let signature = hex::decode(&self.signature)
            .map_err(|_| "join challenge signature must be hexadecimal".to_string())?;
        provider.verify(&public_key, &self.signing_bytes()?, &signature)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JoinVerificationProof {
    pub challenge: JoinVerificationChallenge,
    pub signature_algorithm: String,
    pub public_key: String,
    pub exporter_binding: String,
    pub signature: String,
}

#[derive(Serialize)]
struct ProofPayload<'a> {
    domain: &'static str,
    challenge: &'a JoinVerificationChallenge,
    signature_algorithm: &'a str,
    public_key: &'a str,
    exporter_binding: &'a str,
}

impl JoinVerificationProof {
    pub fn respond(
        challenge: &JoinVerificationChallenge,
        local_peer_id: &str,
        signer: &PeerSigningKey,
        registry: &PeerCryptoRegistry,
        exporter: &[u8],
        now: i64,
    ) -> Result<Self, String> {
        if challenge.target_peer_id != local_peer_id {
            return Err("join challenge targets a different peer identity".into());
        }
        challenge.verify_at(registry, now)?;
        if exporter.len() != 32 {
            return Err("join-verification TLS exporter must be 32 bytes".into());
        }
        let mut proof = Self {
            challenge: challenge.clone(),
            signature_algorithm: signer.algorithm().to_string(),
            public_key: signer.public_key_hex()?,
            exporter_binding: hex::encode(exporter),
            signature: String::new(),
        };
        proof.signature = signer.sign_hex(&proof.signing_bytes()?)?;
        Ok(proof)
    }

    fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        serde_jcs::to_vec(&ProofPayload {
            domain: "agent-internet-join-verification-proof-v1",
            challenge: &self.challenge,
            signature_algorithm: &self.signature_algorithm,
            public_key: &self.public_key,
            exporter_binding: &self.exporter_binding,
        })
        .map_err(|error| format!("could not canonicalize join proof: {error}"))
    }

    pub fn verify(
        &self,
        expected_challenge: &JoinVerificationChallenge,
        candidate: &MembershipCandidateAdvertisement,
        registry: &PeerCryptoRegistry,
        expected_exporter: &[u8],
        now: i64,
    ) -> Result<(), String> {
        expected_challenge.verify_at(registry, now)?;
        if &self.challenge != expected_challenge
            || candidate.peer_id != expected_challenge.target_peer_id
            || self.signature_algorithm != candidate.signature_algorithm
            || self.public_key != candidate.public_key
        {
            return Err("join proof does not match the discovered candidate identity".into());
        }
        if expected_exporter.len() != 32 {
            return Err("expected join-verification TLS exporter must be 32 bytes".into());
        }
        let supplied = hex::decode(&self.exporter_binding)
            .map_err(|_| "join proof exporter binding must be hexadecimal".to_string())?;
        if supplied.len() != expected_exporter.len()
            || supplied.iter().zip(expected_exporter).any(|(a, b)| a != b)
        {
            return Err("join proof belongs to a different TLS connection".into());
        }
        let provider = registry.provider(&candidate.signature_algorithm)?;
        let public_key = hex::decode(&candidate.public_key)
            .map_err(|_| "candidate public key must be hexadecimal".to_string())?;
        let signature = hex::decode(&self.signature)
            .map_err(|_| "join proof signature must be hexadecimal".to_string())?;
        provider.verify(&public_key, &self.signing_bytes()?, &signature)
    }
}

/// Respond on a first-contact TLS channel. The challenger need not be in the
/// local peer store: this is proof-of-possession only, not mutual trust.
pub async fn respond_on_channel<S>(
    mut stream: tokio_rustls::server::TlsStream<S>,
    challenge: JoinVerificationChallenge,
    local_peer_id: &str,
    local_signer: &PeerSigningKey,
    registry: &PeerCryptoRegistry,
    now: i64,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let binding = exporter_binding(&stream, &challenge.challenger_id, local_peer_id)?;
    let proof = JoinVerificationProof::respond(
        &challenge, local_peer_id, local_signer, registry, &binding, now,
    )?;
    write_peer_frame(&mut stream, &PeerWireMessage::JoinVerificationResponse(proof)).await
}

/// Operator-triggered outbound proof check against the exact endpoint and key
/// advertised in the local candidate store.
pub async fn verify_candidate(
    candidate: &MembershipCandidateAdvertisement,
    local_peer_id: &str,
    local_signer: &PeerSigningKey,
    registry: &PeerCryptoRegistry,
    client_config: Arc<rustls::ClientConfig>,
    now: i64,
) -> Result<(), String> {
    candidate.validate(registry)?;
    if candidate.peer_id == local_peer_id {
        return Err("local node cannot join itself".into());
    }
    let endpoint = Url::parse(&candidate.endpoint)
        .map_err(|_| "candidate endpoint is not a valid URL".to_string())?;
    let host = endpoint.host_str().ok_or_else(|| "candidate endpoint host is missing".to_string())?;
    let port = endpoint.port().unwrap_or(443);
    let tcp = timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
        .await
        .map_err(|_| "candidate TCP connection timed out".to_string())?
        .map_err(|error| format!("candidate TCP connection failed: {error}"))?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| "candidate endpoint hostname is invalid for TLS".to_string())?;
    let connector = tls_connector(client_config);
    let mut tls = timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
        .await
        .map_err(|_| "candidate TLS handshake timed out".to_string())?
        .map_err(|error| format!("candidate TLS handshake failed: {error}"))?;
    let challenge = JoinVerificationChallenge::issue(
        local_peer_id, local_signer, &candidate.peer_id, now,
    )?;
    let binding = exporter_binding(&tls, local_peer_id, &candidate.peer_id)?;
    write_peer_frame(
        &mut tls,
        &PeerWireMessage::JoinVerificationChallenge(challenge.clone()),
    )
    .await?;
    let response: PeerWireMessage = read_peer_frame(&mut tls).await?;
    let proof = match response {
        PeerWireMessage::JoinVerificationResponse(proof) => proof,
        _ => return Err("candidate returned an unexpected join-verification response".into()),
    };
    proof.verify(&challenge, candidate, registry, &binding, now)
}
