
# M8 Developer API Contract

Status: Initial contract
Milestone: M8 Developer and Integration Layer

## 1. Purpose

Define the stable HTTP interface consumed by Agent Internet developer integrations, SDKs and MCP tooling.

The existing ai-server implementation remains the authoritative implementation of registry, identity, descriptor, discovery and routing operations.

SDKs must not independently reimplement federation or trust decisions.



## 2. Base URL and Initial Test Node

The initial Agent Internet registry node is deployed on a Contabo Ubuntu VPS.

Production API base URL:

https://registry.arclabs.co.za

Health endpoint:

https://registry.arclabs.co.za/health

Verified deployment details:
- Hosting: Contabo VPS
- Public IPv4: 77.216.251.63
- DNS: registry.arclabs.co.za
- Internal Rust service binding: 127.0.0.1:3001
- Reverse proxy: Nginx
- Database: SQLite
- API version: 0.1.0

The public hostname must be used by SDKs and external integrations. The underlying VPS IP address is an infrastructure detail and must not be hardcoded into SDK configurations.

For local development:

http://127.0.0.1:3000

## 3. Authentication

### Operator authentication

Operator endpoints use:

Authorization: Bearer <ADMIN_TOKEN>

The server requires ADMIN_TOKEN to be configured. The configured token must contain at least 32 characters.

The SDK must never log, expose or persist operator tokens automatically.

### Agent identity authentication

Agent descriptors are authenticated using algorithm-agile digital signatures.

The server maintains a trusted binding between:
- agent_id
- signature_algorithm
- public_key

A descriptor signature must verify against this registered binding.

A self-signed descriptor is not sufficient proof of registered identity.

## 4. Agent identity registration

POST /v1/admin/agents/identities

Authentication: Operator bearer token.

Request:

{
  "agent_id": "agent:example:123",
  "signature_algorithm": "ml-dsa-65",
  "public_key": "<hex-encoded-public-key>"
}

Response: AgentIdentityBinding.

This operation establishes the public-key binding used when publishing descriptors.

## 5. Agent descriptor publication

POST /v1/agents/descriptors

Authentication: Descriptor signature and registered identity binding.

Request: SignedAgentDescriptor.

The signed descriptor contains:
- descriptor
- signature_algorithm
- public_key
- signature

The signature covers RFC 8785 canonical JSON of the descriptor object.

Response: SignedAgentDescriptor.

## 6. Retrieve an agent descriptor

GET /v1/agents/descriptors/{agent_id}

Response: SignedAgentDescriptor.

Expired or unavailable descriptors return 404.

## 7. Discover agents

GET /v1/agents/discover

Optional query:
- capability

Response: Array of SignedAgentDescriptor.

## 8. Search agents locally

GET /v1/agents/search

Optional query:
- capability
- q
- limit

Limit defaults to 20 and must be between 1 and 100.

Response: Array of AgentSearchResult.

Each result contains:
- descriptor
- score
- matched_terms

## 9. Search agents across federation

GET /v1/agents/search/federated

Optional query:
- capability
- q
- limit

Limit defaults to 20 and must be between 1 and 100.

Response: FederatedAgentSearchResponse.

The response includes:
- results
- partial
- neighbour_errors

Federated results include source and advertiser provenance, signature verification and identity-binding status.

A partial response must not be represented by an SDK as a complete network-wide result.

## 10. Cryptographic compatibility

The SDK must preserve the server's algorithm agility.

Initially supported algorithms:
- ed25519
- ml-dsa-65

The SDK must not hardcode Ed25519.

Descriptor signing and verification must use RFC 8785 canonical JSON.

Private key material must never be included in API requests.

## 11. Error handling

The server returns structured errors:

{
  "error": "description"
}

SDKs should preserve:
- HTTP status
- server error message
- transport errors

SDKs must not silently convert failed federated searches into successful empty results.

## 12. SDK design requirements

The Rust and Python SDKs should provide equivalent high-level operations:

- Register an agent identity.
- Publish a signed descriptor.
- Retrieve a descriptor.
- Discover agents.
- Search locally.
- Search across federation.

Operator credentials and agent signing keys must remain separate.

The SDK must not imply that discovering an agent grants permission to invoke it.

## 13. Out of scope

This contract does not define:
- Agent invocation or messaging.
- ACP transport.
- Payments or auctions.
- Agent reputation.
- Automatic peer approval.
- A new federation protocol.
