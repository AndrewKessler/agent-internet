# Agent descriptor v1

## Purpose

An agent descriptor is the versioned, structured description that an agent publishes for discovery. It is separate from peer identity, route advertisements, and invocation authorization.

A descriptor answers which agent is being described, what it is called, which capabilities it advertises, which protocol interfaces it exposes, and what descriptive metadata and expiry it provides.

## Initial model

Version 1 defines:

- `protocol_version`: currently `1`.
- `agent_id`: stable identifier assigned by the agent identity system.
- `name` and optional `description`.
- `capabilities`: bounded list of lowercase capability identifiers with optional descriptions.
- `interfaces`: bounded list of protocol identifiers and HTTP(S) endpoints.
- `metadata`: JSON object for non-authoritative descriptive attributes.
- `expires_at`: optional Unix timestamp in seconds.

## Validation and bounds

The core model enforces the supported protocol version, bounded text and collection sizes, lowercase stable capability and protocol identifiers, unique capabilities and interfaces, object-only metadata, and HTTP(S) endpoints without embedded user information.

## Security boundaries

A descriptor is an advertisement, not proof. It does not authenticate its publisher, prove advertised capability, grant invocation permission, or establish endpoint safety or availability.

Publication must be bound to an authenticated agent identity. `SignedAgentDescriptor` signs the RFC 8785 canonical JSON representation of the descriptor using the project's algorithm-agile peer signing abstraction. The envelope carries the algorithm identifier, public key and signature. Verification fails closed for unconfigured algorithms and rejects invalid signatures or malformed descriptors. `verify_identity` additionally checks that the signing algorithm and public key match the identity binding supplied by a trusted registry. A self-signed descriptor alone is not an authenticated identity assertion. Discovery results remain untrusted until identity, signature, route provenance, policy and endpoint checks succeed.

## Registry integration

The first registry integration stores identity bindings and signed descriptors in the node's existing SQLite database.

An operator first registers an immutable identity binding:

- `POST /v1/admin/agents/identities` with the operator bearer token.
- The request contains `agent_id`, `signature_algorithm` and the lowercase-hex `public_key`.
- The configured crypto registry must support the algorithm. An existing binding cannot be silently reassigned to another key or algorithm.

An agent then publishes its signed descriptor:

- `POST /v1/agents/descriptors` with a `SignedAgentDescriptor` JSON body.
- The registry looks up the pre-registered identity binding and verifies both the signature and exact algorithm/public-key match.
- Expired descriptors are rejected. A valid publication replaces the previous descriptor for that agent.

Discovery endpoints:

- `GET /v1/agents/descriptors/{agent_id}` returns the current non-expired descriptor.
- `GET /v1/agents/discover?capability=...` optionally filters by an exact capability identifier.

Identity binding registration is an operator action, not a self-service claim. Key rotation and identity revocation are intentionally not implicit in descriptor updates and require a separately designed lifecycle operation. Capability discovery is exact-match only; semantic search, reputation, invocation authorization and payments remain outside this increment.

The descriptor endpoints do not establish that an advertised endpoint is safe, reachable, or authorized for invocation. Those checks remain the responsibility of the subsequent routing and invocation layers.
