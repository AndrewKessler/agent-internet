# Agent descriptor v1

## Purpose

An agent descriptor is the versioned, structured description that an agent publishes for discovery. It is separate from peer identity, route advertisements, and invocation authorization.

A descriptor answers:
- Which agent is being described?
- What is its human-readable name and optional description?
- Which stable capability identifiers does it advertise?
- Which protocol interfaces and endpoints does it expose?
- What optional descriptive metadata and expiry does it provide?

## Initial model

The first version defines:
- `protocol_version`: currently `1`.
- `agent_id`: stable identifier assigned by the agent identity system.
- `name` and optional `description`.
- `capabilities`: bounded list of lowercase capability identifiers with optional descriptions.
- `interfaces`: bounded list of protocol identifiers and absolute HTTP(S) endpoints.
- `metadata`: optional JSON object for non-authoritative descriptive attributes.
- `expires_at`: optional Unix timestamp in seconds.

## Validation and bounds

The core model enforces:
- Exact supported protocol version.
- Bounded agent ID, name, description, capability count, interface count and endpoint length.
- Lowercase, stable capability and protocol identifiers.
- No duplicate capability names or duplicate protocol/endpoint pairs.
- Object-only metadata.
- HTTP(S) endpoint syntax with a host and no embedded user information.

## Security boundaries

A descriptor is an advertisement, not proof:
- It does not authenticate the publisher.
- It does not prove that an agent actually has an advertised capability.
- It does not grant permission to invoke an endpoint.
- It does not establish endpoint safety or availability.

Publication must be bound to an authenticated agent identity in the registry/API layer. Descriptor signatures should use the project's algorithm-agile signing abstraction rather than hard-coding Ed25519 into this data model. Discovery results remain untrusted until identity, signature, route provenance, policy and endpoint checks succeed.

## Out of scope for this increment

- Registry persistence and HTTP publication/search endpoints.
- Semantic or embedding search.
- Capability ontology governance.
- Reputation and quality scoring.
- Invocation authorization and payments.
