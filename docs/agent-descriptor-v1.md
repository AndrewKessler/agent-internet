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

Publication must be bound to an authenticated agent identity. Descriptor signatures must use the project's algorithm-agile signing abstraction rather than hard-coding Ed25519 into this data model. Discovery results remain untrusted until identity, signature, route provenance, policy and endpoint checks succeed.

## Scope of this foundation increment

This increment introduces the versioned descriptor data model and validation in `ai-core`. Signed publication, registry persistence and HTTP publication/search endpoints, semantic search, reputation, invocation authorization and payments remain subsequent integration work.
