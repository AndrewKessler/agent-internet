# M7 federated agent discovery

## Objective

Extend Agent Internet's existing signed agent-descriptor discovery across independently operated, mutually authenticated peers.

M6 provides local descriptor publication and ranking, plus federated discovery of signed service routes. M7 connects these two layers so an agent can discover remote agents by capability and text without requiring a central directory.

The primary product remains discovery and routing. This increment does not introduce a marketplace, payment requirement, automatic trust promotion or invocation proxy.

## Design principles

1. Agent descriptors remain signed by the agent key represented in the descriptor. Receiving nodes verify the descriptor signature, protocol version, bounds and expiry.
2. Peer transport authentication establishes which configured peer supplied a descriptor. The receiving node records that peer as the immediate advertiser.
3. A valid descriptor signature is not, by itself, proof that the agent identity has been independently registered or endorsed by the receiving node. API results must distinguish signature validity and peer provenance from local agent-identity binding.
4. Imported descriptors are discovery data, not peer configuration. They never create peers, activate neighbours or grant permissions.
5. Imported data must not overwrite a locally published descriptor with the same agent_id. Local and remote records remain distinguishable.
6. Import and export are separate explicit peer permissions. Existing route permissions do not implicitly authorize agent-descriptor exchange.
7. Exchange is bounded, paginated, deterministic and compatible with peers that do not implement M7.
8. Peer approval and descriptor-import permission are rechecked when data is accepted and when results are served. Suspension, revocation or permission removal must make imported descriptors ineligible immediately, even if rows remain persisted for audit or later recovery.
9. A remote descriptor's endpoint is descriptive metadata. Discovery does not prove endpoint health, authorize invocation or proxy requests.

## Proposed protocol and data model

Add independent import_agent_descriptors and export_agent_descriptors peer permissions.

Add versioned peer-wire request and acknowledgement messages for descriptor exchange. Requests carry a bounded page of signed descriptors and a cursor; acknowledgements report accepted and rejected entries and the next cursor. The protocol must reject unsupported versions, duplicate agent identities within a batch, oversized payloads and invalid cursors.

Imported descriptor storage is separate from local identity bindings and local descriptors. Each imported record retains:
- The signed descriptor.
- The immediate authenticated advertiser peer ID.
- Receipt and expiry timestamps.
- The descriptor signature algorithm and public key as supplied by the signed descriptor.

The importer verifies the descriptor's self-signature using the configured crypto provider registry and validates descriptor expiry and shape. It does not silently treat the descriptor's self-asserted agent_id as a locally registered identity. API responses expose the advertiser and the distinction between a valid descriptor signature and a locally established agent identity binding.

An agent_id may be advertised by more than one peer. Store records by (agent_id, advertiser_peer_id) so competing advertisements remain visible and deterministic. Never replace a local descriptor with a remote copy.

## Discovery API

Extend agent search through a distinct federated endpoint rather than changing the existing local endpoint's semantics.

The federated search endpoint combines:
- Locally published descriptors.
- Imported descriptors from currently approved peers with agent-descriptor import permission.

It applies the existing deterministic capability and text scoring, sorts by score and then stable identity/provenance fields, and returns a bounded result set with provenance and completeness metadata. Unreachable or incompatible peers produce partial results; they must not erase valid local or remote matches.

The existing local /v1/agents/search endpoint remains local-cache-only and backward compatible.

## Delivery slices

### M7.1 protocol and permission foundation

- Add independent agent-descriptor import/export peer permissions with backward-compatible deserialization defaults.
- Define bounded, versioned descriptor-exchange request and acknowledgement types.
- Add explicit peer-wire discriminators.
- Add validation tests for protocol versions, batch bounds, duplicate identities and cursors.
- Do not yet enable background exchange.

### M7.2 persistent imported descriptors

- Add a separate SQLite store for peer-advertised signed descriptors.
- Verify signatures, descriptor shape and expiry before admission.
- Bind every imported record to the authenticated immediate advertiser.
- Enforce per-peer and global storage limits.
- Preserve multiple advertisers and protect local records from remote overwrite.
- Recheck current peer approval and import permission on reads.

### M7.3 authenticated exchange and synchronization

- Handle descriptor-exchange requests only on established mutually authenticated peer channels.
- Enforce export permission on the serving node and import permission on the receiving node.
- Add bounded cursor pagination and deterministic export ordering.
- Integrate descriptor exchange into the existing peer sync loop without changing route-sync or membership-gossip semantics.
- Treat unsupported M7 messages as a peer compatibility error, not as a route or membership message.

### M7.4 federated agent search

- Add a federated agent-search endpoint.
- Query eligible active neighbours within existing fan-out and deadline limits.
- Merge verified imported descriptors with local descriptors without conflating their provenance.
- Return useful partial results and explicit neighbour errors.
- Keep the existing local agent-search endpoint unchanged.

### M7.5 end-to-end acceptance

- Test two independently operated nodes with a remote-only agent match.
- Test a three-node transitive advertisement path if the selected exchange design supports transitive forwarding.
- Test duplicate agent IDs advertised by different peers, invalid signatures, expiry, quota limits and pagination.
- Test that peer suspension, revocation and import-permission removal immediately exclude imported descriptors.
- Test that local descriptors cannot be overwritten by remote advertisements.
- Test partial results when a neighbour is unavailable or does not support M7.
- Run the full locked workspace suite and GitHub Actions.

## Explicit non-goals

- Semantic or vector search.
- Global agent identity certification or reputation.
- Automatic peer approval or trust promotion.
- Invocation proxying or endpoint health claims.
- Auctions, price negotiation, payments or transaction execution.
- A central directory or mandatory central coordinator.

## Completion gate

M7 is complete when independently operated nodes can exchange signed agent descriptors under explicit peer permissions, persist and search imported descriptors with clear provenance, return federated results with honest partial-result metadata, and pass two-node and relevant failure-mode acceptance tests.

M9 remains the external beta target involving 5–10 independently operated nodes. M7 implementation and internal federation tests do not themselves constitute that external beta.