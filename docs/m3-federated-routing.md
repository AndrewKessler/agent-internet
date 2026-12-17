# M3: Federated Network Routing

## Purpose

M3 extends Agent Internet from a single-operator service registry into a network of independently operated registries that can exchange reachability information.

The objective is to let an operator discover routes to services registered outside its own node, while retaining local control over peers, accepted announcements, and route selection.

Agent Internet is the discovery and routing layer. ACP remains the communications layer, and Agent Institutions remains responsible for verifiable interactions.

## M3 outcomes

An M3 implementation must support:

1. **Peer relationships** — an operator can configure and manage peers with other Agent Internet nodes.
2. **Route announcements** — an operator can announce signed reachability information for services or service namespaces it can serve.
3. **Route exchange** — peers can exchange announcements and propagate eligible routes beyond a directly connected peer.
4. **Route withdrawals** — an operator can withdraw a route when the service or path is no longer available.
5. **Multiple routes** — the network can retain more than one candidate route to the same service.
6. **Local routing policy** — each operator can decide which peers and routes it accepts and how candidate routes are preferred.
7. **Route resolution** — a client can resolve a service using local registry data and federated route information, with enough route metadata to make an informed connection decision.

## Design principles

- **Independent operation:** no central authority is required to operate the network.
- **Origin authentication:** route announcements and withdrawals must be attributable to the operator that originated them and must be verifiable by recipients.
- **Explicit peer trust:** operators choose their peers; connectivity alone does not imply trust or endorsement.
- **Freshness and replay resistance:** stale announcements or withdrawals must not overwrite newer route state.
- **Loop resistance:** propagated routes must carry sufficient path information or equivalent controls to prevent routing loops.
- **Bounded state:** route information must have a defined validity/expiry mechanism and be removable when no longer refreshed.
- **Local policy:** receiving a route does not compel an operator to accept, propagate, or select it.
- **Multiple candidates:** route selection must not discard all alternatives merely because one route is preferred.
- **Compatibility:** M3 builds on the M1 signed service-record registry and M2 single-node deployment without changing the responsibilities of ACP.

## Protocol areas to specify

The implementation design should settle the following before the wire protocol is treated as stable:

### Peer identity and lifecycle
- How peers identify and authenticate one another.
- How peering is established, approved, suspended, and removed.
- Whether peer credentials reuse existing registry signing identities or introduce a distinct operator identity.

### Route announcement
A route announcement needs to identify at least:
- The service, service name, or namespace being advertised.
- The originating operator.
- The advertising peer / next-hop context.
- A unique route identifier or version.
- Freshness and expiry information.
- The origin's cryptographic signature.
- Sufficient propagation metadata for loop prevention and policy evaluation.

The precise schema, canonical encoding, signature envelope, and versioning rules remain design decisions.

### Withdrawal and freshness
- A withdrawal must identify the route being withdrawn and be authenticated by an authorized origin.
- Ordering/version rules must prevent an old announcement from resurrecting a withdrawn route.
- Expired routes must stop being eligible for resolution even if an explicit withdrawal is never received.

### Propagation and loop prevention
- Define which routes may be re-advertised to other peers.
- Define path or equivalent loop-prevention metadata.
- Prevent a route from being propagated back to a peer in a way that creates a loop.
- Apply local export policy before forwarding routes.

### Route selection
- Preserve multiple valid candidate routes.
- Define deterministic baseline selection behavior.
- Allow local policy to filter and rank routes.
- Return enough provenance and path information for clients/operators to understand why a route was selected.
- Do not treat route presence as proof that a service is safe, reputable, or currently healthy.

## Implementation progress

The first protocol slice is implemented in `ai-core`:

- `RouteAnnouncement` and `SignedRouteAnnouncement` define origin-signed route statements using Ed25519 and RFC 8785 canonical JSON.
- `RouteWithdrawal` and `SignedRouteWithdrawal` define authenticated withdrawals.
- Semantic validation checks identity fields, non-zero sequence numbers, timestamp skew, expiry, a 24-hour maximum TTL, and basic route metadata.
- `RouteTable` retains multiple candidates, enforces monotonically increasing sequence numbers per route/origin, rejects stale updates and withdrawals, prevents a withdrawn route from being resurrected by an older announcement, and excludes expired routes from candidates.
- Focused unit tests cover valid signatures, tampering, wrong signing keys, TTL validation, multiple candidates, stale messages, withdrawal, and expiry.

The peer-management foundation is now also implemented in `ai-core::peer`:
- Peer records carry an Ed25519 identity key, endpoint, lifecycle status, independent route-import/export and membership-gossip permissions, and a per-peer route quota.
- The in-memory peer registry enforces explicit approval, suspends/revokes peers, disables permissions for non-approved states, and prevents ordinary updates from silently changing a peer's key.
- A challenge-response proof binds a fresh 256-bit nonce, one-time challenge ID, both node identities, protocol version, and challenge lifetime into an Ed25519 signature over RFC 8785 canonical JSON.
- Challenges expire after 60 seconds, are bounded to 256 pending entries, and are consumed on the first verification attempt to prevent replay.
- Tests cover approval lifecycle, permission gating, key continuity, correct proof, wrong key, expiry, identity binding, and replay rejection.

This is protocol logic only: peer records are not yet persisted, no operator-authenticated peer-management API is exposed, and the challenge exchange is not yet wired to a network transport or encrypted session. A successful proof demonstrates key possession; it does not by itself create a durable session.

This is an in-memory protocol model only. A signed forwarding-envelope model with chained hop signatures and loop checks is also implemented, but it is not yet connected to authenticated peer sessions or network exchange. Peer policy and challenge-response primitives are implemented in core, but persistent peer storage, operator-authenticated management endpoints, transport integration, persistent route storage, and local route ranking remain unimplemented.

## Membership and bounded routing-state design

The membership, neighbour-selection, and route-capacity design is specified in [M3 membership and bounded routing state](m3-membership-and-routing-state.md). This separates known membership, explicitly approved peers, active neighbours, and service routes. It also defines authenticated peer-session requirements, Fireflies-inspired but non-compatible neighbour selection, per-peer/global quotas, bounded message and query work, incremental summaries, and on-demand resolution.

The initial limits are proposed beta defaults for measurement, not protocol constants. The design explicitly does not claim global Sybil resistance or inherit Fireflies' formal guarantees.

## Remaining implementation sequence

1. **Peer management:** persist configured peers and establish authenticated peer sessions; verify the immediate advertiser against explicit local peer configuration.
2. **Persistent route table:** persist multiple candidate routes and withdrawal tombstones, retaining sequence state across restarts.
3. **Policy and resolution:** filter/rank routes and expose federated resolution through the API.
4. **Integration tests:** exercise two- and three-node topologies, propagation, withdrawal, stale messages, loops, and competing routes.
5. **Operational documentation:** describe peer configuration, trust boundaries, route inspection, and recovery.

## Acceptance criteria

M3 is complete when automated tests demonstrate that:

- Two independent nodes can establish a configured peer relationship.
- A service route announced by one node can be resolved through a peer by another node.
- Recipients can verify route announcement and withdrawal signatures.
- Invalid signatures and unauthorized withdrawals are rejected.
- A stale announcement cannot replace newer route state or resurrect a withdrawn route.
- A route is no longer eligible after its validity period expires.
- A route can be propagated across a multi-node topology without creating a routing loop.
- Multiple candidate routes to the same service are retained.
- Local policy can reject a peer/route and prefer one eligible route over another.
- Existing local registry registration, update, revocation, and discovery behavior continues to pass.

## Out of scope for M3

- Full BGP compatibility or direct participation in the public Internet routing system.
- Semantic or vector-based service search.
- Post-quantum signature migration.
- Lineage notarisation, token payments, or economic incentives.
- A global reputation or trust authority.
- Claims that a signed route guarantees service availability or service correctness.

## Security and trust boundary

A valid signature proves that an authorized key issued a particular route statement; it does not prove that the advertised endpoint is honest, safe, available, or fit for a client's purpose. Operators must apply peer and route policy, and clients must continue to apply their own service-record verification and trust policy.

M3 should be treated as a protocol and controlled-network milestone. Broad public federation should follow security review, abuse analysis, and multi-operator testing.
