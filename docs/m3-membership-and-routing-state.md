# M3 Design: Membership, Neighbour Selection, and Bounded Routing State

## Status

M3 implementation is in progress. The core peer lifecycle and mutual challenge-response primitives are implemented, with reciprocal five-minute in-memory session credentials. The signature-provider registry supports Ed25519 and FIPS 204 ML-DSA-65, with a runtime allow-list and no algorithm negotiation fallback. Peer records, route announcements, withdrawals and forwarding hops carry signature algorithm identifiers; route and forwarding signatures can use ML-DSA-65. The RustCrypto ML-DSA implementation has not been independently audited. Bearer credentials are not yet cryptographically bound to a TLS connection. Route-exchange handlers, quota enforcement, neighbour management, and federated resolution remain outstanding. The numeric limits below are conservative beta defaults for measurement, not protocol constants.

## 1. Scope and terminology

Agent Internet separates four concepts that must not be conflated:

1. **Known membership:** node identities an operator has learned about.
2. **Approved peers:** nodes the local operator has explicitly authorised for a defined relationship.
3. **Active neighbours:** the bounded subset of approved peers with which this node currently maintains an active protocol session or gossip relationship.
4. **Routes:** signed claims that a service can be reached through an origin and a forwarding path.

Knowing a node exists does not make it trusted. Approving a peer does not require importing every route it knows. Selecting a route does not establish that its endpoint is safe or available.

A peer relationship is directional policy at each operator. If A approves B, that does not imply B approves A. A session may be mutually authenticated while route-import and route-export permissions remain independently configured.

## 2. Threat model and security goals

The design should limit the impact of:

- **Sybil identities:** one operator creates many node identities to gain disproportionate influence.
- **Eclipse attacks:** an attacker manipulates a node's neighbour set so it sees only attacker-controlled information.
- **Route flooding:** a peer advertises excessive numbers of routes, oversized messages, or excessive updates.
- **Route poisoning:** a peer advertises false, misleading, or strategically unattractive paths.
- **Replay and stale state:** old announcements or withdrawals overwrite newer state or resurrect withdrawn routes.
- **Peer impersonation:** a sender claims the identity of an approved peer but cannot prove possession of its configured key.
- **Resource exhaustion:** membership, sessions, queues, route candidates, or resolution requests exceed configured limits.

Cryptographic signatures authenticate statements and their signers; they do not establish honesty, service quality, endpoint safety, or truthfulness. Random neighbour selection alone does not solve Sybil attacks. Admission policy and resource limits remain necessary.

## 3. Membership and peer lifecycle

### 3.1 Operator-controlled admission for the M3 beta

M3 begins with explicit peer admission. A peer record is created or approved by local operator action and contains at least:

- Stable peer ID.
- Signature algorithm identifier and encoded public key.
- One or more configured connection addresses.
- Administrative state: pending, approved, suspended, or revoked.
- Permissions: may import routes, may export routes, may participate in membership gossip.
- Per-peer resource limits and policy metadata.
- Creation/update timestamps.

Unknown nodes may be discovered as candidates, but discovery must not automatically promote them to approved peers. An unknown peer cannot inject routes into the local routing table.

Peer key changes require an explicit authenticated rotation procedure or operator re-approval; a changed key must not silently inherit the previous peer's trust.

### 3.2 Authenticated peer sessions

A network session must prove possession of the public key stored in the approved peer record. The handshake uses a fresh challenge/nonce and domain-separated signatures binding both node identities, both public keys, algorithm identifiers, protocol version, and challenge lifetime. The challenger signs the challenge; the responder verifies it against its configured peer record and signs a response. Both sides prove possession and receive local session credentials. Replayed challenges fail.

The transport must be encrypted and authenticated in deployment. The application-level identity check remains mandatory even when transport security is used. The current server implements the mutual challenge/response endpoints and issues reciprocal five-minute bearer credentials held in memory. Requests presenting a credential are mapped back to the configured peer ID, and approval is rechecked; suspension/revocation invalidates active credentials. This is application-level mutual authentication, not cryptographic binding to a particular TCP/TLS connection. The API must only be exposed through the trusted HTTPS reverse proxy. An outbound peer client and transport/session binding remain future work before route exchange is enabled.

A valid session authenticates the peer; it does not by itself authorise route import, route export, or membership changes. Those are separate policy decisions.

### 3.3 Lifecycle

- **Pending:** discovered or proposed, no route import.
- **Approved:** locally authorised; session and permissions may be established.
- **Suspended:** temporarily deny new sessions and route imports; retain audit/state for review.
- **Revoked:** deny sessions and imports, remove routes learned solely through that peer subject to withdrawal/tombstone rules.

Revocation should take effect locally immediately. Operators should be able to inspect which routes and downstream advertisements were learned from a peer.

## 4. Membership gossip and neighbour selection

### 4.1 Fireflies-inspired, not Fireflies-compatible

Fireflies is a research reference for secure, scalable membership and gossip. M3 should borrow the separation of membership knowledge from a smaller communication neighbourhood, and the use of verifiable membership information. M3 does not claim to implement the Fireflies protocol or inherit its formal guarantees.

The initial beta should not accept arbitrary public membership gossip as authority to establish trust. Membership information received from a peer is an untrusted candidate hint until checked against local policy.

### 4.2 Bounded neighbour set

A node may know about more approved peers than it keeps active simultaneously. Active neighbours are selected from the locally approved and eligible peer set. The selection process should avoid relying only on a peer's self-reported preferred neighbours.

For the beta, neighbour selection can use a deterministic pseudorandom ranking over:
- local node ID,
- peer ID,
- a periodically changing epoch value,
- a locally controlled secret or unpredictable epoch seed.

Only approved, eligible peers are candidates. The implementation must avoid allowing a remote peer to choose the epoch seed or grind arbitrary identities into guaranteed neighbour positions.

Maintain a small amount of controlled diversity where possible (for example, operator or administrative grouping metadata) so a single known administrative domain cannot occupy every neighbour slot. This is a mitigation, not a proof against collusion.

### 4.3 Liveness

A missed heartbeat is evidence of suspected unreachability, not proof of maliciousness or permanent failure. Use bounded timeouts and multiple observations before marking a peer suspect. A peer can recover through a fresh authenticated session.

Do not let one peer unilaterally declare another peer dead. Membership state should record observation source and freshness, and local policy should decide when to suspend or replace a neighbour.

## 5. Route state and resource limits

### 5.1 Initial beta defaults

These are configurable starting limits to validate with benchmarks and multi-node tests:

| Setting | Initial default | Purpose |
|---|---:|---|
| Approved peers | 32 | Bounds configured trust relationships |
| Active neighbours | 8 | Bounds concurrent neighbour relationships |
| Imported routes per peer | 500 | Prevents one peer consuming the full table |
| Active routes per node | 10,000 | Bounds total route state |
| Candidates per service | 5 | Retains alternatives without unbounded fan-out |
| Forwarding hops | 32 | Bounds path size and loop-check cost |
| Announcement batch size | 100 | Bounds work per exchange message |
| Maximum encoded message size | 1 MiB | Rejects oversized protocol messages |
| Maximum route lifetime | 24 hours | Bounds stale route validity |

These values are implementation defaults, not consensus parameters. Operators may lower them. Raising them should require explicit configuration and should remain subject to global hard ceilings.

### 5.2 Quota accounting

Count routes by the authenticated immediate advertiser, not by an unverified field in the payload. A forwarded route consumes quota for the peer that sent it to this node. Also track origin and route identity for provenance and abuse analysis.

Enforce both per-peer and global limits. A peer must not be able to bypass quotas by varying route IDs, service names, capabilities, or batch boundaries.

When a quota is reached:
- Reject new imports from that peer with a clear, bounded error.
- Do not evict a valid route from another peer merely to accommodate the new route.
- Apply deterministic local selection among that peer's eligible routes if partial acceptance is explicitly enabled.
- Record counters and rate-limit repeated rejected updates.

### 5.3 Candidate selection and eviction

Retain up to five candidates per service by default. Eligibility checks precede ranking: valid origin signature, valid forwarding chain, approved immediate advertiser, permitted import policy, unexpired announcement, acceptable sequence, and available quota.

Ranking is local policy, not a global truth. A baseline policy may consider configured peer preference, origin/path provenance, hop count, freshness, and locally observed availability. Hop count alone must not determine trust or preference.

Expired and withdrawn announcements become ineligible immediately. Withdrawal tombstones and highest-seen sequence values must be retained for a bounded replay-protection period that is at least as long as the maximum route lifetime plus clock-skew allowance; persistence is required so restart does not resurrect stale state.

### 5.4 Bounded work beyond route count

Route-count limits alone are insufficient. Bound:
- inbound message size and batch size;
- concurrent sessions and in-flight requests per peer;
- announcement/update frequency per peer;
- resolution fan-out, depth, and timeout;
- queue lengths and per-peer buffering;
- maximum capabilities/constraints payload size and nesting depth.

Reject malformed or over-limit messages before expensive processing where possible. Apply backpressure rather than allowing unbounded queues.

## 6. Route distribution and on-demand resolution

M3 should support two complementary mechanisms:

1. **Incremental route exchange:** approved peers exchange changes, withdrawals, and compact summaries rather than repeatedly transferring entire tables.
2. **On-demand resolution:** when a route is not locally known, the resolver may query a bounded set of eligible neighbours with a request ID, deadline, hop budget, and loop-prevention context.

Summaries are hints, not proof. Every imported route must pass the same signature, freshness, path, peer-identity, and local-policy checks as a directly received announcement.

Resolution must have bounded fan-out and depth, deduplicate repeated responses, preserve provenance, and avoid forwarding a query back to a node already in its query path. A response should identify the origin and the peer/path by which it was learned.

A node should not need a complete copy of global membership or every service route to resolve a service. Its local route table is a bounded cache; neighbour queries provide a controlled path to information outside that cache.

## 7. Implementation sequence

1. Persist peer records and lifecycle state; add operator-authenticated peer-management controls. (SQLite persistence and an initial single-token operator API are implemented; production credential management and multi-operator controls remain open.)
2. Implemented mutual application-level challenge-response with reciprocal short-lived session credentials. Ed25519 and ML-DSA-65 providers are available, with explicit runtime algorithm allow-listing; route announcement, withdrawal and forwarding signatures are algorithm-agile. Remaining: outbound peer client and binding credentials to the authenticated transport/session.
3. Enforce route-import permission and per-peer/global quotas at the route-table boundary.
4. Add persistent route state and withdrawal tombstones. (The SQLite storage primitive is implemented and initialized by the server; it is not yet connected to peer exchange or federated resolution.)
5. Implement bounded neighbour selection and liveness.
6. Add incremental exchange and summaries.
7. Add bounded on-demand federated resolution.
8. Test two- and three-node topologies, including unknown-peer injection, key mismatch, replay, peer revocation, route flooding, quota isolation, neighbour churn, and resolution loops.

## 8. Acceptance criteria

- Unknown or unapproved peers cannot import routes.
- Both peers prove possession of their configured signing keys; key mismatch and replayed challenges fail. Transport-level session binding remains outstanding.
- Import/export permissions are independent and enforced.
- Per-peer and global route limits are enforced under concurrent updates.
- One peer cannot evict another peer's routes by flooding.
- Candidate counts, message sizes, batches, queues, sessions, and resolution fan-out are bounded.
- Neighbour selection only selects eligible approved peers and does not accept a peer's self-asserted neighbour list as authoritative.
- Peer failure observations do not allow one peer to unilaterally evict another.
- Route provenance identifies the immediate advertiser and origin.
- Revocation prevents further imports and removes or invalidates routes learned solely through the revoked peer.
- Restart preserves peer state, route sequence state, and withdrawal tombstones.
- Existing M1 registry behaviour remains unchanged.

## 9. Explicit non-goals and open questions

- This design does not provide a global Sybil-resistant identity system. Permissionless identities can still be created; admission controls, operator relationships, rate limits, and potentially future economic or institutional mechanisms are separate controls.
- This design does not implement full Fireflies or claim its formal security properties.
- This design does not require every node to maintain a global membership list.
- The initial beta uses operator-approved peers. Open peer discovery/admission requires a separate threat model and abuse-control design.
- Neighbour-selection randomness, epoch distribution, and resistance to operator-domain concentration need review before public federation.
- Numeric defaults must be benchmarked and revised using observed memory, CPU, network, and route-churn behaviour.
