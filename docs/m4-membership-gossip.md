# M4.2: Membership Candidate Gossip

## Purpose and trust model

M4.2 lets mutually authenticated neighbours exchange bounded hints about other peer identities. It is a discovery mechanism only. Receiving a candidate does **not** add it to the configured peer store, approve it, make it an active neighbour, or cause an outbound connection.

The authenticated advertiser is the source of the hint. The candidate's identity and public key are claims supplied by that advertiser; the protocol does not treat those claims as proof that the candidate controls the corresponding private key. Operators must verify identity and key material independently before adding a candidate through the normal peer-configuration workflow.

## Permission

Membership gossip is opt-in per configured peer. Set `permissions.membership_gossip: true` on the local peer record to permit that authenticated neighbour to send candidate hints and to permit this node to send its own approved peer list to that neighbour. The default is false. Route import/export permissions remain independent.

## Exchange behaviour

- Runs over the existing TLS 1.3 hybrid-only channel after mutual application-identity authentication.
- Uses explicit `membership_gossip_request` and `membership_gossip_response` wire discriminators, protocol version 1.
- A batch is limited to 32 candidates, matching the maximum configured peer count.
- Only locally configured, approved peer identities are advertised. Untrusted candidates are not relayed onward automatically.
- Candidate hints contain peer ID, signature algorithm, public key and HTTPS endpoint; local permissions and approval state are never imported.
- Candidate hints already present in local trusted peer configuration are ignored.
- The candidate store is separate from `PeerStore`, has a 256-entry cap and expires hints 24 hours after local receipt.
- Conflicting key material for an already observed candidate identity is rejected rather than overwritten.

## Operator review

List untrusted hints using the operator-authenticated endpoint:

```http
GET /v1/admin/membership/candidates
Authorization: Bearer <ADMIN_TOKEN>
```

Review the candidate's identity, public key and endpoint out of band. If verified, add it through the existing `POST /v1/admin/peers` workflow and explicitly approve it using the peer status endpoint. Approval and permissions are always local decisions. A candidate hint alone must never be used as the basis for approval.

## Deliberate limitations

M4.2 does not implement a public directory, automatic peer approval, transitive forwarding of untrusted hints, candidate key attestation, or reputation scoring. The authenticated advertiser is accountable for the hint's provenance, but does not confer trust on the candidate. The gossip exchange is bounded and permissioned to reduce unsolicited discovery traffic and prevent candidate-store growth from becoming unbounded.
