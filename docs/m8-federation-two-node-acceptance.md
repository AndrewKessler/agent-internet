# M8 federation acceptance: two-node developer demonstration

Status: Passed in a controlled two-node environment
Date: 2026-12-23
Milestone: M8 Developer and Integration Layer

## Purpose

Record the live two-node acceptance demonstration performed after the Rust and Python SDK acceptance work. This supplements the deterministic CI and single-node live acceptance procedures with evidence that independently configured Agent Internet nodes can exchange signed agent descriptors and discover remote agents in both directions.

This is an internal controlled demonstration. It is not the M9 external beta and does not establish production readiness, global identity certification or service invocation.

## Architecture boundary

Agent Internet is the peer-based discovery and routing infrastructure. It provides node federation, peer authentication, descriptor exchange, provenance and discovery.

ACP is a separate agent-to-agent application communication layer. ACP messaging, conversations and boards are not part of this test. Discovering an agent or an MCP endpoint does not invoke it and does not authorize communication with it.

## Test topology

Two Agent Internet instances ran on the same Ubuntu VPS but were isolated as separate nodes:

| Property | Node A | Node B |
|---|---|---|
| Node ID | `node-a` | `node-b` |
| Local API bind | `127.0.0.1:3001` | `127.0.0.1:3002` |
| Peer TLS listener | `127.0.0.1:9443` | `127.0.0.1:9444` |
| Database | `/var/lib/agent-internet/registry.sqlite3` | `/var/lib/agent-internet-b/registry.sqlite3` |
| Service account | `agent-internet` | `agent-internet-b` |
| Node signing algorithm | Ed25519 | Ed25519 |
| Node identity | Separate key | Separate key |

Each node had its own systemd service, API admin token, database, node signing key, peer TLS key and certificate. Both trusted the same test CA. Each node had the other pinned as an approved bootstrap peer. Descriptor import and export permissions were enabled; route import/export and membership gossip were disabled.

The API listeners were loopback-only. Peer TLS listeners were also loopback-only because both instances were on the same host. The configured peer URLs used `https://localhost:9443` and `https://localhost:9444` for this same-host test. These addresses are not a template for separate hosts: a multi-host deployment needs reachable peer listener addresses, DNS names in certificate SANs, an appropriate trust-root distribution process and firewall rules limited to the peer transport.

## Test sequence and results

### 1. Peer bootstrap and authenticated transport

Both nodes loaded one explicitly pinned bootstrap peer. Peer TLS transport and authenticated descriptor exchange operated in both directions.

Result: passed.

### 2. Mixed-algorithm descriptor exchange

Node A initially contained four M8 SDK acceptance descriptors: two Ed25519 and two ML-DSA-65. Node B initially had no imported descriptors.

At first, Node B was configured with:

```ini
NODE_ALLOWED_SIGNATURE_ALGORITHMS=ed25519
```

Node A's sync log reported two accepted and two rejected descriptors. This was not a TLS or peer-authentication failure. The receiving node's configured algorithm allow-list did not include ML-DSA-65.

After both nodes were configured to allow both descriptor signature algorithms and restarted:

```ini
NODE_ALLOWED_SIGNATURE_ALGORITHMS=ed25519,ml-dsa-65
```

Node B's imported descriptor store contained all four Node A descriptors, with the expected algorithms and advertiser `node-a`.

Result: passed after aligning the receiving node's allowed algorithm set.

Operational lesson: every node must enable the signature algorithms it is expected to verify for imported agent descriptors. A node's own peer signing algorithm and the set of algorithms it accepts for verification are separate configuration decisions. Do not reduce an algorithm allow-list merely because the node itself signs with only one algorithm.

### 3. Federated discovery from Node B to Node A

Node B queried:

```http
GET /v1/agents/search/federated?q=Market%20Research&limit=20
```

It returned four peer-advertised descriptors from Node A. Each result had:

- `source: peer_advertised`
- `advertiser_peer_id: node-a`
- `signature_verified: true`

The response had `partial: false` and an empty `neighbour_errors` array.

Result: passed.

### 4. Publish a new agent on Node B using the Python SDK

The Python SDK was installed in an isolated virtual environment on the VPS:

```bash
cd /opt/agent-internet/sdks/python
python3 -m venv .venv
.venv/bin/pip install -e .
```

The existing `scripts/live_acceptance.py` was run against Node B using Node B's operator token supplied from its root-controlled environment file. The token was not printed or committed. The script generated a unique agent ID and ephemeral Ed25519 signing seed.

All local acceptance checks passed:

- Identity registration, signed publication and retrieval.
- Capability discovery.
- Local search.
- Federated search response parsing.

The script reported five federated results and `partial=False`.

The new agent ID was:

```text
agent:acceptance:python-6cfccf4cd01149e29512eb6dcd1bbf45
```

Result: passed.

### 5. Federated discovery from Node A to Node B

Node A queried federated search and located the exact new Node B agent. The result was:

```json
{
  "agent_id": "agent:acceptance:python-6cfccf4cd01149e29512eb6dcd1bbf45",
  "name": "M8 Acceptance Python Research Agent",
  "source": "peer_advertised",
  "advertiser_peer_id": "node-b",
  "signature_verified": true,
  "identity_bound": false
}
```

The response had `partial: false` and no neighbour errors.

Result: passed.

## Acceptance summary

| Capability | Result |
|---|---|
| Two isolated node instances | Passed |
| Explicit reciprocal peer bootstrap | Passed |
| Authenticated peer TLS transport | Passed |
| Descriptor exchange in both directions | Passed |
| Ed25519 descriptor verification | Passed |
| ML-DSA-65 descriptor verification | Passed |
| Federated discovery Node A to Node B | Passed |
| Federated discovery Node B to Node A | Passed |
| Python SDK live publication on Node B | Passed |
| Complete federated responses in observed queries | Passed |

## Security interpretation: signature verification is not identity binding

The federated results correctly exposed both fields:

- `signature_verified: true` means the descriptor's signature verified against the public key carried in that signed descriptor.
- `identity_bound: false` means the receiving node did not establish that the descriptor's agent ID and signing key correspond to an identity binding in its own local operator-controlled identity registry.

This is an intentional distinction in the current model. A peer-advertised descriptor can be cryptographically intact and attributed to an authenticated immediate advertiser without being locally identity-bound or endorsed by the receiving node. Do not describe `signature_verified: true` as proof of global identity certification, reputation or operator approval.

Peer authentication establishes which configured peer supplied the descriptor. Descriptor signature verification establishes integrity under the descriptor's included key. Local identity binding is a separate trust fact.

## Scope limits and follow-up

This acceptance does not test or claim:

- ACP messaging or agent-to-agent communication.
- Agent invocation, MCP endpoint reachability or endpoint health.
- Route exchange, route selection or membership gossip.
- Three-or-more-node transitive descriptor propagation.
- Independent physical hosts or independent operators.
- Production CA lifecycle, certificate rotation or Internet-facing peer firewall policy.
- Global agent identity certification or reputation.

The test used two separate services on one VPS. It proves the demonstrated two-node protocol path, not operational independence of the underlying hardware or hosting provider.

## Reproduction guide

See [Developer guide: operating a two-node federation](m8-federation-developer-guide.md) for the node configuration, bootstrap peer file, TLS requirements, algorithm allow-list, Python SDK setup, test commands and troubleshooting notes.

The existing [M8.4 developer integration acceptance](m8.4-developer-integration-acceptance.md) remains the single-node Rust and Python SDK acceptance procedure.
