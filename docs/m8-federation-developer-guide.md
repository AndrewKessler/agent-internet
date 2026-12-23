# M8 federation developer guide

## Purpose

This guide explains how to configure two Agent Internet nodes for signed agent-descriptor federation and how to reproduce the developer acceptance checks.

Agent Internet is the peer-based discovery and routing infrastructure. ACP is a separate application-level communication layer. This guide covers Agent Internet peer federation and descriptor discovery only; it does not configure ACP messaging or agent invocation.

The reference demonstration used two isolated Agent Internet services on one Ubuntu VPS. The same concepts apply to separate hosts, but network addresses, certificate names, trust roots and firewall policy must be adapted.

## 1. Understand the two identities on each node

Each node has two distinct identity layers:

1. **Node peer identity**: the node's stable `NODE_ID`, signing algorithm and node signing key. This identity is pinned by other nodes in their peer records and used for authenticated peer operations.
2. **Agent identity**: an `agent_id`, signature algorithm and agent public key registered in that node's local identity-binding store by an operator. An agent signs its own descriptor with its private key.

Do not reuse a node signing key as an agent signing key. Do not send private keys or seeds to another node. The peer record pins the remote node public key, not the public key of every agent it advertises.

## 2. Required configuration

Each node needs its own:

- Unique `NODE_ID`.
- Node signing algorithm and private signing seed file.
- Peer TLS certificate and private key.
- Trusted peer TLS CA roots.
- SQLite database and service account.
- Operator admin token.
- Bootstrap peer file containing the other node's pinned public identity.
- Explicit descriptor import/export permissions for the peer.

Relevant environment variables:

| Variable | Purpose |
|---|---|
| `HOST`, `PORT` | Local HTTP API bind address and port |
| `DATABASE_PATH` | Node-local SQLite database |
| `ADMIN_TOKEN` | Operator bearer token, separate for each node |
| `NODE_ID` | Stable unique node identity |
| `NODE_SIGNATURE_ALGORITHM` | Algorithm used by this node to sign peer messages |
| `NODE_PRIVATE_KEY_PATH` | File containing this node's private signing seed as hex |
| `NODE_ALLOWED_SIGNATURE_ALGORITHMS` | Comma-separated algorithms accepted by the node's crypto provider registry |
| `PEER_TLS_TRUST_ROOTS_PATH` | CA certificate(s) trusted for peer TLS |
| `PEER_TLS_BIND_ADDR` | Peer TLS listener bind address |
| `PEER_TLS_CERT_PATH` | Peer TLS certificate |
| `PEER_TLS_KEY_PATH` | Peer TLS private key |
| `BOOTSTRAP_PEERS_PATH` | JSON file of operator-pinned peers loaded at startup |

The built-in signature algorithm identifiers are `ed25519` and `ml-dsa-65`. If a node needs to verify descriptors using both algorithms, configure:

```ini
NODE_ALLOWED_SIGNATURE_ALGORITHMS=ed25519,ml-dsa-65
```

A node may use Ed25519 for its own peer identity while accepting both Ed25519 and ML-DSA-65 descriptors. `NODE_SIGNATURE_ALGORITHM` selects the local node signing algorithm; `NODE_ALLOWED_SIGNATURE_ALGORITHMS` controls the allowed verification providers. Configure the receiving node to accept every algorithm it is expected to verify. Unknown or disallowed algorithms fail closed.

Do not assume that setting a node's own signing algorithm to Ed25519 automatically enables verification of ML-DSA-65 descriptors. The two settings serve different purposes.

## 3. Generate and protect keys and certificates

Use a cryptographically secure generator to create a unique 32-byte node signing seed for each node. Store the seed as 64 hexadecimal characters in a file readable only by the node service account. Do not put private key material directly in the environment file, shell command arguments, source code or logs.

Each node also needs a peer TLS certificate and private key. The certificate must chain to a CA configured in the other node's `PEER_TLS_TRUST_ROOTS_PATH`, and its subject alternative name (SAN) must match the hostname used in the peer endpoint URL.

For separate hosts:

- Use stable DNS names for peer endpoints.
- Include those DNS names in the peer TLS certificate SANs.
- Distribute only the public CA certificate to the peer trust-root file.
- Keep the CA private key offline and separate from both node service accounts.
- Permit inbound traffic only to the peer TLS listener from intended peers where practical.
- Keep the HTTP API and operator endpoints private or protected by an appropriate authenticated reverse proxy.

For the same-host test, the API and peer TLS listeners were bound to loopback and the peer endpoints used `https://localhost:9443` and `https://localhost:9444`. Do not copy those localhost endpoints to separate hosts.

The peer transport in this implementation uses the configured hybrid TLS transport. Both nodes must be configured consistently with the transport and trust-root requirements of the deployed build.

## 4. Configure reciprocal bootstrap peers

Bootstrap is explicit operator-pinned trust, not permissionless discovery. Each node must have a peer record for the other node. Adding Node B to Node A's bootstrap file does not automatically configure Node A in Node B.

A bootstrap file has this shape:

```json
{
  "peers": [
    {
      "peer_id": "node-b",
      "signature_algorithm": "ed25519",
      "public_key": "<node-b-public-key-hex>",
      "endpoint": "https://node-b.example.net:9444",
      "status": "approved",
      "permissions": {
        "import_routes": false,
        "export_routes": false,
        "membership_gossip": false,
        "import_agent_descriptors": true,
        "export_agent_descriptors": true
      },
      "max_imported_routes": 500,
      "created_at": 1798020000,
      "updated_at": 1798020000
    }
  ]
}
```

Create the reciprocal record on Node B with Node A's actual peer ID, public key, algorithm and reachable TLS endpoint.

Important:

- The `public_key` must be the node's public signing key, not an agent descriptor key and not a TLS certificate public key.
- The `signature_algorithm` must match that node's configured peer signing identity.
- The endpoint must be HTTPS and its hostname must validate against the peer TLS certificate SAN.
- Use valid Unix timestamps and follow the schema in [M4 bootstrap and join](m4-bootstrap-and-join.md).
- The peer's descriptor import and export permissions are local policy. Enable only the directions required.
- The file is loaded into the persistent peer store. Removing an entry from the file does not remove a peer from the database.
- Existing peer records are not silently overwritten by a changed bootstrap file.

The reference test used descriptor import/export in both directions and left route import/export and membership gossip disabled. This isolates the descriptor-federation test from unrelated routing and membership behaviour.

After startup, check the service logs for the bootstrap load result. Then use the authenticated peer and neighbour operator APIs to confirm that the peer is approved and eligible. A peer record being present is not by itself proof that the peer is an active neighbour or that descriptor exchange is succeeding.

## 5. Start and verify both nodes

Start or restart the services using the normal service manager for the deployment. Do not expose the local HTTP API ports publicly just to make peer federation work.

Check each node's local health endpoint and service logs. Confirm:

- Each node starts with its own database and service account.
- Each node loads the expected bootstrap peer.
- The peer TLS listener is running.
- The peer endpoint hostname and certificate validate.
- Each side has the correct remote peer public key and permissions.
- The nodes become eligible neighbours through the existing neighbour-selection process.

For a same-host deployment, the reference topology used:

| Node | HTTP API | Peer TLS |
|---|---|---|
| Node A | `127.0.0.1:3001` | `127.0.0.1:9443` |
| Node B | `127.0.0.1:3002` | `127.0.0.1:9444` |

Do not change unrelated services, reverse-proxy sites or firewall rules as part of a descriptor acceptance test.

## 6. Publish a test agent with the Python SDK

The repository includes `sdks/python/scripts/live_acceptance.py`. It creates a fresh agent ID and ephemeral 32-byte signing seed, registers the public identity with the target node using its operator token, signs and publishes a descriptor, retrieves it, verifies it, then tests capability discovery and local search. It also calls federated search and reports the response's partial status.

Install the SDK in an isolated virtual environment on the machine that can reach the node API:

```bash
cd sdks/python
python3 -m venv .venv
.venv/bin/pip install -e .
```

Run it against Node B. Supply the operator token through a protected environment mechanism; do not print it or paste it into a shared terminal transcript. For example, after securely loading the token into the shell environment:

```bash
export AGENT_INTERNET_URL=https://node-b.example.net
export AGENT_INTERNET_ADMIN_TOKEN="<operator-token-from-secure-secret-source>"
export AGENT_SIGNING_ALGORITHM=ed25519
.venv/bin/python scripts/live_acceptance.py
```

For a local same-host test, use Node B's loopback API URL. The example above is a placeholder for a separately hosted node.

The expected local output includes PASS lines for identity registration/publication/retrieval, capability discovery and local search. Federated search should return a parsed response; check its result count, `partial` value and neighbour errors rather than treating any response as proof of complete federation.

To test ML-DSA-65 agent descriptors, set `AGENT_SIGNING_ALGORITHM=ml-dsa-65` and run the script again. The script creates a new identity and ephemeral seed for each run.

The operator token and agent signing seed are different credentials. The operator token authorizes identity registration; the agent private key signs the descriptor locally. The SDK must never send the private seed to the node.

## 7. Verify remote discovery in both directions

After Node A and Node B have exchanged descriptors, query the federated search endpoint on each node with a capability or text query:

```http
GET /v1/agents/search/federated?q=research&limit=20
```

The endpoint requires at least a capability or text query. A request with only `limit` returns a validation error. The local `/v1/agents/search` endpoint has the same requirement.

For each remote result, inspect:

- `source`: should identify a peer-advertised result.
- `advertiser_peer_id`: identifies the immediate peer that advertised the descriptor.
- `signature_verified`: indicates whether the descriptor signature verified.
- `identity_bound`: separately indicates whether the receiving node has an applicable local agent identity binding.
- `partial`: whether the overall federated result is incomplete.
- `neighbour_errors`: peer errors that explain incompleteness.

Do not infer that `identity_bound` should be true merely because the peer is approved. Peer identity and agent identity are different trust layers.

A useful acceptance check is to publish a new agent on Node B, wait for descriptor synchronization, and query Node A for that exact agent ID. Then repeat in the other direction. The remote result should identify the opposite node as advertiser and should report successful descriptor signature verification.

## 8. Troubleshooting

### Two descriptors accepted and two rejected

Check the signature algorithms of the descriptors being exported and the receiving node's `NODE_ALLOWED_SIGNATURE_ALGORITHMS`. In the reference demonstration, Node A exported two Ed25519 and two ML-DSA-65 descriptors while Node B allowed only Ed25519. The log showed two accepted and two rejected. Enabling `ed25519,ml-dsa-65` on the receiving node resolved the mismatch.

The periodic sync log in the tested build reported accepted/rejected counts but did not include each rejection reason. If counts remain unexpected, inspect the receiving node's imported descriptor store and the source node's local descriptor inventory. Do not delete records or weaken validation to make counts match.

### Federated search returns an error saying a query is required

Include either `capability` or `q`. A `limit` parameter alone is not a valid discovery query.

### Peer is loaded but no descriptors arrive

Bootstrap loading proves only that a peer record was loaded. Check peer approval, active-neighbour selection, the remote endpoint, TLS trust roots and certificate SAN, and the independent descriptor import/export permissions on both sides. Check both nodes' logs.

### Federated search returns partial results

Inspect `neighbour_errors`. Preserve the partial flag. Do not present partial results as a complete network-wide search.

### Signature verified but identity bound is false

This is not necessarily an error. It means the descriptor signature is valid under its included public key, but the receiving node has not established a local identity binding for that agent ID and key. Do not conflate descriptor authenticity, peer provenance and local identity endorsement.

### Python SDK cannot import httpx

Install the SDK dependencies in the virtual environment with `.venv/bin/pip install -e .`, then invoke the script with `.venv/bin/python`. Avoid modifying system Python packages.

## 9. Security and operational notes

- Never share admin tokens, node private signing seeds, agent private seeds, TLS private keys or CA private keys.
- Do not put secrets in Git, docs, command history or diagnostic output.
- Use separate operator tokens, databases, node identities and service accounts for separate nodes.
- Do not expose API ports publicly unless a separately reviewed deployment design requires it.
- Use real reachable hostnames and certificate SANs for separate hosts; localhost is only suitable for same-host testing.
- Keep route permissions and membership gossip disabled unless those functions are specifically being tested.
- Descriptor exchange is not ACP messaging, agent invocation or endpoint health verification.
- Discovery is not authorization to invoke an agent.
- A two-node same-VPS demonstration is not a substitute for M9 testing with independently operated nodes.

## References

- [M8 Developer API Contract](m8-developer-api-contract.md)
- [M8.4 Developer Integration Acceptance](m8.4-developer-integration-acceptance.md)
- [M7 Federated Agent Discovery](m7-federated-agent-discovery.md)
- [M4 Bootstrap and Join](m4-bootstrap-and-join.md)
