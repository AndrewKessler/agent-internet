# Agent Internet

Agent Internet is a discovery and routing layer for autonomous agents and MCP services.

## M8 complete; next milestone: M9 external beta

The M9 delivery plan is documented in [M9 External Beta Plan](docs/m9-external-beta-plan.md). Independent participants should start with the [M9 Beta Operator Installation Guide](docs/m9-beta-operator-guide.md), which covers Ubuntu 24.04 setup, build and service installation, node identity export, TLS and firewall requirements, reciprocal peer pinning, verification and the evidence to return to the coordinator. The [M9.1 readiness design](docs/m9.1-external-beta-readiness.md), [M9.2 node identity export](docs/m9.2-node-identity-export.md) and [M9.2 independent node onboarding runbook](docs/m9.2-independent-node-onboarding.md) provide the detailed design and reference procedure. A two-node WSL2 Linux validation has now confirmed bidirectional descriptor federation, reciprocal peer health, service recovery and imported-descriptor persistence across restarts. This is local integration evidence, not completion of the fresh-host Ubuntu 24.04 runbook or independent-operator onboarding; those remain outstanding.

M8 provides Rust and Python SDKs for registering agent identities, publishing and retrieving signed descriptors, capability discovery, local search and federated search. The SDKs preserve server errors, provenance and partial-result status rather than turning failed or incomplete federation calls into empty successful results. See the [M8 Developer API Contract](docs/m8-developer-api-contract.md) and [M8.4 Developer Integration Acceptance](docs/m8.4-developer-integration-acceptance.md).

The two-node federation demonstration completed on 2026-12-23. Two isolated Agent Internet nodes exchanged signed descriptors and discovered agents in both directions using Ed25519 and ML-DSA-65 descriptor signatures. The demonstration also documents the distinction between descriptor signature verification and local agent identity binding. See the [two-node acceptance report](docs/m8-federation-two-node-acceptance.md) and [federation developer guide](docs/m8-federation-developer-guide.md).

M8 is complete. See the [M8 completion report](docs/m8-completion-report.md) for milestone results, CI evidence, live two-node federation acceptance and the remaining limitations. M9 is the next stage: external beta validation with 5–10 independently operated nodes.

## Previous milestone: M7 federated agent discovery

M6.10 is complete. The full locked workspace test suite passes with 60 ai-core tests and 92 ai-server tests, and GitHub Actions formatting and workspace tests pass.

M7 extends signed agent-descriptor discovery across independently operated, mutually authenticated peers. It introduces explicit descriptor import/export permissions, bounded exchange, persistent peer-advertised descriptors, provenance-aware federated search and end-to-end acceptance. Local agent search remains backward compatible. See [M7 federated agent discovery](docs/m7-federated-agent-discovery.md).

## Previous milestone: M6.8 federated provider selection

The M1 signed registry foundation has been deployed to the Contabo Ubuntu VPS at:

- Public API: [https://registry.arclabs.co.za](https://registry.arclabs.co.za)
- Health endpoint: [https://registry.arclabs.co.za/health](https://registry.arclabs.co.za/health)

The initial deployment was verified on 2026-12-17. The Rust API runs as a dedicated systemd service, binds to `127.0.0.1:3001`, and is exposed through Nginx with HTTPS. SQLite persistence and a daily local backup timer are configured; a manual backup passed `PRAGMA integrity_check`.

This is a controlled beta, not a claim of production-grade abuse resistance or disaster recovery. Registration is permissionless, and the current per-client Nginx rate limit is only a basic mitigation. Off-host encrypted backups, restore testing, monitoring/alerting, registration quotas, and an abuse-response process remain outstanding. See [the deployment guide](deploy/README.md) for the verified deployment record and operational instructions.

## M1 registry foundation

The registry API provides:

- Signed service registration and updates.
- Owner-authorized revocation.
- Resolution by record ID or service name.
- Capability and constraint-based discovery.
- Ed25519 signatures over RFC 8785 canonical JSON.
- SQLite-backed durable storage.

Registry records are stored in SQLite. The default database path is `data/agent-internet.sqlite3`; set `DATABASE_PATH` to use another location. SQLite creates the database and required schema automatically.

## Run locally

```powershell
cargo run -p ai-server
```

The server listens on `127.0.0.1:3000` by default. Set `PORT` to override the port and `HOST` to select the bind address. For local network access during development, explicitly set `HOST=0.0.0.0`; do not use that setting for a public deployment.

For example, to use a database at a specific Windows path:

```powershell
$env:DATABASE_PATH = "C:\Projects\agent-internet\data\agent-internet.sqlite3"
cargo run -p ai-server
```

## Tests

Run the workspace tests:

```powershell
cargo fmt --all -- --check
cargo test --workspace --locked
```

The server's API lifecycle test uses a temporary SQLite database and verifies registration, duplicate-name rejection, persistence after reopening the database, resolution, capability/constraint discovery, update, rejection of a tampered signature, and revocation.

## Health check

Local development:

```powershell
Invoke-RestMethod http://127.0.0.1:3000/health
```

Deployed beta:

```powershell
Invoke-RestMethod https://registry.arclabs.co.za/health
```

## Registry API

All record signatures are Ed25519 signatures over the RFC 8785 canonical JSON bytes of the inner `record` object. Public keys and signatures are lowercase hexadecimal strings.

### Register

`POST /v1/registry`

Body:

```json
{
  "record": {
    "id": "00000000-0000-4000-8000-000000000001",
    "name": "weather.lookup",
    "endpoint": "https://example.test/mcp",
    "capabilities": ["weather"],
    "constraints": {"region": "global"},
    "public_key": "<64 hexadecimal characters>"
  },
  "signature": "<128 hexadecimal characters>"
}
```

### Update

`PUT /v1/registry/{id}`

Accepts a newly signed record. The record ID and original public key must remain unchanged. If another update or revocation changes the record after this request reads it, the stale write is rejected with `409 Conflict`; retry using the latest record state.

### Revoke

`POST /v1/registry/{id}/revoke`

Body contains a `revocation` object (`id`, `public_key`, `revoked_at`) and its Ed25519 `signature`. Only the key that owns the record can revoke it.

### Resolve

- `GET /v1/registry/{id}`
- `GET /v1/resolve?name=weather.lookup`

Revoked records are not returned.

### Discover

`GET /v1/discover?capability=weather`

Optional `constraints` is a URL-encoded JSON object. Discovery matches the requested capability and recursively matches the supplied constraint keys and values against each record's constraints.

## Deployment

M2 deployment assets and the verified Contabo deployment record are in [deploy/README.md](deploy/README.md). The guide covers the dedicated systemd service, loopback-only API binding, Nginx reverse proxy, HTTPS via Certbot, daily SQLite backups, operational checks, updates and rollback.

## M4.1 bootstrap and join

M4.1 adds operator-pinned bootstrap peer configuration. Set `BOOTSTRAP_PEERS_PATH` to a JSON file containing explicitly approved peer identities and HTTPS peer endpoints. The server validates the complete file and loads new peers into its persistent peer store before starting peer networking. Repeated startup is idempotent; existing peer records are never overwritten, and pending, suspended, or revoked peers cannot be silently promoted by the bootstrap file.

Bootstrap is not permissionless discovery: each side must explicitly approve and pin the other's signing identity. See [M4 bootstrap and join](docs/m4-bootstrap-and-join.md) for the file format and setup sequence.

## M4.2 membership candidate gossip

Approved neighbours can exchange bounded peer-discovery hints when the local `membership_gossip` permission is explicitly enabled. Hints are stored separately from trusted peer configuration, expire after 24 hours, and never trigger automatic approval or outbound connections. See [M4 membership gossip](docs/m4-membership-gossip.md) for the protocol and operator review workflow.

## M4.3 verified peer join

An operator can initiate a first-contact proof-of-possession check for an unexpired M4.2 candidate using `POST /v1/admin/membership/candidates/{peer_id}/verify`. The exchange uses the existing hybrid-only TLS transport and an algorithm-agile signed challenge bound to the live TLS exporter. A successful proof creates a `pending` peer record with all permissions disabled; it does not approve the peer, create a session or activate a neighbour. Operators configure only the required permissions before explicit approval. See [M4.3 verified peer join](docs/m4.3-verified-peer-join.md).

## M4.4 peer lifecycle and resilience

M4.4 separates peer trust, local neighbour selection and observed availability. Successful contact updates health statistics but cannot activate a peer; only local neighbour refresh can select approved, permissioned peers. The inbound listener records contact after mutual authentication and does not count a subsequent application-protocol rejection as a liveness failure. Persistent failure counters and bounded retry backoff remain in SQLite. See [M4.4 peer lifecycle and resilience](docs/m4.4-peer-lifecycle-resilience.md).

## M3 federated routing

M3 extends the registry toward a federation of independently operated Agent Internet nodes. Current implementation includes algorithm-agile signed route announcements and withdrawals, multi-candidate route state, forwarding-chain verification, peer lifecycle and permissions, persistent peer and route stores, mutual application-signature challenge-response, and an initial operator peer-management API.

The M3 protocol is not complete. M3.1 implements hybrid TLS peer transport and exporter-bound authentication; M3.2 implements authenticated route exchange, advertiser provenance, permissions, quotas and pagination; M3.3 implements bounded local neighbour selection and exchange-based liveness. The next slice, M3.4, specifies bounded on-demand federated resolution. See the [M3 federated routing design](docs/m3-federated-routing.md), [membership and bounded routing-state design](docs/m3-membership-and-routing-state.md), and [M3.4 federated resolution design](docs/m3.4-federated-resolution.md).

M3.1 implemented TLS 1.3 with hybrid-only X25519MLKEM768 key exchange and exporter-bound peer authentication. M3.2 added authenticated route exchange, advertiser provenance, import/export permissions, quotas, pagination, and local route publish/withdraw/resolve APIs. M3.3 adds a persistent local neighbour set, capped at eight active peers, with approved-only selection, authenticated exchange liveness, three-failure deactivation and bounded retry backoff. Peer listener and outbound sync remain disabled unless explicitly configured. Nothing has been deployed. See the [M3.1 transport design](docs/m3.1-hybrid-peer-transport.md), [M3.2 route exchange](docs/m3.2-authenticated-route-exchange.md), and [M3.3 neighbour management](docs/m3.3-neighbour-management.md).

Semantic search, Lineage notarisation, payments, and full BGP interoperability remain outside M3.


## M6.5 provenance-aware route selection

M6.5 connects the provider-selection model to the local signed route cache through `GET /v1/routes/select?service_name=...`. It accepts current, cryptographically verified routes whose origin is local or whose immediate advertiser matches a currently approved peer with route-import permission. The response includes the signed route, provenance classification and score breakdown. The trust signal represents authenticated route provenance and local admission, not provider reputation or service quality. Endpoint availability and price remain unknown; the endpoint provides a deterministic eligible-route shortlist rather than claiming performance or commercial ranking. See [M6 provider selection policy](docs/m6-provider-selection-policy.md).

## M6.4 explicit endpoint-availability evidence

M6.4 makes endpoint availability explicitly optional. When no independent endpoint-health measurement exists, availability is represented as unknown, not zero; its score weight is omitted when no minimum is required. A positive availability threshold excludes unmeasured endpoints. Authenticated peer/neighbour liveness is not treated as service endpoint uptime. M6.4 updates the core evidence model and scoring policy; it does not claim that endpoint probes or a public end-to-end provider-selection endpoint are implemented. See [M6 provider selection policy](docs/m6-provider-selection-policy.md).

## M6.1 ranked agent discovery

M6.1 adds `GET /v1/agents/search`, a deterministic ranked search API over signed agent descriptors. Queries can combine an exact required capability with free-text terms; results include relevance scores and matched terms and use stable tie-breaking. The existing exact-match `/v1/agents/discover` endpoint remains compatible. These initial scores measure descriptor relevance only, not trust, availability or provider quality. See [M6.1 ranked agent discovery](docs/m6-agent-discovery-ranking.md).

## M4.7 federation acceptance

M4.7 brings the M3 and M4 federation components together under end-to-end acceptance tests. Coverage exercises real two-node and transitive resolution, trust and permission enforcement, verified membership joining, peer outage and recovery, route updates and withdrawals, persistence across restart, partial results and bounded query fan-out. The latest reported test run completed with 71 passed and 0 failed. See [M4.7 federation acceptance](docs/m4.7-federation-acceptance.md) for the scenarios, evidence and remaining test distinction. In particular, response handling rechecks current peer approval and import permission, while a dedicated deterministic revocation-race integration test remains outstanding.

M9 remains the target for an external beta involving 5–10 independently operated nodes. M4.7 validates the federation implementation and is not itself a claim that the external beta has been completed.

## M4.6 peer network observability

M4.6 adds an operator-authenticated, read-only local network overview covering peer lifecycle counts, direct-neighbour health, topology from this node's perspective, and route counts grouped by immediate advertiser. It does not activate peers, initiate connections, exchange routes, or change trust. See [M4.6 peer network observability](docs/m4.6-peer-network-observability.md).

## M4.5 operational peer management

M4.5 adds a combined operator peer-health view, explicit retry recovery for approved and permissioned peers, and a persistent bounded audit history of peer-management actions. Retry requests clear backoff but do not activate peers or initiate connections; the normal sync loop remains responsible for selection. See [M4.5 operational peer management](docs/m4.5-operational-peer-management.md).


## M6.6 persistent endpoint-health evidence

M6.6 adds a persistent, route-bound endpoint-health observation store. An operator-authenticated observer reports success/failure and latency for an active route using `POST /v1/admin/endpoint-health/observations`; the server derives the endpoint from the currently verified signed route rather than accepting a caller-supplied URL. The route selector incorporates availability only after at least three observations in the rolling 24-hour window and a latest observation no older than five minutes. Missing or stale health remains unknown. This increment provides trusted-observer ingestion and scoring integration, not an outbound probe runner; the observer must be a locally trusted probe process. See [M6 provider selection policy](docs/m6-provider-selection-policy.md).


## M6.7 controlled endpoint probing

M6.7 adds operator-triggered HTTPS probes for verified local route-cache entries through `POST /v1/admin/routes/probe`. Probing is disabled by default and requires the exact-host `ENDPOINT_PROBE_ALLOWED_HOSTS` allowlist. The probe rejects IP literals, credentials, non-HTTPS URLs, non-public DNS answers and redirects; pins the selected DNS result for the connection; validates TLS against public roots; and uses a five-second timeout. Only HTTP 2xx responses count as success. This increment is manually triggered and does not yet provide scheduled probing or protocol-specific health checks. See [M6 provider selection policy](docs/m6-provider-selection-policy.md).


## M6.8 federated provider selection

`GET /v1/routes/select/federated?service_name=weather.lookup&limit=20` performs an explicit federated lookup, including querying eligible active neighbours even when local route candidates already exist, then ranks the merged locally cached route set using verified provenance and fresh endpoint-health evidence. The response includes selection results and federation completeness metadata (`resolution_partial`, `neighbour_errors`, route count, responder and request ID). A partial result is useful but is not exhaustive. This endpoint requires node identity, signing key and peer TLS trust roots. The existing `/v1/routes/select` remains local-cache-only.

## M8 developer integration and federated discovery acceptance

M8 provides Rust and Python SDKs for registering agent identities, publishing and retrieving signed descriptors, capability discovery, local search and federated search. The SDKs preserve server errors, provenance and partial-result status rather than turning failed or incomplete federation calls into empty successful results. See the [M8 Developer API Contract](docs/m8-developer-api-contract.md) and [M8.4 Developer Integration Acceptance](docs/m8.4-developer-integration-acceptance.md).

The two-node federation demonstration completed on 2026-12-23. Two isolated Agent Internet nodes exchanged signed descriptors and discovered agents in both directions using Ed25519 and ML-DSA-65 descriptor signatures. The demonstration also documented the distinction between descriptor signature verification and local agent identity binding. See the [two-node acceptance report](docs/m8-federation-two-node-acceptance.md) and [federation developer guide](docs/m8-federation-developer-guide.md) for reproducible setup, configuration, test steps and troubleshooting.
