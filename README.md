# Agent Internet

Agent Internet is a discovery and routing layer for autonomous agents and MCP services.

## Current milestone: M1 registry foundation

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

The server listens on `0.0.0.0:3000` by default. Set `PORT` to override the port.

For example, to use a database at a specific Windows path:

```powershell
$env:DATABASE_PATH = "C:\Projects\agent-internet\data\agent-internet.sqlite3"
cargo run -p ai-server
```

## Tests

Run the workspace tests:

```powershell
cargo test --workspace
```

The server's API lifecycle test uses a temporary SQLite database and verifies registration, duplicate-name rejection, persistence after reopening the database, resolution, capability/constraint discovery, update, rejection of a tampered signature, and revocation.

## Health check

```powershell
Invoke-RestMethod http://127.0.0.1:3000/health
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

Accepts a newly signed record. The record ID and original public key must remain unchanged.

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

## Scope boundaries

Federation, BGP-like routing, semantic search, post-quantum signatures, Lineage notarisation, and payments are deliberately outside M1.
