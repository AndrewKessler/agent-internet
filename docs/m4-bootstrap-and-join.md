# M4.1: Bootstrap and Join

## Purpose

M4.1 gives an operator a repeatable way to seed a new Agent Internet node with one or more trusted bootstrap peers. The node loads those peers into its persistent peer store before starting its peer listener or outbound sync loop. The existing M3 neighbour manager then selects eligible approved peers and the route-sync loop establishes authenticated connections.

This is deliberately **operator-pinned bootstrap**, not permissionless discovery or automatic trust. A bootstrap address alone is never sufficient to trust a peer.

## Bootstrap file

Set `BOOTSTRAP_PEERS_PATH` to a UTF-8 JSON file with this shape:

```json
{
  "peers": [
    {
      "peer_id": "bootstrap.example",
      "signature_algorithm": "ed25519",
      "public_key": "REPLACE_WITH_THE_BOOTSTRAP_NODE_PUBLIC_KEY_HEX",
      "endpoint": "https://bootstrap.example:9443",
      "status": "approved",
      "permissions": {
        "import_routes": true,
        "export_routes": true,
        "membership_gossip": false
      },
      "max_imported_routes": 500,
      "created_at": 1797465600,
      "updated_at": 1797465600
    }
  ]
}
```

The public key and signature algorithm must exactly match the bootstrap node's configured identity. The endpoint must be HTTPS and must resolve to the peer TLS listener; its certificate must validate against the configured trust roots and include the endpoint host in its SANs. The example timestamp is illustrative; use valid non-negative Unix timestamps with `updated_at >= created_at`.

The file is limited to 256 KiB and 32 peers. Unknown JSON fields, duplicate peer IDs, unsupported signature algorithms, invalid peer records, non-HTTPS endpoints, and non-approved entries are rejected. All entries are validated before insertion.

## Startup behaviour

1. Configure the joining node's own `NODE_ID` and `NODE_PRIVATE_KEY_PATH`.
2. Configure its TLS trust roots with `PEER_TLS_TRUST_ROOTS_PATH` and its peer listener using `PEER_TLS_BIND_ADDR`, `PEER_TLS_CERT_PATH`, and `PEER_TLS_KEY_PATH` when inbound connections are required.
3. Set `BOOTSTRAP_PEERS_PATH` to the pinned peer file.
4. Start the server. Bootstrap peers are loaded before the peer listener and outbound route-sync loop start.
5. The existing neighbour manager selects approved peers; outbound sync is enabled when peer TLS trust roots are configured.
6. Confirm the peer appears in `GET /v1/admin/peers` and the neighbour appears in `GET /v1/admin/neighbours` using the operator bearer token.

For a fully reciprocal relationship, the bootstrap node's operator must also configure and approve the joining node's peer ID, signature algorithm, public key, and endpoint. The two sides' route-import and route-export permissions remain local and independent. The bootstrap file does not modify the remote node and does not grant trust in the opposite direction.

## Persistence and safety

- New pinned peers are stored in the existing SQLite peer store.
- Repeating startup with an identical file is idempotent.
- If a peer ID already exists, the file must match the stored record exactly. A mismatch stops startup rather than changing local trust policy.
- A suspended or revoked peer cannot be reactivated by editing the bootstrap file. Revoked identities remain revoked; use a new peer identity and key for a replacement.
- Removing a peer from the file does not remove it from the persistent store. Use the authenticated peer-management API for lifecycle changes.

## Scope and next slice

M4.1 seeds a node with explicitly trusted peers and reuses the existing authenticated neighbour and route-sync machinery. It does not yet exchange candidate membership records, automatically approve unknown nodes, provide a public bootstrap directory, or implement a permissionless join protocol. Those require a separate membership-gossip design and remain subsequent M4 work.
