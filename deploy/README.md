# M2: Contabo VPS deployment

This guide deploys the Agent Internet registry to the existing Contabo Ubuntu 24.04 VPS. It uses the existing Nginx installation and keeps the Rust API and SQLite database private to the host.

## Target topology

- Public hostname: `registry.arclabs.co.za`
- Public entry point: Nginx on TCP 80/443
- Rust API: `127.0.0.1:3001` only
- SQLite database: `/var/lib/agent-internet/registry.sqlite3`
- Service account: `agent-internet` (no interactive login)
- Backups: `/var/backups/agent-internet`, daily, 14-day local retention

The existing ACP relay hostname `relay.arclabs.co.za` and MCP hostname `mcp.arclabs.co.za` are separate services. Do not expose TCP 3001 publicly.

## 1. DNS

At the DNS provider, add:

| Type | Name | Value |
|---|---|---|
| A | `registry` | `77.216.251.63` |

Do not add an AAAA record until IPv6 reachability and firewall policy have been tested separately. Wait for DNS propagation, then from Windows run:

```powershell
Resolve-DnsName registry.arclabs.co.za
```

The A record should resolve to `77.216.251.63`.

## 2. Connect and inspect the existing host

From Windows PowerShell:

```powershell
ssh -i "$env:USERPROFILE\.ssh\acp_vps_ed25519" acpadmin@77.216.251.63
```

Before changing anything, inspect the existing services and firewall:

```bash
sudo ufw status verbose
sudo nginx -t
sudo certbot certificates
sudo ss -tulpn
```

Keep the existing ACP relay and MCP Nginx sites intact. If any command reports an unexpected state, stop and review it before continuing.

## 3. Install build tools and compile

Install the build dependencies:

```bash
sudo apt update
sudo apt install -y build-essential pkg-config libsqlite3-dev sqlite3
```

Prepare the source directory and clone the deployment branch as the deployment user:

```bash
sudo mkdir -p /opt/agent-internet
sudo chown acpadmin:acpadmin /opt/agent-internet
cd /opt/agent-internet
git clone --branch feature/m2-vps-deployment https://github.com/AndrewKessler/agent-internet.git .
```

Verify, test and build the checked-out source:

```bash
git status
git log -1 --oneline
cargo fmt --all -- --check
cargo test --workspace --locked
cargo build --release --workspace --locked
sudo install -o root -g root -m 0755 target/release/ai-server /usr/local/bin/agent-internet
```

The build uses the committed `Cargo.lock`. Run the tests before installing a new binary.

## 4. Create the service account and data directory

Create a system account without populating the database directory with shell skeleton files:

```bash
id agent-internet >/dev/null 2>&1 || sudo useradd --system --home-dir /var/lib/agent-internet --no-create-home --shell /usr/sbin/nologin agent-internet
sudo install -d -o agent-internet -g agent-internet -m 0750 /var/lib/agent-internet
sudo install -d -o root -g root -m 0755 /etc/agent-internet
```

Create the environment file:

```bash
sudo tee /etc/agent-internet/agent-internet.env >/dev/null <<'EOF'
HOST=127.0.0.1
PORT=3001
DATABASE_PATH=/var/lib/agent-internet/registry.sqlite3
# Stable, unique local node identity used in peer authentication challenges
NODE_ID=node-a
# Generate a unique value with: openssl rand -hex 32
ADMIN_TOKEN=REPLACE_WITH_A_UNIQUE_64_CHARACTER_HEX_SECRET
EOF
sudo chown root:root /etc/agent-internet/agent-internet.env
sudo chmod 0600 /etc/agent-internet/agent-internet.env
```

Install and start the systemd service:

```bash
sudo install -m 0644 deploy/agent-internet.service /etc/systemd/system/agent-internet.service
sudo systemctl daemon-reload
sudo systemctl enable --now agent-internet
sudo systemctl status agent-internet --no-pager
curl --fail http://127.0.0.1:3001/health
```

The local health check must succeed before configuring Nginx.

## 5. Configure Nginx

Install the rate-limit zone and virtual host:

```bash
sudo install -m 0644 deploy/nginx-agent-internet-limits.conf /etc/nginx/conf.d/agent-internet-limits.conf
sudo install -m 0644 deploy/nginx-agent-internet.conf /etc/nginx/sites-available/agent-internet
sudo ln -sfn /etc/nginx/sites-available/agent-internet /etc/nginx/sites-enabled/agent-internet
sudo nginx -t
sudo systemctl reload nginx
```

Check that the existing firewall allows Nginx traffic:

```bash
sudo ufw status verbose
```

If the existing `Nginx Full` application profile is not allowed, add it:

```bash
sudo ufw allow 'Nginx Full'
```

Do not add a UFW rule for port 3001. The application binds only to loopback.

## 6. Issue the TLS certificate

After DNS resolves correctly:

```bash
sudo certbot --nginx -d registry.arclabs.co.za
```

Certbot configures HTTPS for this hostname. Verify the public health endpoint:

```bash
curl --fail https://registry.arclabs.co.za/health
```

Test certificate renewal with:

```bash
sudo certbot renew --dry-run
```

A dry-run exercises all certificates managed by Certbot on the host. A transient failure for another hostname should be investigated separately; it does not by itself invalidate the registry certificate. Do not overwrite or remove the existing ACP relay or MCP Nginx sites.

## 7. Configure daily SQLite backups

The backup uses SQLite's online `.backup` command, which safely includes committed data when the database is operating in WAL mode.

```bash
sudo install -m 0750 deploy/agent-internet-backup.sh /usr/local/sbin/agent-internet-backup
sudo install -m 0644 deploy/agent-internet-backup.service /etc/systemd/system/agent-internet-backup.service
sudo install -m 0644 deploy/agent-internet-backup.timer /etc/systemd/system/agent-internet-backup.timer
sudo systemctl daemon-reload
sudo systemctl enable --now agent-internet-backup.timer
sudo systemctl start agent-internet-backup.service
sudo ls -lh /var/backups/agent-internet
sudo systemctl list-timers agent-internet-backup.timer --no-pager
```

Verify the newest backup:

```bash
BACKUP=$(sudo find /var/backups/agent-internet -maxdepth 1 -type f -name 'registry-*.sqlite3' | sort | tail -n 1)
sudo sqlite3 "$BACKUP" "PRAGMA integrity_check;"
```

The integrity check should return `ok`. Backups are root-readable only and retained locally for 14 days. This is not an off-host disaster-recovery copy; configure a separate encrypted off-host copy before relying on the VPS for important production records.

## 8. Operational checks

```bash
sudo systemctl status agent-internet --no-pager
sudo journalctl -u agent-internet -n 50 --no-pager
sudo nginx -t
sudo ufw status verbose
sudo ss -tulpn | grep -E ':(80|443|3001)\b'
curl --fail https://registry.arclabs.co.za/health
sudo systemctl list-timers agent-internet-backup.timer --no-pager
```

Expected listener arrangement:

- Nginx: public TCP 80/443.
- Agent Internet: `127.0.0.1:3001`.
- No public listener on TCP 3001.

## Operator peer management (M3)

The M3 peer-management API is protected by a dedicated bearer token. It is separate from public service registration and is not enabled unless `ADMIN_TOKEN` is configured.

Before enabling these endpoints, replace the placeholder in the root-only environment file with a unique secret generated on the server:

```bash
openssl rand -hex 32
sudo nano /etc/agent-internet/agent-internet.env
sudo chmod 0600 /etc/agent-internet/agent-internet.env
sudo chown root:root /etc/agent-internet/agent-internet.env
sudo systemctl restart agent-internet
```

Never commit or paste the token into source control, shell history, issue trackers, or logs. Use HTTPS for remote administration and restrict access to the operator endpoints at the network or reverse-proxy layer where practical.

Authenticated endpoints:

- `GET /v1/admin/peers` — list configured peers.
- `POST /v1/admin/peers` — register a peer; new peers always enter the pending state.
- `PUT /v1/admin/peers/{peer_id}/status` — approve, suspend, or revoke a peer.

Send the token as `Authorization: Bearer <ADMIN_TOKEN>`. Missing or incorrect tokens are rejected. If `ADMIN_TOKEN` is not configured, these endpoints return service unavailable. A peer's public key cannot be changed through ordinary peer updates, and a revoked peer cannot be reactivated.

Example request body for peer registration:

```json
{
  "peer_id": "node-b",
  "public_key": "<64-character-ed25519-public-key-hex>",
  "endpoint": "https://node-b.example.net",
  "max_imported_routes": 500,
  "permissions": {
    "import_routes": true,
    "export_routes": true,
    "membership_gossip": false
  }
}
```

This is an initial single-token operator control, not multi-user administration or a full access-control system. Protect the secret as a root-only credential and rotate it by updating the environment file and restarting the service. Do not deploy this M3 branch to the existing VPS until the full milestone has been reviewed and explicitly approved.


## Authenticated peer sessions (M3)

Each node must have a stable, unique `NODE_ID`. The value must match the peer identity configured by remote operators. Do not reuse the same node ID for separate installations.

The first peer-session implementation authenticates an approved remote peer with the existing Ed25519 one-time challenge-response protocol and issues a random 256-bit bearer credential that expires after five minutes. Credentials are held in memory only and are lost on restart. The server checks that the peer remains approved whenever a credential is presented; suspending or revoking a peer invalidates its active sessions.

Handshake:

1. The connecting peer calls `POST /v1/peer/session/challenge` with `{"peer_id":"node-b"}`. The receiving node must already have that peer configured and approved.
2. The peer signs the returned challenge with its configured Ed25519 private key using the protocol's `PeerProof::sign` implementation.
3. It sends the proof to `POST /v1/peer/session/verify`.
4. On success, the response contains a short-lived `token`. Subsequent authenticated peer requests present it as `Authorization: Bearer <token>`.
5. `GET /v1/peer/session` validates the credential and returns the authenticated peer identity.

The handshake authenticates the responding peer to the node that issued the challenge. It does not yet provide mutual authentication, durable sessions, encrypted transport by itself, or route-exchange permissions enforcement. Deploy only behind a trusted HTTPS reverse proxy; never expose the loopback HTTP listener publicly or send session credentials over plaintext HTTP. The current Nginx deployment terminates public TLS and proxies to the loopback-only Rust service.


## M3 peer identity and mutual authentication

Each node needs a stable `NODE_ID`, a local signing algorithm, and a private-key seed file readable only by the service account:

- `NODE_ID`: unique stable node identity.
- `NODE_SIGNATURE_ALGORITHM`: provider identifier; currently `ed25519`.
- `NODE_PRIVATE_KEY_PATH`: path to a file containing the private seed as hexadecimal text. For Ed25519 this is 32 bytes (64 hexadecimal characters). Set file ownership to the service account and permissions to `0600`.

Example environment entries:

```ini
NODE_ID=node-a
NODE_SIGNATURE_ALGORITHM=ed25519
NODE_PRIVATE_KEY_PATH=/etc/agent-internet/node-signing-key.hex
```

Do not put private key material directly in the environment file. Generate the seed using a cryptographically secure random generator and provision it through a secure channel. Keep a protected offline backup and define key rotation before public federation.

The peer signature layer uses a provider registry. The wire messages carry algorithm identifiers for both peer identities; public-key validation and signature verification are delegated to the matching provider. The server currently registers the Ed25519 provider. A post-quantum provider (for example, FIPS 204 ML-DSA-65) must be implemented, reviewed, and registered before selecting it. Merely setting an algorithm string does not enable PQ security.

### Mutual challenge-response

Both nodes must have each other configured as approved peers, including each other's signature algorithm and public key.

1. Node A calls `POST /v1/peer/session/challenge` with the peer ID for node B. A signs the challenge with its local key.
2. A sends the challenge to B's `POST /v1/peer/session/respond` endpoint over HTTPS.
3. B verifies A's challenge signature against A's locally configured peer record, checks the challenge identity and lifetime, and signs a response with B's own key.
4. B returns the proof to A. A sends it to `POST /v1/peer/session/verify`.
5. A verifies B's signature against B's configured peer record and issues a five-minute session credential.

This authenticates A to B through the signed challenge and B to A through the signed response. Challenges are one-time, expire after 60 seconds, and bind both identities, algorithm identifiers, the protocol version, and a fresh nonce. The current session credential is in-memory and short-lived.

The API flow is mutually authenticated at the application-signature level, but the bearer credential is not yet cryptographically bound to a particular TLS connection. All peer endpoints must remain behind the trusted HTTPS reverse proxy. Do not send challenges, proofs, or session credentials over plaintext HTTP.

## 9. Public registration model

The current API deliberately allows clients to register their own signed records without an operator account. The signing key controls later updates and revocation, but registration itself is permissionless. Nginx applies a basic per-client request rate limit; this is not a complete anti-abuse or Sybil-resistance system.

Treat this deployment as a controlled beta until registration quotas, abuse monitoring, and an operational response process are defined. Clients must validate each record's signature and apply their own trust policy; presence in the registry is not an endorsement of the listed service.

## 10. Updating the service

When deploying a later approved commit, fetch and build the intended branch, then replace the binary and restart:

```bash
cd /opt/agent-internet
git fetch origin
git checkout feature/m2-vps-deployment
git pull --ff-only
cargo fmt --all -- --check
cargo test --workspace --locked
cargo build --release --workspace --locked
sudo cp -a /usr/local/bin/agent-internet /usr/local/bin/agent-internet.previous
sudo install -o root -g root -m 0755 target/release/ai-server /usr/local/bin/agent-internet
sudo systemctl restart agent-internet
sudo systemctl status agent-internet --no-pager
curl --fail https://registry.arclabs.co.za/health
```

Do not run an update from an unreviewed branch or commit. Preserve the previous binary before replacing it.

## 11. Rollback

To roll back the executable:

```bash
sudo install -o root -g root -m 0755 /usr/local/bin/agent-internet.previous /usr/local/bin/agent-internet
sudo systemctl restart agent-internet
sudo systemctl status agent-internet --no-pager
```

Database schema changes must be handled with a separate migration and backup/restore plan; replacing the binary alone does not roll back database changes.

## Deployment verification (2026-12-17)

The initial controlled-beta deployment to the Contabo Ubuntu 24.04 VPS was completed and verified:

- Source branch: `feature/m2-vps-deployment`; deployed source commit: `984a3c8197963049ac723af8e7b0bec1d4b5671c`.
- Workspace formatting check and locked tests passed on the VPS; release binary built successfully.
- `agent-internet.service` is enabled and running as the dedicated `agent-internet` account.
- The application listens on `127.0.0.1:3001`; Nginx proxies `registry.arclabs.co.za` to that local listener.
- The public HTTPS health endpoint returned HTTP 200 with service version `0.1.0`.
- A Let's Encrypt certificate was issued for `registry.arclabs.co.za`, expiring 2027-03-17; automatic renewal was configured.
- The backup timer was enabled. A manual SQLite backup completed, and `PRAGMA integrity_check` returned `ok`.
- The existing ACP Relay and ACP MCP services remained running and their hostnames remained reachable.

The Certbot renewal dry-run succeeded for the registry and MCP certificates. The relay certificate's staging renewal attempt timed out while contacting Let's Encrypt; its existing certificate remained valid at the time of verification. Retry that simulation separately.

The backup is local to the VPS. Off-host encrypted backup, restore testing, monitoring/alerting, registration quotas, and a documented abuse-response process remain outstanding. This deployment is a controlled beta, not a claim of production-grade abuse resistance or disaster recovery.
