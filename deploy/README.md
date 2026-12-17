# M2: Contabo VPS deployment

This guide deploys the Agent Internet registry to the existing Contabo Ubuntu 24.04 VPS. It uses the existing Nginx installation and keeps the Rust API and SQLite database private to the host.

## Target topology

- Public hostname: `registry.arclabs.co.za`
- Public entry point: Nginx on TCP 80/443
- Rust API: `127.0.0.1:3001` only
- SQLite database: `/var/lib/agent-internet/registry.sqlite3`
- Service account: `agent-internet` (no interactive login)
- Backups: `/var/backups/agent-internet`, daily, 14-day local retention

The existing ACP relay hostname `relay.arclabs.co.za` is not changed. Do not expose TCP 3001 publicly.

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

The ACP relay already uses Nginx on this VPS. Keep its `relay.arclabs.co.za` site intact. If any command reports an unexpected state, stop and review it before continuing.

## 3. Install build tools and compile

```bash
sudo apt update
sudo apt install -y build-essential pkg-config sqlite3
sudo git clone --branch feature/m2-vps-deployment --depth 1 https://github.com/AndrewKessler/agent-internet.git /opt/agent-internet-src
sudo chown -R acpadmin:acpadmin /opt/agent-internet-src
cd /opt/agent-internet-src
cargo build --release --locked -p ai-server
sudo install -o root -g root -m 0755 target/release/ai-server /usr/local/bin/agent-internet
```

The build uses the committed Cargo.lock and the bundled SQLite library.

## 4. Create the service account and data directory

```bash
id agent-internet >/dev/null 2>&1 || sudo useradd --system --home-dir /var/lib/agent-internet --create-home --shell /usr/sbin/nologin agent-internet
sudo install -d -o agent-internet -g agent-internet -m 0750 /var/lib/agent-internet
sudo install -d -o root -g root -m 0755 /etc/agent-internet
```

Create the environment file:

```bash
sudo tee /etc/agent-internet/agent-internet.env >/dev/null <<'EOF'
HOST=127.0.0.1
PORT=3001
DATABASE_PATH=/var/lib/agent-internet/registry.sqlite3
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

The health check must succeed before configuring Nginx.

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
sudo certbot renew --dry-run
```

Certbot should configure HTTPS and HTTP-to-HTTPS redirection for this hostname. Do not overwrite or remove the existing ACP relay Nginx site.

From Windows PowerShell, verify the public health endpoint:

```powershell
Invoke-RestMethod https://registry.arclabs.co.za/health
```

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

Backups are root-readable only and retained locally for 14 days. This is not an off-host disaster-recovery copy; configure a separate encrypted off-host copy before relying on the VPS for important production records.

## 8. Operational checks

```bash
sudo systemctl status agent-internet --no-pager
sudo journalctl -u agent-internet -n 50 --no-pager
sudo nginx -t
sudo ufw status verbose
sudo ss -tulpn | grep -E ':(80|443|3001)\b'
```

Expected listener arrangement:

- Nginx: public TCP 80/443.
- Agent Internet: `127.0.0.1:3001`.
- No public listener on TCP 3001.

## Public registration model

The current API deliberately allows clients to register their own signed records without an operator account. The signing key controls later updates and revocation, but registration itself is permissionless. Nginx applies a basic per-client request rate limit; this is not a complete anti-abuse or Sybil-resistance system.

Treat this deployment as a controlled beta until registration quotas, abuse monitoring, and an operational response process are defined. Clients must validate each record's signature and apply their own trust policy; presence in the registry is not an endorsement of the listed service.

## 10. Updating the service

When deploying a later approved commit, fetch and build the intended branch, then replace the binary and restart:

```bash
cd /opt/agent-internet-src
git fetch origin
git checkout feature/m2-vps-deployment
git pull --ff-only
cargo build --release --locked -p ai-server
sudo install -o root -g root -m 0755 target/release/ai-server /usr/local/bin/agent-internet
sudo systemctl restart agent-internet
sudo systemctl status agent-internet --no-pager
```

Do not run an update from an unreviewed branch or commit.

## Rollback

Keep the previous binary before replacing it, for example:

```bash
sudo cp -a /usr/local/bin/agent-internet /usr/local/bin/agent-internet.previous
```

To roll back the executable:

```bash
sudo install -o root -g root -m 0755 /usr/local/bin/agent-internet.previous /usr/local/bin/agent-internet
sudo systemctl restart agent-internet
```

Database schema changes must be handled with a separate migration and backup/restore plan; replacing the binary alone does not roll back database changes.
