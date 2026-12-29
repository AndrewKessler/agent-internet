# Agent Internet external beta: operator installation guide

Status: Controlled beta onboarding guide
Branch: feature/m9-external-beta
Platform baseline: Ubuntu 24.04 LTS
Audience: Independent node operators

## 1. Project overview

Agent Internet is peer-based discovery and routing infrastructure for autonomous agents and services. Each operator runs an independent node with its own identity, database and policy. Nodes establish explicitly approved, mutually authenticated peer relationships. They exchange signed agent descriptors and, when separately enabled, signed service routes. Federated discovery reports where information came from and whether results are partial.

Agent Internet is not an agent marketplace, payment system or agent execution environment. Discovering a descriptor does not authorize calling the advertised agent. ACP is a separate application communication layer and is not part of this node installation.

The M9 beta is intended to validate 5 to 10 nodes operated by at least three independent operators. The current two-node WSL2 test is local integration evidence only. This guide is for controlled beta testing, not production certification.

## 2. What each operator provides

Each operator is responsible for:

- An Ubuntu 24.04 LTS host with a public static address or stable DNS name.
- A unique node ID, node signing key, operator token and SQLite database.
- A peer TLS certificate and private key, with the public DNS name in the certificate SAN.
- The public trust roots required to validate the certificates of participating peers.
- A reachable TCP peer-listener port, restricted by firewall to participating peers where practical.
- Local backups, host security, key protection and service monitoring.

Do not reuse node identities, signing keys, TLS keys, databases or admin tokens between operators. Do not send private keys, seeds, CA private keys or admin tokens to the project team or another operator.

## 3. Network and security design

Keep the two interfaces separate:

| Interface | Example | Exposure |
|---|---|---|
| HTTP API | 127.0.0.1:3001 | Local/private only |
| Peer TLS listener | 0.0.0.0:9443 | Reachable by approved peer operators |
| SSH | TCP 22 | Operator management, restricted by host policy |

Use a different unused peer port if needed. Do not expose the HTTP API or admin endpoints publicly to make federation work.

Peer connections use TLS 1.3 with the project's hybrid-only X25519MLKEM768 key exchange and an application-level proof of node signing-key possession. Do not disable certificate verification, enable plaintext, or configure a classical TLS fallback. Each peer endpoint must use the DNS name present in its certificate SAN. Each node must trust the certificate issuer of its remote peers.

Each operator independently pins the other node's public identity and endpoint. Trust is reciprocal: configuring Node B on Node A does not configure Node A on Node B. Bootstrap records are local operator policy, not automatic discovery or remote approval.

For the initial beta, enable agent descriptor import and export only for participating peers. Keep route import/export and membership gossip disabled unless the test coordinator explicitly asks for a scenario that requires them.

## 4. Obtain the source and build

Use the M9 branch. Do not install from an old milestone branch.

```bash
sudo apt update
sudo apt install -y git curl build-essential pkg-config libsqlite3-dev sqlite3 openssl
```

Install the current stable Rust toolchain using the official instructions at https://www.rust-lang.org/tools/install. Then:

```bash
git clone --branch feature/m9-external-beta https://github.com/AndrewKessler/agent-internet.git
cd agent-internet
git status
git log -1 --oneline
cargo fmt --all -- --check
cargo test --workspace --locked
cargo build --release --locked --workspace
```

Do not proceed if formatting or tests fail. Record the commit shown by `git log -1` for the beta evidence report.

Install the binaries:

```bash
sudo install -o root -g root -m 0755 target/release/ai-server /usr/local/bin/agent-internet
sudo install -o root -g root -m 0755 target/release/ai-node-identity /usr/local/bin/ai-node-identity
```

## 5. Create the service account and directories

```bash
id agent-internet >/dev/null 2>&1 || sudo useradd --system --home-dir /var/lib/agent-internet --no-create-home --shell /usr/sbin/nologin agent-internet
sudo install -d -o agent-internet -g agent-internet -m 0750 /var/lib/agent-internet
sudo install -d -o root -g agent-internet -m 0750 /etc/agent-internet
```

## 6. Generate the node signing key

Generate a unique 32-byte seed on the node itself:

```bash
sudo sh -c 'umask 077; openssl rand -hex 32 > /etc/agent-internet/node-signing-key.hex'
sudo chown agent-internet:agent-internet /etc/agent-internet/node-signing-key.hex
sudo chmod 0600 /etc/agent-internet/node-signing-key.hex
```

Choose a unique stable node ID, for example `operator-a-node-01`. Choose `ed25519` or `ml-dsa-65` as the local node signature algorithm. The node's own algorithm is separate from the list of algorithms it accepts for verification. For the initial beta, configure both built-in algorithms unless the coordinator specifies a narrower test.

Never put the seed itself in the service environment file, Git, command-line arguments, tickets or shared logs. Keep a protected recovery backup under your own key-management process.

## 7. Provision peer TLS credentials

Obtain a TLS server certificate and private key for the node's stable public DNS name from the agreed beta certificate authority or an approved certificate issuer. The certificate SAN must include the exact DNS name that other operators will use in their peer endpoint, for example `node-a.example.net`.

Install the certificate, private key and public trust-root bundle:

```bash
sudo install -o root -g agent-internet -m 0640 /secure/staging/peer-tls.crt /etc/agent-internet/peer-tls.crt
sudo install -o agent-internet -g agent-internet -m 0600 /secure/staging/peer-tls.key /etc/agent-internet/peer-tls.key
sudo install -o root -g agent-internet -m 0640 /secure/staging/peer-ca.crt /etc/agent-internet/peer-ca.crt
```

The paths under `/secure/staging` are placeholders. Use your approved secure provisioning method. The trust-root file must contain the public CA certificates needed to validate the remote peers you will connect to. If participants use different issuers, arrange a trust bundle containing the relevant public roots. Never install or exchange a CA private key.

## 8. Export and exchange your public node identity

Run the identity utility locally as the service account. Replace the example node ID and algorithm with your actual values:

```bash
sudo -u agent-internet env \
  NODE_ID=operator-a-node-01 \
  NODE_SIGNATURE_ALGORITHM=ed25519 \
  NODE_PRIVATE_KEY_PATH=/etc/agent-internet/node-signing-key.hex \
  /usr/local/bin/ai-node-identity
```

The output contains the node ID, signature algorithm and derived public key. It does not contain the private seed. Share this JSON, your peer endpoint DNS name and port, and your public CA certificate through the beta's agreed authenticated operator channel. Verify the node ID and public-key fingerprint with the other operator before pinning it.

Do not send the private seed, TLS private key, CA private key or admin token.

## 9. Configure the service

Create a unique operator token locally:

```bash
openssl rand -hex 32
```

Keep the output private. Create `/etc/agent-internet/agent-internet.env` with your own values:

```ini
HOST=127.0.0.1
PORT=3001
DATABASE_PATH=/var/lib/agent-internet/registry.sqlite3
ADMIN_TOKEN=REPLACE_WITH_YOUR_UNIQUE_SECRET
NODE_ID=operator-a-node-01
NODE_SIGNATURE_ALGORITHM=ed25519
NODE_ALLOWED_SIGNATURE_ALGORITHMS=ed25519,ml-dsa-65
NODE_PRIVATE_KEY_PATH=/etc/agent-internet/node-signing-key.hex
PEER_TLS_TRUST_ROOTS_PATH=/etc/agent-internet/peer-ca.crt
PEER_TLS_BIND_ADDR=0.0.0.0:9443
PEER_TLS_CERT_PATH=/etc/agent-internet/peer-tls.crt
PEER_TLS_KEY_PATH=/etc/agent-internet/peer-tls.key
BOOTSTRAP_PEERS_PATH=/etc/agent-internet/peers.json
```

Set the correct local signature algorithm and choose a peer listener port that is allowed by your firewall. Protect the file:

```bash
sudo chown root:root /etc/agent-internet/agent-internet.env
sudo chmod 0600 /etc/agent-internet/agent-internet.env
```

Install the repository's service unit:

```bash
sudo install -m 0644 deploy/agent-internet.service /etc/systemd/system/agent-internet.service
sudo systemctl daemon-reload
sudo systemctl enable --now agent-internet
sudo systemctl status agent-internet --no-pager
curl --fail http://127.0.0.1:3001/health
```

The health check must return a successful status. Confirm that the HTTP API is bound only to loopback and that the peer TLS listener is bound to the intended interface and port.

## 10. Firewall and DNS

Create the DNS record for your node and verify that it resolves to the intended public address. Permit inbound TCP on the peer TLS port only from the beta peers where practical. For UFW, an example is:

```bash
sudo ufw allow from <REMOTE_PEER_PUBLIC_IP> to any port 9443 proto tcp
```

Repeat for each approved peer source address. Apply your normal SSH restrictions separately. Do not open TCP 3001 to the internet. Do not use `localhost` or a loopback address in an external peer endpoint.

Before onboarding, confirm:
- Your DNS name resolves correctly from outside your host.
- Your peer TLS certificate SAN matches that DNS name.
- Your peer TLS port is reachable from the intended peer hosts.
- The remote certificate issuer is present in your local trust-root bundle.
- The HTTP API remains private.

## 11. Configure reciprocal peer pinning

After both operators have exchanged and verified public identity JSON, endpoint DNS names, ports and certificate trust information, each operator creates a local bootstrap record for the other node.

Example `/etc/agent-internet/peers.json` for Node A pinning Node B:

```json
{
  "peers": [
    {
      "peer_id": "operator-b-node-01",
      "signature_algorithm": "ed25519",
      "public_key": "<verified-node-b-public-key-hex>",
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

Replace every example value. Set both timestamps to the current Unix time, for example using `date +%s`. Use the remote operator's actual public key, algorithm, DNS name and port. For more than one peer, add one verified peer object per peer.

Install the file with service-readable permissions:

```bash
sudo chown root:agent-internet /etc/agent-internet/peers.json
sudo chmod 0640 /etc/agent-internet/peers.json
sudo systemctl restart agent-internet
```

The other operator must create a separate reciprocal record for your node. A record on one node does not configure the other. Do not copy a peer's private credentials or trust an identity without out-of-band verification.

## 12. Verify peer federation

After both operators have configured their reciprocal records and restarted their services, check local health and service logs:

```bash
curl --fail http://127.0.0.1:3001/health
sudo systemctl is-active agent-internet
sudo journalctl -u agent-internet -n 80 --no-pager
sudo ss -tulpn
```

Use the local operator-authenticated API to inspect configured peers and neighbours:

- `GET /v1/admin/peers`
- `GET /v1/admin/neighbours`

Keep the admin token local and private. The beta coordinator will provide the approved test procedure for publishing and discovering test descriptors. Record whether the result is complete or partial, the advertiser peer ID, signature verification status and any neighbour errors. Do not treat a partial result as exhaustive.

For the SDK and federation test reference, see the [M8 Federation Developer Guide](https://github.com/AndrewKessler/agent-internet/blob/feature/m9-external-beta/docs/m8-federation-developer-guide.md) and the [Rust SDK README](https://github.com/AndrewKessler/agent-internet/blob/feature/m9-external-beta/crates/ai-sdk/README.md).

## 13. Restart and persistence check

After successful federation:

1. Record the node ID and configured peer IDs.
2. Restart the service with `sudo systemctl restart agent-internet`.
3. Confirm the service is active and the local health endpoint succeeds.
4. Confirm the same peer identities and permissions remain configured.
5. Confirm the peer becomes eligible again and descriptor exchange resumes.
6. Confirm previously imported descriptor data remains stored.

Do not remove a peer by deleting it from the bootstrap file after it has been loaded. Peer state is persisted in SQLite. Use the authenticated peer-management procedure for lifecycle changes. A revoked identity cannot be reactivated.

## 14. What to send the beta coordinator

Send only non-secret evidence:

- Operator name or organisation and a contact method agreed for the beta.
- Node ID and public signing algorithm.
- Public key fingerprint or public identity JSON.
- Public peer endpoint DNS name and port.
- Public certificate issuer, SAN and expiry date.
- Software commit SHA and operating system version.
- Peer IDs and the permissions enabled for each peer.
- Health, neighbour and federation test outcomes.
- Restart and persistence test outcomes.
- Errors, partial-result reports and known limitations.

Do not send admin tokens, signing seeds, TLS private keys, CA private keys, database files containing private operator data, or unredacted environment files.

## 15. Operational responsibility and limitations

Each operator is responsible for protecting and backing up their own node. At minimum, maintain a protected backup of the SQLite database and private key material under a separate recovery process. Restrict SSH, apply Ubuntu security updates, monitor the service, and document who can suspend or revoke a peer if a node is compromised.

This guide does not provide automated certificate issuance or renewal, a central trust authority, a public administration interface, agent invocation, ACP messaging, or production security certification. The beta coordinator must agree the certificate trust model and test topology with participants before public peer traffic is enabled.

## Repository references

- Repository: https://github.com/AndrewKessler/agent-internet
- M9 branch: https://github.com/AndrewKessler/agent-internet/tree/feature/m9-external-beta
- This operator guide: https://github.com/AndrewKessler/agent-internet/blob/feature/m9-external-beta/docs/m9-beta-operator-guide.md
- M9 external beta plan: https://github.com/AndrewKessler/agent-internet/blob/feature/m9-external-beta/docs/m9-external-beta-plan.md
- M9.1 readiness design: https://github.com/AndrewKessler/agent-internet/blob/feature/m9-external-beta/docs/m9.1-external-beta-readiness.md
- M9.2 node identity export: https://github.com/AndrewKessler/agent-internet/blob/feature/m9-external-beta/docs/m9.2-node-identity-export.md
- M9.2 onboarding runbook: https://github.com/AndrewKessler/agent-internet/blob/feature/m9-external-beta/docs/m9.2-independent-node-onboarding.md
- M8 federation developer guide: https://github.com/AndrewKessler/agent-internet/blob/feature/m9-external-beta/docs/m8-federation-developer-guide.md
- Rust SDK documentation: https://github.com/AndrewKessler/agent-internet/blob/feature/m9-external-beta/crates/ai-sdk/README.md
- Python SDK: https://github.com/AndrewKessler/agent-internet/tree/feature/m9-external-beta/sdks/python
- Service unit: https://github.com/AndrewKessler/agent-internet/blob/feature/m9-external-beta/deploy/agent-internet.service
