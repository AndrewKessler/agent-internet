# M9: External beta plan

Status: Local two-node validation recorded; external beta acceptance pending
Milestone: M9 External Beta
Branch: `feature/m9-external-beta`
Programme phase: Phase 1 - Complete Agent Internet

## 1. Objective

Validate Agent Internet as a usable peer-based discovery and routing network across 5-10 nodes operated by independent participants.

M8 established the developer integration layer and demonstrated bidirectional descriptor federation between two isolated services on one VPS. M9 must move beyond that controlled environment. Participants must deploy and operate their own nodes, establish explicitly trusted peer relationships, publish and discover agents, and exercise the network without requiring the development team to perform routine node administration for them.

M9 is an external beta, not a production-readiness certification.

## 2. Architecture boundaries

Agent Internet provides:
- Node peer identity and authenticated federation.
- Agent and capability discovery.
- Service discovery and route resolution.
- Peer and route provenance, permissions and network-level operational state.

ACP remains a separate application-level communication layer for agent-to-agent messages, conversations, announcements, boards and reporting. M9 does not merge ACP into Agent Internet or use ACP messaging as a substitute for Agent Internet federation tests.

Discovery does not authorize invocation. A descriptor endpoint is descriptive metadata and does not establish endpoint health.

## 3. M9 delivery milestones

### M9.1 - External beta specification and readiness

Status: Design baseline documented in [M9.1 External Beta Readiness](m9.1-external-beta-readiness.md). Implementation and operator validation continue in M9.2.

Define the external beta operating model before exposing the existing node to external peer traffic.

Deliverables:
- Participant and operator requirements.
- Supported deployment and version baseline.
- Public peer endpoint and TLS certificate requirements.
- Secure exchange and verification of node IDs, signing algorithms and public keys.
- Explicit reciprocal peer approval and permission procedure.
- API exposure policy: operator/admin APIs and local application APIs remain private or separately access-controlled; only the intended peer transport is reachable by peers.
- Participant onboarding, troubleshooting and incident-reporting instructions.
- Test matrix and evidence template.

Acceptance:
- An operator can understand the security model, prerequisites and exact onboarding sequence without developer intervention.
- The network topology and which peer relationships are expected are documented.
- No participant is asked to send private keys, signing seeds, admin tokens or CA private keys to another operator.

### M9.2 - Independent node onboarding

Make it practical for an external operator to deploy a node and join the beta using the existing peer identity, bootstrap and TLS mechanisms.

Initial implementation: the `ai-node-identity` utility and its operator instructions are documented in [M9.2 Node Identity Export](m9.2-node-identity-export.md). The [M9.2 Independent Node Onboarding Runbook](m9.2-independent-node-onboarding.md) records the intended Linux deployment, key protection, TLS, reciprocal bootstrap and verification sequence. A two-node WSL2 validation has now exercised the Linux service configuration, authenticated peer federation, reciprocal neighbour health, service restart and imported-descriptor database persistence. This is useful local integration evidence, but it is not a fresh-host Ubuntu 24.04 run-through by an independent operator. M9.2 external onboarding acceptance remains open.

Deliverables:
- A reproducible deployment path for a fresh supported host.
- Operator instructions for generating and protecting node signing keys and TLS credentials.
- A documented public peer listener setup using stable DNS names and matching certificate SANs.
- A reciprocal peer-pinning and approval procedure.
- A controlled method for exchanging public identity and endpoint details out of band, using the supported node identity export utility.
- A documented configuration example for descriptor import/export permissions, with route permissions enabled only when required by the test.
- A verification checklist for health, peer authentication, neighbour eligibility and successful exchange.

Acceptance:
- At least one operator who did not build the node can deploy it from the documentation.
- The operator can establish a mutually authenticated peer relationship with an existing beta node.
- The new node has its own host or independently administered compute environment, database, service account, node identity, TLS credentials and operator token.
- The operator can restart the node and retain its peer configuration and data.
- The HTTP API and administrative credentials are not exposed merely to make peer federation work.

### M9.3 - Multi-operator federation and resilience acceptance

Exercise the network with 5-10 independently operated nodes across multiple operators and hosting environments.

Required acceptance scenarios:
1. Every participant node has a unique pinned node identity and a documented operator.
2. Approved peer relationships establish authenticated peer transport in the intended topology.
3. Agent descriptors can be published and discovered across the configured federation paths.
4. Federated results preserve advertiser provenance, signature-verification status, identity-binding status, partial status and neighbour errors.
5. Route exchange and federated route resolution are exercised where the beta topology and permissions enable them; route provenance and permissions are checked independently from descriptor federation.
6. A peer outage produces bounded, honest partial-result behaviour and does not erase valid local results.
7. Recovery restores eligible exchange without silently promoting suspended, revoked or unapproved peers.
8. Removing an import permission or suspending/revoking a peer makes its imported data ineligible according to the existing policy.
9. Restart and persistence tests confirm that node identity, peer state and stored discovery data behave as documented.
10. Mixed supported descriptor-signature algorithms are tested, including the distinction between a node's own signing algorithm and its allowed verification algorithms.

The test topology must be written down before results are interpreted. Do not claim transitive descriptor or route propagation unless the actual network path and implementation support it and the scenario passes.

Acceptance:
- 5-10 independently operated nodes participate.
- At least three independent operators participate.
- Each required scenario has reproducible evidence, including node versions, topology, relevant configuration (excluding secrets), test action and observed result.
- No critical trust-boundary or data-integrity failure remains open.
- Known limitations and failed or deferred scenarios are recorded rather than hidden.

### M9.4 - External beta closeout

Deliverables:
- Consolidated acceptance report.
- Participant feedback and onboarding friction summary.
- Defect and limitation register with severity and disposition.
- Supported deployment and compatibility statement for the beta.
- Operational recommendations for the next programme stage.

Acceptance:
- M9 criteria are either passed or explicitly waived with rationale.
- The beta's operating limits are documented.
- The programme can make an evidence-based decision on Phase 1 completion.

### M9.2 local validation evidence (2026-12-29)

The two-node WSL2 validation used separate Agent Internet service accounts,
databases, node signing identities and TLS credentials on one development host.
Both nodes established authenticated peer federation and exchanged signed agent
descriptors bidirectionally. Federated search reported the expected remote
advertiser provenance and successful descriptor signature verification.

Both nodes showed reciprocal active neighbour records with zero consecutive
failures and no recorded last error. Each service was restarted independently
and returned healthy. Read-only SQLite checks before and after the restarts
showed that each node retained the descriptor imported from its peer with the
original advertiser ID and timestamps. The persistence checks did not republish
the descriptors. The test descriptors had expired by the final database check,
so the result proves durable row persistence, not post-expiry discovery
eligibility.

This validates a local two-node Linux federation and persistence path. It does
not validate the complete fresh-host Ubuntu 24.04 onboarding runbook, public
DNS and firewall reachability, independent operator setup, or external
multi-operator beta acceptance. Those remain explicit M9.2/M9.3 work.

## 4. Beta operating principles

- Peer trust is explicit and operator-controlled. There is no automatic approval based on address discovery.
- Each node controls its local import/export permissions.
- Share public node identity material and public certificates only. Keep private keys, seeds, CA private keys and operator tokens under each operator's control.
- Use stable reachable DNS names for external peer endpoints and ensure certificate SAN validation.
- Keep application/admin APIs private or protected by a separately reviewed access design. Do not expose them as a shortcut for peer connectivity.
- Preserve the distinction between node peer identity and agent identity.
- Preserve the distinction between descriptor signature verification, immediate peer provenance and local identity binding.
- Preserve partial federation results and errors. Do not label partial results as exhaustive.
- Do not treat descriptor discovery as authorization to invoke an agent.
- Do not add ACP messaging, marketplace, payment or auction functionality to M9.

## 5. Known starting constraints

The M8 two-node acceptance used two isolated services on one VPS. Their API and peer TLS listeners were loopback-only. That test validates the demonstrated two-node protocol path but does not provide an externally reachable peer endpoint for independent participants.

Before onboarding external nodes, M9.1/M9.2 must define and verify the external peer-listener network path, DNS, certificate SANs, trust-root distribution and firewall policy. Do not change the existing Contabo host, Nginx sites, ACP relay or ACP MCP services as an incidental part of planning.

The existing bootstrap mechanism is operator-pinned. Each side must configure the other's peer identity and endpoint for reciprocal trust. A bootstrap file does not configure the remote node and does not grant trust in the opposite direction.

The M8 same-host demonstration did not validate three-or-more-node transitive propagation, external hosting independence, production CA lifecycle, external peer firewall policy, agent invocation or ACP communication. M9 must test only the capabilities that are implemented and explicitly enabled, and record any unsupported topology as a limitation.

## 6. M9 exit criteria

M9 is complete when:
- 5-10 nodes are operating across at least three independent operators.
- Independent operators can deploy and onboard nodes using the published instructions.
- Authenticated peer federation is operating across the documented topology.
- Agent descriptor discovery is demonstrated across the beta network with correct provenance and completeness reporting.
- Federated route behaviour is tested where enabled and its limits are documented.
- Failure, recovery, permission and persistence scenarios pass or have explicitly accepted dispositions.
- No unresolved critical security or data-integrity defect remains.
- The external beta acceptance report and operator documentation are published.

M9 completion is the proposed Phase 1 exit gate. It does not by itself authorize Phase 2 until the programme reviews the evidence and formally accepts Phase 1 completion.

## 7. References

- [M4 Bootstrap and Join](m4-bootstrap-and-join.md)
- [M7 Federated Agent Discovery](m7-federated-agent-discovery.md)
- [M8 Developer API Contract](m8-developer-api-contract.md)
- [M8.4 Developer Integration Acceptance](m8.4-developer-integration-acceptance.md)
- [M8 Federation Developer Guide](m8-federation-developer-guide.md)
- [M8 Federation Two-Node Acceptance](m8-federation-two-node-acceptance.md)
- [M8 Completion Report](m8-completion-report.md)
