# M8 completion report

Status: Complete
Milestone: M8 Developer and Integration Layer
Completion record: 2026-12-23
Branch: `feature/m8-developer-integration-layer`

## 1. Objective

M8 makes Agent Internet usable by developers through a defined HTTP API, equivalent Rust and Python SDKs, reproducible live integration procedures and developer documentation.

The milestone is intended to let developers integrate with Agent Internet without reimplementing registry, identity, descriptor, discovery or federation behaviour.

## 2. Milestone results

| Milestone | Deliverable | Status |
|---|---|---|
| M8.1 | Developer API contract | Complete |
| M8.2 | Rust SDK | Complete |
| M8.3 | Python SDK and cross-language interoperability | Complete |
| M8.4 | Live developer integration acceptance | Complete |

### M8.1: Developer API contract

Defined the HTTP contract for operator-authenticated agent identity registration, signed descriptor publication and retrieval, capability discovery, local search and federated search. Defined error-preservation, cryptographic and trust-boundary requirements.

The accepted contract is [M8 Developer API Contract](m8-developer-api-contract.md).

### M8.2: Rust SDK

Implemented the Rust HTTP client and its typed operations for identity registration, signed publication, descriptor retrieval, discovery, local search and federated search. The SDK preserves API and transport failures and exposes federation completeness and provenance.

### M8.3: Python SDK and interoperability

Implemented the asynchronous Python SDK with equivalent high-level operations. Added CI coverage and Rust/Python cryptographic interoperability fixtures.

Cross-language tests validated both Ed25519 and ML-DSA-65 signing and verification paths and matching RFC 8785 canonical descriptor bytes.

### M8.4: Live developer integration acceptance

Added live acceptance procedures for Rust and Python. Against a running Agent Internet node, both SDKs were exercised with Ed25519 and ML-DSA-65 agent signing. Identity registration, signed publication, retrieval, signature and binding checks, capability discovery and local search passed.

Federated search behaviour was reported explicitly, preserving partial status and provenance rather than treating unavailable or incomplete federation as an empty successful result.

## 3. CI evidence

The Rust and Python workflows passed on the M8.3 interoperability implementation commit:

- Rust CI: [run 51160275098](https://github.com/AndrewKessler/agent-internet/actions/runs/51160275098)
- Python SDK CI: [run 51160275024](https://github.com/AndrewKessler/agent-internet/actions/runs/51160275024)

The M8.4 acceptance implementation also passed both workflows:

- Rust CI: [run 51290172218](https://github.com/AndrewKessler/agent-internet/actions/runs/51290172218)
- Python SDK CI: [run 51290172164](https://github.com/AndrewKessler/agent-internet/actions/runs/51290172164)

The later M8 federation documentation and closeout commits are documentation-only; no additional CI run is claimed for those commits.

## 4. Live federation demonstration

On 2026-12-23, two separately configured Agent Internet services were operated on the same Ubuntu VPS. They had separate service accounts, databases, API tokens, node identities and peer TLS credentials.

The nodes established authenticated peer transport and exchanged signed agent descriptors in both directions. Federated discovery found remote descriptors from each node. Both Ed25519 and ML-DSA-65 descriptor verification were exercised. The Python SDK published a new agent on Node B, which was then discovered from Node A.

The full record, including topology and observed outcomes, is [M8 federation two-node acceptance](m8-federation-two-node-acceptance.md). Reproduction and configuration guidance is in the [M8 federation developer guide](m8-federation-developer-guide.md).

## 5. Security and architecture boundaries

M8 preserves the distinction between:
- Node peer identity and agent identity.
- Operator credentials and agent signing keys.
- Descriptor signature verification and local identity binding.
- Peer provenance and global identity endorsement.
- Discovery and authorization to invoke an agent.

Agent Internet remains the peer-based discovery and routing infrastructure. ACP remains a separate application-level agent communication layer. M8 does not implement ACP messaging, agent invocation, payments or auctions.

## 6. Known limitations

The two-node federation demonstration used two isolated services on one physical VPS. It validates the demonstrated two-node protocol path but does not establish independent hosting, independent operators or external beta readiness.

The demonstration does not establish:
- Three-or-more-node transitive descriptor propagation.
- Route exchange or membership gossip acceptance.
- Agent invocation, MCP endpoint health or ACP messaging.
- Production certificate authority lifecycle or external peer firewall policy.
- Global agent identity certification or reputation.

Federated results can be signature-verified while not locally identity-bound. This is an explicit trust distinction, not evidence of global identity endorsement.

## 7. M8 completion decision

M8.1 through M8.4 are complete against the defined developer-integration objective. The API contract, Rust SDK, Python SDK, cross-language cryptographic compatibility, live SDK acceptance, two-node federation demonstration and developer documentation are present.

No additional M8 implementation milestone is proposed. Remaining limitations belong to the next stage of network validation and should not be used to expand M8 retrospectively.

## 8. Next milestone

The next programme milestone is M9: external beta validation with approximately 5–10 independently operated Agent Internet nodes.

M9 must validate deployment and operation across genuinely independent environments and operators. The same-host two-node demonstration recorded in M8 is a foundation for that work, not a substitute for it.

Phase 2, the autonomous institutional participation demonstration, remains downstream of completion of Phase 1, including M9.
