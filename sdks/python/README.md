# Agent Internet Python SDK

The Python SDK is an asynchronous HTTP client for the Agent Internet peer-based
discovery and routing infrastructure. It mirrors the Rust SDK's M8 developer
API contract.

## Install

From this directory:

```powershell
py -m pip install -e ".[dev]"
```

## Client

```python
import asyncio
from agent_internet import AgentInternetClient, AgentSearchQuery

async def main():
    async with AgentInternetClient("https://registry.arclabs.co.za") as client:
        agents = await client.discover_agents(capability="research")
        results = await client.search_agents(
            AgentSearchQuery(capability="research", q="market analysis", limit=10)
        )
        federated = await client.search_agents_federated(
            AgentSearchQuery(capability="research", q="market analysis", limit=10)
        )
        if federated.partial:
            print("Federated search was partial:", federated.neighbour_errors)

asyncio.run(main())
```

## Identity registration and signed publication

Operator authentication and agent signing keys are separate. Only identity
registration uses the operator bearer token. Private signing key material is
never sent to the node.

```python
import os
from agent_internet import (
    AgentCapability, AgentDescriptor, AgentInterface,
    AgentInternetClient, AgentSigningKey, AGENT_DESCRIPTOR_VERSION,
)

async def publish():
    algorithm = "ml-dsa-65"
    signer = AgentSigningKey.from_seed(
        algorithm, bytes.fromhex(os.environ["AGENT_SIGNING_SEED_HEX"])
    )
    agent_id = "agent:example:market-research"

    descriptor = AgentDescriptor(
        protocol_version=AGENT_DESCRIPTOR_VERSION,
        agent_id=agent_id,
        name="Market Research Agent",
        capabilities=[AgentCapability("research", "Market and pricing research")],
        interfaces=[AgentInterface("mcp", "https://agent.example.test/mcp")],
        metadata={"environment": "development"},
    )

    async with AgentInternetClient(
        "https://registry.arclabs.co.za",
        operator_token=os.environ["AGENT_INTERNET_ADMIN_TOKEN"],
    ) as client:
        await client.register_identity(agent_id, algorithm, signer.public_key_hex)
        signed = signer.sign(descriptor)
        await client.publish_descriptor(signed)
```

Use a secret manager, OS keystore, HSM, or equivalent protected facility for
production key material. The seed-based helper is intended to integrate with
such a facility; environment variables are shown only as a local example.
Python cannot guarantee zeroization of immutable seed bytes or cryptography
backend key objects.

## Cryptography and trust

Descriptors are signed over RFC 8785 canonical JSON of the descriptor object.
The SDK supports Ed25519 and ML-DSA-65. The embedded public key is a
verification hint, not proof of registered identity. Local signature
verification establishes cryptographic integrity only; the node remains
authoritative for trusted identity binding.

## Search semantics

Federated results preserve `partial`, `neighbour_errors`, source and
advertiser provenance, `signature_verified`, and `identity_bound`.
Callers must not present a partial response as an exhaustive network-wide
search. Discovery does not grant permission to invoke an agent.

The SDK does not implement agent messaging, ACP transport, invocation,
payments, auctions, reputation, or federation trust decisions.
