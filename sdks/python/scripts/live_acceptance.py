from __future__ import annotations

import asyncio
import os
import uuid

from agent_internet import (
    AGENT_DESCRIPTOR_VERSION,
    AgentCapability,
    AgentDescriptor,
    AgentInternetClient,
    AgentInterface,
    AgentSearchQuery,
    AgentSigningKey,
    ApiError,
    verify_signed_descriptor,
)


async def main() -> None:
    base_url = os.environ["AGENT_INTERNET_URL"]
    operator_token = os.environ["AGENT_INTERNET_ADMIN_TOKEN"]
    algorithm = os.environ.get("AGENT_SIGNING_ALGORITHM", "ed25519")
    agent_id = f"agent:acceptance:python-{uuid.uuid4().hex}"

    # Ephemeral acceptance key. Production applications should use a protected
    # key store or HSM rather than an environment variable.
    import secrets

    signer = AgentSigningKey.from_seed(algorithm, secrets.token_bytes(32))
    async with AgentInternetClient(base_url, operator_token) as client:
        binding = await client.register_identity(
            agent_id, algorithm, signer.public_key_hex
        )
        assert binding.agent_id == agent_id
        assert binding.signature_algorithm == algorithm
        assert binding.public_key == signer.public_key_hex

        descriptor = AgentDescriptor(
            protocol_version=AGENT_DESCRIPTOR_VERSION,
            agent_id=agent_id,
            name="M8 Acceptance Python Research Agent",
            description="Temporary agent used for the M8 live SDK acceptance test",
            capabilities=[
                AgentCapability("research", "Market and pricing research")
            ],
            interfaces=[
                AgentInterface("mcp", "https://agent.example.test/mcp")
            ],
            metadata={"environment": "acceptance", "example": True},
        )
        signed = signer.sign(descriptor)
        await client.publish_descriptor(signed)

        retrieved = await client.get_descriptor(agent_id)
        assert retrieved.signature_algorithm == binding.signature_algorithm
        assert retrieved.public_key == binding.public_key
        assert verify_signed_descriptor(retrieved)
        print("PASS: identity registration, signed publication and retrieval")

        discovered = await client.discover_agents("research")
        assert any(item.descriptor.agent_id == agent_id for item in discovered)
        print("PASS: capability discovery")

        query = AgentSearchQuery(
            capability="research", q="market research", limit=20
        )
        local_results = await client.search_agents(query)
        assert any(
            item.descriptor.descriptor.agent_id == agent_id
            for item in local_results
        )
        print("PASS: local search")

        try:
            response = await client.search_agents_federated(query)
        except ApiError as exc:
            print(f"Federated search unavailable on this node: HTTP {exc.status}: {exc.message}")
        else:
            print(
                "Federated search responded: "
                f"{len(response.results)} result(s), partial={response.partial}."
            )
            if response.partial:
                print(
                    "Federated search reported "
                    f"{len(response.neighbour_errors)} neighbour error(s)."
                )
            print(
                "PASS: federated response parsed without discarding partial status or provenance"
            )

    print(f"M8 Python SDK live acceptance completed for {agent_id}.")


if __name__ == "__main__":
    asyncio.run(main())
