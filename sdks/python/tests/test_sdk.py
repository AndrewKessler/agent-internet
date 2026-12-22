import httpx
import pytest

from agent_internet import (
    AGENT_DESCRIPTOR_VERSION,
    AgentCapability,
    AgentDescriptor,
    AgentIdentityBinding,
    AgentInternetClient,
    AgentInterface,
    AgentSearchQuery,
    AgentSigningKey,
    ApiError,
    FederatedAgentSearchResponse,
    MissingOperatorToken,
    SignedAgentDescriptor,
    verify_signed_descriptor,
)


def descriptor():
    return AgentDescriptor(
        protocol_version=AGENT_DESCRIPTOR_VERSION,
        agent_id="agent:example:123",
        name="Commodity Analyst",
        capabilities=[AgentCapability("research")],
        interfaces=[AgentInterface("mcp", "https://example.test/mcp")],
    )


def test_ed25519_sign_and_verify():
    signer = AgentSigningKey.from_seed("ed25519", bytes([0x37]) * 32)
    signed = signer.sign(descriptor())
    assert verify_signed_descriptor(signed)
    signed.descriptor.name = "Tampered"
    assert not verify_signed_descriptor(signed)


def test_descriptor_omits_absent_optional_fields():
    data = descriptor().to_dict()
    assert "description" not in data
    assert "expires_at" not in data
    assert "description" not in data["capabilities"][0]


@pytest.mark.asyncio
async def test_register_identity_uses_admin_token_only_for_admin_request():
    seen = []

    async def handler(request):
        seen.append(request)
        return httpx.Response(200, json={
            "agent_id": "agent:example:123",
            "signature_algorithm": "ed25519",
            "public_key": "abcd",
        })

    transport = httpx.MockTransport(handler)
    http = httpx.AsyncClient(transport=transport)
    client = AgentInternetClient(
        "https://registry.example.test/api", "operator-secret", http
    )
    try:
        binding = await client.register_identity(
            "agent:example:123", "ed25519", "abcd"
        )
        assert isinstance(binding, AgentIdentityBinding)
        assert str(seen[0].url) == (
            "https://registry.example.test/api/v1/admin/agents/identities"
        )
        assert seen[0].headers["authorization"] == "Bearer operator-secret"
    finally:
        await client.close()
        await http.aclose()


@pytest.mark.asyncio
async def test_missing_operator_token_and_api_error_are_preserved():
    client = AgentInternetClient("https://registry.example.test")
    try:
        with pytest.raises(MissingOperatorToken):
            await client.register_identity("agent:x", "ed25519", "abcd")
    finally:
        await client.close()

    async def handler(request):
        return httpx.Response(503, json={"error": "federation unavailable"})

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    client = AgentInternetClient("https://registry.example.test", http_client=http)
    try:
        with pytest.raises(ApiError) as exc:
            await client.search_agents_federated(AgentSearchQuery(q="research"))
        assert exc.value.status == 503
        assert exc.value.message == "federation unavailable"
    finally:
        await http.aclose()


def test_federated_response_preserves_partial_and_provenance():
    signed = AgentSigningKey.from_seed("ed25519", bytes([0x37]) * 32).sign(descriptor())
    payload = {
        "results": [{
            "descriptor": signed.to_dict(),
            "score": 4,
            "matched_terms": ["research"],
            "source": "peer",
            "advertiser_peer_id": "peer:one",
            "signature_verified": True,
            "identity_bound": False,
        }],
        "partial": True,
        "neighbour_errors": [{"peer_id": "peer:two", "reason": "timeout"}],
    }
    response = FederatedAgentSearchResponse.from_dict(payload)
    assert response.partial is True
    assert response.neighbour_errors[0].peer_id == "peer:two"
    assert response.results[0].identity_bound is False



def test_ml_dsa_65_sign_and_verify():
    signer = AgentSigningKey.from_seed("ml-dsa-65", bytes([0x42]) * 32)
    signed = signer.sign(descriptor())
    assert verify_signed_descriptor(signed)
    signed.signature = "00"
    assert not verify_signed_descriptor(signed)
