from __future__ import annotations

from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from .errors import ApiError, InvalidBaseUrl, MissingOperatorToken, SerializationError
from .models import (
    AgentIdentityBinding,
    AgentSearchQuery,
    AgentSearchResult,
    FederatedAgentSearchResponse,
    SignedAgentDescriptor,
)


class AgentInternetClient:
    """Async client for the Agent Internet M8 developer API."""

    def __init__(
        self,
        base_url: str,
        operator_token: str | None = None,
        http_client: httpx.AsyncClient | None = None,
    ):
        parsed = urlsplit(base_url)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.netloc
            or parsed.query
            or parsed.fragment
        ):
            raise InvalidBaseUrl(
                "base URL must be an HTTP or HTTPS URL without a query or fragment"
            )
        self.base_url = urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path.rstrip("/") + "/", "", "")
        )
        self.operator_token = operator_token
        self._owns_client = http_client is None
        self._http = http_client or httpx.AsyncClient(timeout=30.0)

    async def close(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    async def __aenter__(self) -> AgentInternetClient:
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict | None = None,
        json: dict | None = None,
        admin: bool = False,
    ):
        headers = {}
        if admin:
            if not self.operator_token:
                raise MissingOperatorToken("operator token required for identity registration")
            headers["Authorization"] = f"Bearer {self.operator_token}"

        response = await self._http.request(
            method, self.base_url + path.lstrip("/"),
            params=params, json=json, headers=headers,
        )
        if not response.is_success:
            body = response.text
            try:
                payload = response.json()
                message = payload.get("error") if isinstance(payload, dict) else None
            except ValueError:
                message = None
            raise ApiError(response.status_code, message or body or response.reason_phrase)

        if response.status_code == 204 or not response.content:
            return None
        try:
            return response.json()
        except ValueError as exc:
            raise SerializationError(f"response was not valid JSON: {exc}") from exc

    async def register_identity(
        self, agent_id: str, signature_algorithm: str, public_key: str
    ) -> AgentIdentityBinding:
        data = await self._request(
            "POST", "/v1/admin/agents/identities",
            json={
                "agent_id": agent_id,
                "signature_algorithm": signature_algorithm,
                "public_key": public_key,
            },
            admin=True,
        )
        return AgentIdentityBinding.from_dict(data)

    async def publish_descriptor(
        self, descriptor: SignedAgentDescriptor
    ) -> SignedAgentDescriptor:
        data = await self._request(
            "POST", "/v1/agents/descriptors", json=descriptor.to_dict()
        )
        return SignedAgentDescriptor.from_dict(data)

    async def get_descriptor(self, agent_id: str) -> SignedAgentDescriptor:
        data = await self._request(
            "GET", f"/v1/agents/descriptors/{quote(agent_id, safe='')}"
        )
        return SignedAgentDescriptor.from_dict(data)

    async def discover_agents(
        self, capability: str | None = None
    ) -> list[SignedAgentDescriptor]:
        params = {"capability": capability} if capability is not None else None
        data = await self._request("GET", "/v1/agents/discover", params=params)
        return [SignedAgentDescriptor.from_dict(item) for item in data]

    @staticmethod
    def _search_params(query: AgentSearchQuery) -> dict:
        return {
            key: value
            for key, value in {
                "capability": query.capability, "q": query.q, "limit": query.limit
            }.items()
            if value is not None
        }

    async def search_agents(self, query: AgentSearchQuery) -> list[AgentSearchResult]:
        data = await self._request(
            "GET", "/v1/agents/search", params=self._search_params(query) or None
        )
        return [AgentSearchResult.from_dict(item) for item in data]

    async def search_agents_federated(
        self, query: AgentSearchQuery
    ) -> FederatedAgentSearchResponse:
        data = await self._request(
            "GET", "/v1/agents/search/federated",
            params=self._search_params(query) or None,
        )
        return FederatedAgentSearchResponse.from_dict(data)
