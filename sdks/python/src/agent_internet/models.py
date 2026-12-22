from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

AGENT_DESCRIPTOR_VERSION = 1
MAX_AGENT_CAPABILITIES = 64
MAX_AGENT_INTERFACES = 16
MAX_DESCRIPTOR_TEXT_BYTES = 2048
MAX_ENDPOINT_BYTES = 2048


@dataclass
class AgentCapability:
    name: str
    description: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"name": self.name}
        if self.description is not None:
            result["description"] = self.description
        return result


@dataclass
class AgentInterface:
    protocol: str
    endpoint: str

    def to_dict(self) -> dict[str, str]:
        return {"protocol": self.protocol, "endpoint": self.endpoint}


@dataclass
class AgentDescriptor:
    protocol_version: int
    agent_id: str
    name: str
    description: str | None = None
    capabilities: list[AgentCapability] = field(default_factory=list)
    interfaces: list[AgentInterface] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    expires_at: int | None = None

    def validate(self) -> None:
        if self.protocol_version != AGENT_DESCRIPTOR_VERSION:
            raise ValueError(f"unsupported agent descriptor version: {self.protocol_version}")
        _validate_text("agent_id", self.agent_id, 1, 253)
        _validate_text("name", self.name, 1, 128)
        if self.description is not None:
            _validate_text("description", self.description, 0, MAX_DESCRIPTOR_TEXT_BYTES)
        if len(self.capabilities) > MAX_AGENT_CAPABILITIES:
            raise ValueError(f"capabilities must contain at most {MAX_AGENT_CAPABILITIES} entries")
        if len(self.interfaces) > MAX_AGENT_INTERFACES:
            raise ValueError(f"interfaces must contain at most {MAX_AGENT_INTERFACES} entries")
        if not isinstance(self.metadata, dict):
            raise ValueError("metadata must be a JSON object")

        names: set[str] = set()
        for capability in self.capabilities:
            _validate_identifier("capability name", capability.name)
            if capability.name in names:
                raise ValueError(f"duplicate capability: {capability.name}")
            names.add(capability.name)
            if capability.description is not None:
                _validate_text(
                    "capability description", capability.description, 0,
                    MAX_DESCRIPTOR_TEXT_BYTES,
                )

        interfaces: set[tuple[str, str]] = set()
        for interface in self.interfaces:
            _validate_identifier("interface protocol", interface.protocol)
            _validate_endpoint(interface.endpoint)
            key = (interface.protocol, interface.endpoint)
            if key in interfaces:
                raise ValueError("duplicate agent interface")
            interfaces.add(key)

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "protocol_version": self.protocol_version,
            "agent_id": self.agent_id,
            "name": self.name,
            "capabilities": [item.to_dict() for item in self.capabilities],
            "interfaces": [item.to_dict() for item in self.interfaces],
            "metadata": self.metadata,
        }
        if self.description is not None:
            result["description"] = self.description
        if self.expires_at is not None:
            result["expires_at"] = self.expires_at
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AgentDescriptor:
        return cls(
            protocol_version=data["protocol_version"],
            agent_id=data["agent_id"],
            name=data["name"],
            description=data.get("description"),
            capabilities=[AgentCapability(**item) for item in data.get("capabilities", [])],
            interfaces=[AgentInterface(**item) for item in data.get("interfaces", [])],
            metadata=data.get("metadata", {}),
            expires_at=data.get("expires_at"),
        )


def _validate_text(label: str, value: str, minimum: int, maximum: int) -> None:
    if len(value.strip()) < minimum:
        raise ValueError(f"{label} must not be empty")
    if len(value.encode("utf-8")) > maximum:
        raise ValueError(f"{label} must be {maximum} bytes or fewer")
    if any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value):
        raise ValueError(f"{label} must not contain control characters")


def _validate_identifier(label: str, value: str) -> None:
    valid = (
        bool(value) and len(value) <= 64 and value[0].islower()
        and value[0].isascii()
        and all(char.isascii() and (char.islower() or char.isdigit() or char in "-._")
                for char in value)
    )
    if not valid:
        raise ValueError(
            f"{label} must start with a lowercase letter and contain only "
            "lowercase letters, digits, '.', '_' or '-'"
        )


def _validate_endpoint(endpoint: str) -> None:
    if len(endpoint.encode("utf-8")) > MAX_ENDPOINT_BYTES:
        raise ValueError(f"endpoint must be {MAX_ENDPOINT_BYTES} bytes or fewer")
    remainder = endpoint.removeprefix("https://").removeprefix("http://")
    if remainder == endpoint:
        raise ValueError("endpoint must use http or https")
    authority = remainder.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if not authority or "@" in authority or any(char.isspace() for char in authority):
        raise ValueError("endpoint must contain a valid host and no user information")


@dataclass
class SignedAgentDescriptor:
    descriptor: AgentDescriptor
    signature_algorithm: str
    public_key: str
    signature: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "descriptor": self.descriptor.to_dict(),
            "signature_algorithm": self.signature_algorithm,
            "public_key": self.public_key,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SignedAgentDescriptor:
        return cls(
            descriptor=AgentDescriptor.from_dict(data["descriptor"]),
            signature_algorithm=data["signature_algorithm"],
            public_key=data["public_key"],
            signature=data["signature"],
        )


@dataclass
class AgentIdentityBinding:
    agent_id: str
    signature_algorithm: str
    public_key: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AgentIdentityBinding:
        return cls(**data)


@dataclass
class AgentSearchQuery:
    capability: str | None = None
    q: str | None = None
    limit: int | None = None


@dataclass
class AgentSearchResult:
    descriptor: SignedAgentDescriptor
    score: int
    matched_terms: list[str]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AgentSearchResult:
        return cls(
            descriptor=SignedAgentDescriptor.from_dict(data["descriptor"]),
            score=data["score"],
            matched_terms=data["matched_terms"],
        )


@dataclass
class NeighbourResolveError:
    peer_id: str
    reason: str


@dataclass
class FederatedAgentSearchResult:
    descriptor: SignedAgentDescriptor
    score: int
    matched_terms: list[str]
    source: str
    advertiser_peer_id: str | None
    signature_verified: bool
    identity_bound: bool

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FederatedAgentSearchResult:
        return cls(
            descriptor=SignedAgentDescriptor.from_dict(data["descriptor"]),
            score=data["score"],
            matched_terms=data["matched_terms"],
            source=data["source"],
            advertiser_peer_id=data.get("advertiser_peer_id"),
            signature_verified=data["signature_verified"],
            identity_bound=data["identity_bound"],
        )


@dataclass
class FederatedAgentSearchResponse:
    results: list[FederatedAgentSearchResult]
    partial: bool
    neighbour_errors: list[NeighbourResolveError]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FederatedAgentSearchResponse:
        return cls(
            results=[FederatedAgentSearchResult.from_dict(item) for item in data["results"]],
            partial=data["partial"],
            neighbour_errors=[NeighbourResolveError(**item) for item in data["neighbour_errors"]],
        )
