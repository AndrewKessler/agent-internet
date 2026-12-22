from __future__ import annotations

import json
import sys
from pathlib import Path

from agent_internet import (
    AGENT_DESCRIPTOR_VERSION,
    AgentCapability,
    AgentDescriptor,
    AgentInterface,
    AgentSigningKey,
)
from agent_internet.crypto import canonical_descriptor


def descriptor() -> AgentDescriptor:
    return AgentDescriptor(
        protocol_version=AGENT_DESCRIPTOR_VERSION,
        agent_id="agent:interop:test",
        name="Interop Test Agent",
        description="Shared Rust and Python interoperability fixture",
        capabilities=[
            AgentCapability("research", "Research and analysis"),
        ],
        interfaces=[
            AgentInterface("mcp", "https://interop.example.test/mcp"),
        ],
        metadata={"region": "test", "version": 1},
        expires_at=1_900_000_000,
    )


def main() -> None:
    output = Path(sys.argv[1])
    vectors = []
    for algorithm, seed_byte in (("ed25519", 0x37), ("ml-dsa-65", 0x42)):
        item = descriptor()
        signer = AgentSigningKey.from_seed(algorithm, bytes([seed_byte]) * 32)
        signed = signer.sign(item)
        vectors.append({
            "algorithm": algorithm,
            "canonical_hex": canonical_descriptor(item).hex(),
            "signed": signed.to_dict(),
        })
    output.write_text(json.dumps(vectors, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
