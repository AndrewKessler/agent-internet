from __future__ import annotations

from dataclasses import dataclass

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)

from .models import AgentDescriptor, SignedAgentDescriptor

ED25519 = "ed25519"
ML_DSA_65 = "ml-dsa-65"


def canonical_descriptor(descriptor: AgentDescriptor) -> bytes:
    descriptor.validate()
    return rfc8785.dumps(descriptor.to_dict())


@dataclass
class AgentSigningKey:
    """Locally held signing key. Never transmit its private key."""

    algorithm: str
    _private_key: object

    @classmethod
    def from_seed(cls, algorithm: str, seed: bytes) -> AgentSigningKey:
        if len(seed) != 32:
            raise ValueError("signing seed must be exactly 32 bytes")
        if algorithm == ED25519:
            key = Ed25519PrivateKey.from_private_bytes(seed)
        elif algorithm == ML_DSA_65:
            key = MLDSA65PrivateKey.from_seed_bytes(seed)
        else:
            raise ValueError(f"unsupported signature algorithm: {algorithm}")
        return cls(algorithm=algorithm, _private_key=key)

    @property
    def public_key_bytes(self) -> bytes:
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    @property
    def public_key_hex(self) -> str:
        return self.public_key_bytes.hex()

    def sign(self, descriptor: AgentDescriptor) -> SignedAgentDescriptor:
        message = canonical_descriptor(descriptor)
        signature = self._private_key.sign(message)
        return SignedAgentDescriptor(
            descriptor=descriptor,
            signature_algorithm=self.algorithm,
            public_key=self.public_key_hex,
            signature=signature.hex(),
        )


def verify_signed_descriptor(signed: SignedAgentDescriptor) -> bool:
    """Verify signature integrity only, not trusted identity binding."""
    try:
        message = canonical_descriptor(signed.descriptor)
        public_bytes = bytes.fromhex(signed.public_key)
        signature = bytes.fromhex(signed.signature)
        if signed.signature_algorithm == ED25519:
            public_key = Ed25519PublicKey.from_public_bytes(public_bytes)
        elif signed.signature_algorithm == ML_DSA_65:
            public_key = MLDSA65PublicKey.from_public_bytes(public_bytes)
        else:
            return False
        public_key.verify(signature, message)
        return True
    except (ValueError, InvalidSignature, TypeError):
        return False
