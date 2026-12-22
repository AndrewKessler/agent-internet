import json
import os
from pathlib import Path

import pytest

from agent_internet import SignedAgentDescriptor, verify_signed_descriptor
from agent_internet.crypto import canonical_descriptor


def test_verifies_rust_sdk_signatures_and_canonical_bytes():
    path = os.environ.get("AI_INTEROP_RUST_VECTORS")
    if not path:
        pytest.skip("Rust-generated interop vectors are supplied by the interop CI job")

    vectors = json.loads(Path(path).read_text(encoding="utf-8"))
    assert len(vectors) == 2
    for vector in vectors:
        signed = SignedAgentDescriptor.from_dict(vector["signed"])
        assert signed.signature_algorithm == vector["algorithm"]
        assert canonical_descriptor(signed.descriptor).hex() == vector["canonical_hex"]
        assert verify_signed_descriptor(signed)
