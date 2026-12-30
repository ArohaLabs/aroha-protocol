# Copyright (c) 2026 Aroha Labs
# SPDX-License-Identifier: Apache-2.0
"""verify_mandate_chain does not accept silence about revocation (TypeScript parity)."""

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from aroha.identity import to_multibase
from aroha.mandate import SpendingConstraints, issue_intent_mandate, verify_mandate_chain


def party():
    key = Ed25519PrivateKey.generate()
    return key, "did:aroha:" + to_multibase(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


@pytest.fixture
def token():
    (human_key, human), (_, agent) = party(), party()
    return issue_intent_mandate(human, agent, SpendingConstraints(100.0), human_key).token


def test_left_out_is_refused(token):
    r = verify_mandate_chain(token)
    assert r.valid is False
    assert "is_revoked is required" in r.reason


def test_none_states_that_revocation_is_not_checked(token):
    assert verify_mandate_chain(token, is_revoked=None).valid is True


def test_a_hook_is_consulted(token):
    assert verify_mandate_chain(token, is_revoked=lambda mandate_id, grantor: False).valid is True
    assert verify_mandate_chain(token, is_revoked=lambda mandate_id, grantor: True).valid is False
