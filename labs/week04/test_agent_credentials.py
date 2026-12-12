"""Tests for agent_credentials.py -- run with:  python -m pytest -q"""
import pytest

from agent_credentials import (DidKey, RevocationList, b58decode, b58encode, issue,
                               present, verify)

CLAIMS = {"organisation": "ISP-B", "role": "Sentinel", "model": "m", "clearance": "core"}


@pytest.fixture
def setup():
    org, agent = DidKey(), DidKey()
    vc, secrets = issue(org, agent.did, CLAIMS, status_index=3)
    return org, agent, vc, secrets, RevocationList()


def test_base58_roundtrip():
    for data in (b"\x00\x00abc", b"\xed\x01" + bytes(range(32)), b"x"):
        assert b58decode(b58encode(data)) == data


def test_selective_disclosure_verifies(setup):
    _, agent, vc, secrets, rl = setup
    for reveal in (["role"], ["organisation", "clearance"], sorted(CLAIMS)):
        ok, _ = verify(present(vc, secrets, agent, reveal, "n1"), "n1", rl)
        assert ok


def test_undisclosed_claims_are_not_in_presentation(setup):
    _, agent, vc, secrets, rl = setup
    pres = present(vc, secrets, agent, ["role"], "n1")
    assert "ISP-B" not in str(pres["disclosed"]) and "core" not in str(pres)


def test_forged_claim_is_rejected(setup):
    _, agent, vc, secrets, rl = setup
    forged = {**secrets, "claims": {**CLAIMS, "role": "Validator"}}
    ok, reason = verify(present(vc, forged, agent, ["role"], "n1"), "n1", rl)
    assert not ok and "not in credential" in reason


def test_stolen_presentation_cannot_be_reused(setup):
    _, agent, vc, secrets, rl = setup
    pres = present(vc, secrets, agent, ["role"], "n1")
    assert verify(pres, "n2", rl) == (False, "holder binding failed")
    thief = DidKey()
    assert verify(present(vc, secrets, thief, ["role"], "n1"), "n1", rl)[1] == "holder binding failed"


def test_issuer_signature_and_expiry_and_revocation(setup):
    _, agent, vc, secrets, rl = setup
    pres = present(vc, secrets, agent, ["role"], "n1")
    assert verify(pres, "n1", rl, now=vc["expirationDate"] + 1) == (False, "credential expired")
    bad = present({**vc, "issuer": DidKey().did}, secrets, agent, ["role"], "n1")
    assert verify(bad, "n1", rl) == (False, "issuer signature invalid")
    rl.revoke(3)
    assert verify(pres, "n1", rl) == (False, "credential revoked")
