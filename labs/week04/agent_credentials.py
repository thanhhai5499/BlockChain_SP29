"""agent_credentials.py -- Week 4 lab: DIDs, verifiable credentials and
selective disclosure for AI agents.

  * did:key identifiers for Ed25519 keys (issuer = organisation, holder = agent)
  * a W3C-style verifiable credential whose claims are committed in a
    salted Merkle tree, so the agent can reveal only the claims it needs
  * holder binding (challenge-response), expiry and a revocation bit list

    pip install cryptography
    python agent_credentials.py
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,
                                                               Ed25519PublicKey)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
ED25519_MULTICODEC = b"\xed\x01"


def b58encode(data: bytes) -> str:
    n, out = int.from_bytes(data, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def b58decode(text: str) -> bytes:
    n = 0
    for ch in text:
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\0" * (len(text) - len(text.lstrip("1"))) + raw


def h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


# [didBegin]
class DidKey:
    """An Ed25519 key pair identified by a self-certifying did:key."""

    def __init__(self) -> None:
        self._sk = Ed25519PrivateKey.generate()
        raw = self._sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.did = "did:key:z" + b58encode(ED25519_MULTICODEC + raw)

    def sign(self, msg: bytes) -> str:
        return self._sk.sign(msg).hex()


def resolve(did: str) -> Ed25519PublicKey:
    """did:key needs no registry: the public key is inside the identifier."""
    assert did.startswith("did:key:z"), "only did:key is supported"
    data = b58decode(did[len("did:key:z"):])
    assert data[:2] == ED25519_MULTICODEC, "not an Ed25519 did:key"
    return Ed25519PublicKey.from_public_bytes(data[2:])


def verify_sig(did: str, msg: bytes, sig_hex: str) -> bool:
    try:
        resolve(did).verify(bytes.fromhex(sig_hex), msg)
        return True
    except (InvalidSignature, ValueError):
        return False
# [didEnd]


# [merkleBegin]
def leaf(name: str, value, salt: str) -> str:
    return h(canonical({"name": name, "value": value, "salt": salt}))


def merkle_levels(leaves: list[str]) -> list[list[str]]:
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        lvl = levels[-1] + ([levels[-1][-1]] if len(levels[-1]) % 2 else [])
        levels.append([h((lvl[i] + lvl[i + 1]).encode()) for i in range(0, len(lvl), 2)])
    return levels


def proof_for(levels: list[list[str]], index: int) -> list[str]:
    path = []
    for lvl in levels[:-1]:
        lvl = lvl + ([lvl[-1]] if len(lvl) % 2 else [])
        path.append(lvl[index ^ 1])
        index //= 2
    return path


def root_from(leaf_hash: str, index: int, path: list[str]) -> str:
    for sib in path:
        leaf_hash = h((sib + leaf_hash).encode()) if index % 2 else h((leaf_hash + sib).encode())
        index //= 2
    return leaf_hash
# [merkleEnd]


@dataclass
class RevocationList:
    """A status list: bit i set <=> credential with statusIndex i is revoked.
    In AgentChain-Sec this list lives in a smart contract (SP07)."""
    bits: bytearray = field(default_factory=lambda: bytearray(16))

    def revoke(self, i: int) -> None:
        self.bits[i // 8] |= 1 << (i % 8)

    def is_revoked(self, i: int) -> bool:
        return bool(self.bits[i // 8] >> (i % 8) & 1)


# [issueBegin]
def issue(issuer: DidKey, holder_did: str, claims: dict, status_index: int,
          valid_for: int = 30 * 24 * 3600) -> tuple[dict, dict]:
    """Return (credential, secrets). The credential carries only a Merkle
    root of salted claims; the holder keeps claims + salts privately."""
    names = sorted(claims)
    salts = {n: os.urandom(16).hex() for n in names}
    levels = merkle_levels([leaf(n, claims[n], salts[n]) for n in names])
    now = int(time.time())
    vc = {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["VerifiableCredential", "AgentCapabilityCredential"],
        "issuer": issuer.did,
        "issuanceDate": now,
        "expirationDate": now + valid_for,
        "credentialSubject": {"id": holder_did, "claimsRoot": levels[-1][0],
                              "claimNames": names},
        "credentialStatus": {"type": "StatusList", "statusIndex": status_index},
    }
    vc["proof"] = {"type": "Ed25519Signature", "verificationMethod": issuer.did,
                   "signature": issuer.sign(canonical(vc))}
    return vc, {"claims": claims, "salts": salts, "levels": levels}
# [issueEnd]


# [presentBegin]
def present(vc: dict, secrets: dict, holder: DidKey, reveal: list[str], challenge: str) -> dict:
    names = vc["credentialSubject"]["claimNames"]
    disclosed = [{"name": n, "value": secrets["claims"][n], "salt": secrets["salts"][n],
                  "index": names.index(n), "proof": proof_for(secrets["levels"], names.index(n))}
                 for n in reveal]
    body = {"credential": vc, "disclosed": disclosed, "challenge": challenge}
    return {**body, "holderSignature": holder.sign(canonical(body))}


def verify(pres: dict, challenge: str, revocations: RevocationList,
           now: int | None = None) -> tuple[bool, str]:
    vc = dict(pres["credential"])
    proof = vc.pop("proof")
    if not verify_sig(vc["issuer"], canonical(vc), proof["signature"]):
        return False, "issuer signature invalid"
    if (now or int(time.time())) > vc["expirationDate"]:
        return False, "credential expired"
    if revocations.is_revoked(vc["credentialStatus"]["statusIndex"]):
        return False, "credential revoked"
    body = {k: pres[k] for k in ("credential", "disclosed", "challenge")}
    if pres["challenge"] != challenge or not verify_sig(
            vc["credentialSubject"]["id"], canonical(body), pres["holderSignature"]):
        return False, "holder binding failed"
    root = vc["credentialSubject"]["claimsRoot"]
    for d in pres["disclosed"]:
        if root_from(leaf(d["name"], d["value"], d["salt"]), d["index"], d["proof"]) != root:
            return False, f"claim '{d['name']}' not in credential"
    return True, "ok: " + ", ".join(f"{d['name']}={d['value']}" for d in pres["disclosed"])
# [presentEnd]


# [demoBegin]
def main() -> None:
    org, agent = DidKey(), DidKey()                 # issuer and holder
    revoked = RevocationList()
    claims = {"organisation": "Hospital-A", "role": "Analyst",
              "model": "open-weights-8B", "modelHash": h(b"weights-v1.3")[:16],
              "clearance": "patient-network", "maxSeverityAction": 3}
    vc, secrets = issue(org, agent.did, claims, status_index=7)
    print("agent DID:", agent.did[:32] + "...")

    nonce = os.urandom(8).hex()                     # verifier's challenge
    pres = present(vc, secrets, agent, ["role", "organisation"], nonce)
    print("verify, 2 of 6 claims revealed:", verify(pres, nonce, revoked))

    forged = {**secrets, "claims": {**claims, "role": "Validator"}}
    pres_bad = present(vc, forged, agent, ["role"], nonce)   # agent lies, re-signs
    print("escalation attempt:", verify(pres_bad, nonce, revoked))

    pres = present(vc, secrets, agent, ["role"], nonce)
    print("replayed to another verifier:", verify(pres, "other-nonce", revoked))

    revoked.revoke(7)                               # organisation revokes the agent
    print("after revocation:", verify(pres, nonce, revoked))
# [demoEnd]


if __name__ == "__main__":
    main()
