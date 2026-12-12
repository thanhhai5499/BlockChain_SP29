"""minichain.py -- Week 1 lab: a minimal, educational blockchain.

Features: SHA-256 hashing, Merkle trees with inclusion proofs, ECDSA
(secp256k1) signed transactions, an account-based state, proof-of-work
mining and full-chain validation with a tamper test.

    pip install cryptography
    python minichain.py

The "# [xxxBegin]" / "# [xxxEnd]" markers let the slides quote this file.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

BLOCK_REWARD = 50
DIFFICULTY = 4  # number of leading hex zeros required in a block hash


# [hashBegin]
def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj) -> bytes:
    """Deterministic encoding: same object -> same bytes -> same hash."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
# [hashEnd]


# [merkleBegin]
def merkle_root(leaves: list[str]) -> str:
    if not leaves:
        return sha256(b"")
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2 == 1:            # odd level: duplicate the last node
            level.append(level[-1])
        level = [sha256((level[i] + level[i + 1]).encode())
                 for i in range(0, len(level), 2)]
    return level[0]
# [merkleEnd]


# [proofBegin]
def merkle_proof(leaves: list[str], index: int) -> list[tuple[str, str]]:
    """Return the sibling path [(hash, 'L'|'R'), ...] from leaf to root."""
    proof, level = [], list(leaves)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        sib = index ^ 1                        # sibling index in this level
        proof.append((level[sib], "L" if sib < index else "R"))
        level = [sha256((level[i] + level[i + 1]).encode())
                 for i in range(0, len(level), 2)]
        index //= 2
    return proof


def verify_proof(leaf: str, proof: list[tuple[str, str]], root: str) -> bool:
    h = leaf
    for sibling, side in proof:
        h = sha256((sibling + h).encode()) if side == "L" else sha256((h + sibling).encode())
    return h == root
# [proofEnd]


# [walletBegin]
class Wallet:
    """A key pair; the address is a hash of the public key."""

    def __init__(self) -> None:
        self._sk = ec.generate_private_key(ec.SECP256K1())
        self.public_pem = self._sk.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        self.address = address_of(self.public_pem)

    def sign(self, payload: bytes) -> str:
        return self._sk.sign(payload, ec.ECDSA(hashes.SHA256())).hex()


def address_of(public_pem: str) -> str:
    return sha256(public_pem.encode())[:40]


def verify_signature(public_pem: str, payload: bytes, sig_hex: str) -> bool:
    pk = serialization.load_pem_public_key(public_pem.encode())
    try:
        pk.verify(bytes.fromhex(sig_hex), payload, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False
# [walletEnd]


# [txBegin]
@dataclass
class Transaction:
    sender: str            # address, or "COINBASE" for the block reward
    recipient: str
    amount: int
    nonce: int             # per-sender counter -> prevents replay
    public_key: str = ""
    signature: str = ""

    def body(self) -> bytes:
        return canonical({"from": self.sender, "to": self.recipient,
                          "amount": self.amount, "nonce": self.nonce})

    def txid(self) -> str:
        return sha256(self.body() + self.signature.encode())

    def sign(self, wallet: Wallet) -> None:
        self.public_key = wallet.public_pem
        self.signature = wallet.sign(self.body())

    def has_valid_signature(self) -> bool:
        return (address_of(self.public_key) == self.sender
                and verify_signature(self.public_key, self.body(), self.signature))
# [txEnd]


# [blockBegin]
@dataclass
class Block:
    height: int
    prev_hash: str
    timestamp: float
    txs: list[Transaction] = field(default_factory=list)
    merkle: str = ""
    nonce: int = 0

    def header(self) -> bytes:              # only the header is hashed
        return canonical({"height": self.height, "prev": self.prev_hash,
                          "time": self.timestamp, "merkle": self.merkle,
                          "nonce": self.nonce})

    def hash(self) -> str:
        return sha256(self.header())
# [blockEnd]


class Chain:
    def __init__(self) -> None:
        genesis = Block(0, "0" * 64, 0.0, [], merkle_root([]))
        self.blocks: list[Block] = [genesis]

    # [mineBegin]
    def mine(self, txs: list[Transaction], miner: str) -> Block:
        coinbase = Transaction("COINBASE", miner, BLOCK_REWARD, len(self.blocks))
        txs = [coinbase] + txs
        block = Block(len(self.blocks), self.blocks[-1].hash(), time.time(), txs)
        block.merkle = merkle_root([t.txid() for t in txs])
        while not block.hash().startswith("0" * DIFFICULTY):   # proof of work
            block.nonce += 1
        self.blocks.append(block)
        return block
    # [mineEnd]

    # [validateBegin]
    def validate(self) -> tuple[bool, str]:
        balances: dict[str, int] = {}
        nonces: dict[str, int] = {}
        for i in range(1, len(self.blocks)):
            b, prev = self.blocks[i], self.blocks[i - 1]
            if b.prev_hash != prev.hash():
                return False, f"block {i}: broken hash link"
            if not b.hash().startswith("0" * DIFFICULTY):
                return False, f"block {i}: invalid proof of work"
            if b.merkle != merkle_root([t.txid() for t in b.txs]):
                return False, f"block {i}: Merkle root mismatch"
            for k, t in enumerate(b.txs):
                if t.sender == "COINBASE":
                    if k != 0 or t.amount != BLOCK_REWARD:
                        return False, f"block {i}: invalid coinbase"
                else:
                    if not t.has_valid_signature():
                        return False, f"block {i}: bad signature"
                    if t.nonce != nonces.get(t.sender, 0):
                        return False, f"block {i}: replayed/out-of-order nonce"
                    if balances.get(t.sender, 0) < t.amount:
                        return False, f"block {i}: insufficient funds"
                    nonces[t.sender] = t.nonce + 1
                    balances[t.sender] -= t.amount
                balances[t.recipient] = balances.get(t.recipient, 0) + t.amount
        return True, "chain is valid"
    # [validateEnd]

    def balances(self) -> dict[str, int]:
        bal: dict[str, int] = {}
        for b in self.blocks[1:]:
            for t in b.txs:
                if t.sender != "COINBASE":
                    bal[t.sender] = bal.get(t.sender, 0) - t.amount
                bal[t.recipient] = bal.get(t.recipient, 0) + t.amount
        return bal


# [demoBegin]
def main() -> None:
    alice, bob = Wallet(), Wallet()
    chain = Chain()
    chain.mine([], miner=alice.address)                    # alice earns 50
    tx = Transaction(alice.address, bob.address, 20, nonce=0)
    tx.sign(alice)
    blk = chain.mine([tx], miner=bob.address)
    print("blocks:", [b.hash()[:12] for b in chain.blocks])
    print("validate():", chain.validate())

    ids = [t.txid() for t in blk.txs]                      # SPV-style check
    proof = merkle_proof(ids, 1)
    print("tx included (Merkle proof):", verify_proof(ids[1], proof, blk.merkle))

    chain.blocks[2].txs[1].amount = 2000                   # tamper test
    print("after tampering:", chain.validate())
# [demoEnd]


if __name__ == "__main__":
    main()
