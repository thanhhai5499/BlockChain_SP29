"""Unit tests for minichain.py -- run with:  python -m pytest -q"""
import pytest

from minichain import (Chain, Transaction, Wallet, merkle_proof, merkle_root,
                       sha256, verify_proof)


@pytest.fixture
def funded_chain():
    alice, bob = Wallet(), Wallet()
    chain = Chain()
    chain.mine([], miner=alice.address)
    return chain, alice, bob


def test_merkle_proofs_verify_for_every_leaf():
    for n in range(1, 10):
        leaves = [sha256(str(i).encode()) for i in range(n)]
        root = merkle_root(leaves)
        for i in range(n):
            assert verify_proof(leaves[i], merkle_proof(leaves, i), root)


def test_merkle_proof_rejects_foreign_leaf():
    leaves = [sha256(str(i).encode()) for i in range(5)]
    assert not verify_proof(sha256(b"x"), merkle_proof(leaves, 2), merkle_root(leaves))


def test_valid_transfer(funded_chain):
    chain, alice, bob = funded_chain
    tx = Transaction(alice.address, bob.address, 20, nonce=0)
    tx.sign(alice)
    chain.mine([tx], miner=bob.address)
    assert chain.validate() == (True, "chain is valid")
    assert chain.balances()[bob.address] == 70


def test_tampering_is_detected(funded_chain):
    chain, alice, bob = funded_chain
    tx = Transaction(alice.address, bob.address, 20, nonce=0)
    tx.sign(alice)
    chain.mine([tx], miner=bob.address)
    chain.blocks[2].txs[1].amount = 2000
    ok, reason = chain.validate()
    assert not ok and "Merkle" in reason


def test_forged_signature_is_rejected(funded_chain):
    chain, alice, bob = funded_chain
    tx = Transaction(alice.address, bob.address, 20, nonce=0)
    tx.sign(bob)                        # bob signs for alice's account
    chain.mine([tx], miner=bob.address)
    assert chain.validate() == (False, "block 2: bad signature")


def test_replay_is_rejected(funded_chain):
    chain, alice, bob = funded_chain
    tx = Transaction(alice.address, bob.address, 10, nonce=0)
    tx.sign(alice)
    chain.mine([tx], miner=bob.address)
    chain.mine([tx], miner=bob.address)  # same signed tx again
    assert chain.validate() == (False, "block 3: replayed/out-of-order nonce")


def test_overspend_is_rejected(funded_chain):
    chain, alice, bob = funded_chain
    tx = Transaction(alice.address, bob.address, 51, nonce=0)
    tx.sign(alice)
    chain.mine([tx], miner=bob.address)
    assert chain.validate() == (False, "block 2: insufficient funds")
