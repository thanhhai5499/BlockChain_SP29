import numpy as np
import pytest
from eth_utils import keccak
from web3 import Web3

from fedlearn import commitment, delta_hash, to_bytes
from fedlearn.model import init_params, local_train, loss


def test_encoding_is_float32_little_endian():
    assert to_bytes(np.array([1.0, -2.0])) == np.array([1.0, -2.0], dtype="<f4").tobytes()
    assert len(to_bytes(np.zeros(9))) == 36


def test_delta_hash_is_keccak_of_encoding():
    v = np.arange(5, dtype=np.float64)
    assert delta_hash(v) == keccak(to_bytes(v))
    assert delta_hash(v) != delta_hash(v + 1e-3)


def test_commitment_matches_solidity_encode_packed():
    addr, h = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", delta_hash(np.ones(3))
    assert commitment(7, h, addr) == Web3.solidity_keccak(["uint64", "bytes32", "address"], [7, h, addr])


def test_commitment_binds_the_worker():
    h = delta_hash(np.ones(3))
    assert commitment(1, h, "0x" + "11" * 20) != commitment(1, h, "0x" + "22" * 20)
    with pytest.raises(ValueError):
        commitment(1, b"short", "0x" + "11" * 20)


def test_local_training_reduces_loss():
    rng = np.random.default_rng(0)
    X = rng.normal(size=(400, 4))
    y = (X @ np.array([2.0, -1.0, 0.5, 0.0]) > 0).astype(float)
    p0 = init_params(4)
    p1 = local_train(p0, X, y, epochs=5, lr=0.5, batch_size=32, seed=1)
    assert loss(p1, X, y) < 0.5 * loss(p0, X, y)
    assert np.array_equal(p1, local_train(p0, X, y, epochs=5, lr=0.5, batch_size=32, seed=1))   # reproducible
