"""Canonical hashing of model parameters/deltas and the on-chain commitment.

Canonical encoding (frozen at M1): the flat parameter vector as float32,
little-endian, C order, no header. Hash = keccak256 of those bytes.
commitment = keccak256(abi.encodePacked(uint64 round, bytes32 deltaHash, address worker)),
exactly what FLCoordinator.verifyUpdate recomputes. Binding the worker's address stops
another worker from re-submitting a copied commitment as its own.
"""
from __future__ import annotations

import numpy as np
from eth_utils import keccak, to_canonical_address


def to_bytes(vector: np.ndarray) -> bytes:
    return np.ascontiguousarray(np.asarray(vector).ravel(), dtype="<f4").tobytes()


def delta_hash(delta: np.ndarray) -> bytes:
    return keccak(to_bytes(delta))


model_hash = delta_hash          # same encoding for full models


def commitment(round_id: int, d_hash: bytes, worker: str) -> bytes:
    if not 0 <= round_id < 2 ** 64 or len(d_hash) != 32:
        raise ValueError("round must fit uint64 and hash must be 32 bytes")
    return keccak(round_id.to_bytes(8, "big") + d_hash + to_canonical_address(worker))
