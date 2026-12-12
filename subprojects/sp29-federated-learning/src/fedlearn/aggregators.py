"""Aggregation rules for model deltas.

Every rule takes the deltas of n workers (an (n, d) array) and returns an Aggregate:
the aggregated vector plus the indices of the workers whose delta was used. The
indices go into the AggregationResult document (schemas/aggregation_result.schema.json),
so a Krum rejection is visible and auditable.

  mean              FedAvg (McMahan et al. 2017): sample-weighted average. Not robust:
                    one Byzantine worker can move it anywhere (Blanchard et al. 2017).
  coordinate_median per-coordinate median (Yin et al. 2018); tolerates < n/2 Byzantine.
  krum              Blanchard et al. 2017; requires n > 2f + 2.
  multi_krum        average of the m best-scored deltas under the Krum score.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

import numpy as np

METHODS = {"mean": 1, "median": 2, "krum": 3, "multi_krum": 4}   # == IFLCoordinator.Method


@dataclass(frozen=True)
class Aggregate:
    vector: np.ndarray
    accepted: tuple[int, ...]          # indices into the input list


def _stack(updates: Sequence[np.ndarray]) -> np.ndarray:
    if len(updates) == 0:
        raise ValueError("no updates to aggregate")
    U = np.asarray([np.asarray(u, dtype=np.float64).ravel() for u in updates])
    if not np.all(np.isfinite(U)):
        raise ValueError("non-finite value in an update")
    return U


def mean(updates: Sequence[np.ndarray], weights: Sequence[float] | None = None) -> Aggregate:
    U = _stack(updates)
    w = np.ones(len(U)) if weights is None else np.asarray(weights, dtype=np.float64)
    if w.shape != (len(U),) or np.any(w <= 0):
        raise ValueError("weights must be positive, one per update")
    return Aggregate(w @ U / w.sum(), tuple(range(len(U))))


def coordinate_median(updates: Sequence[np.ndarray]) -> Aggregate:
    U = _stack(updates)
    return Aggregate(np.median(U, axis=0), tuple(range(len(U))))


def krum_scores(U: np.ndarray, f: int) -> np.ndarray:
    n = len(U)
    if f < 0 or n <= 2 * f + 2:
        raise ValueError(f"Krum needs n > 2f + 2 (n={n}, f={f})")
    sq = np.sum(U * U, axis=1)
    D = np.maximum(sq[:, None] + sq[None, :] - 2 * U @ U.T, 0.0)   # pairwise squared distances
    k = n - f - 2
    return np.array([np.sort(np.delete(D[i], i))[:k].sum() for i in range(n)])


def krum(updates: Sequence[np.ndarray], f: int) -> Aggregate:
    U = _stack(updates)
    i = int(np.argmin(krum_scores(U, f)))      # ties -> lowest index (deterministic)
    return Aggregate(U[i].copy(), (i,))


def multi_krum(updates: Sequence[np.ndarray], f: int, m: int | None = None) -> Aggregate:
    U = _stack(updates)
    m = len(U) - f if m is None else m
    if not 1 <= m <= len(U):
        raise ValueError("m must be in [1, n]")
    best = np.argsort(krum_scores(U, f), kind="stable")[:m]
    idx = tuple(sorted(int(i) for i in best))
    return Aggregate(U[list(idx)].mean(axis=0), idx)


def aggregate(method: str, updates: Sequence[np.ndarray], *, weights: Sequence[float] | None = None,
              f: int = 1, m: int | None = None) -> Aggregate:
    """Dispatch by the method name used in FLRoundConfig."""
    if method == "mean":
        return mean(updates, weights)
    if method == "median":
        return coordinate_median(updates)
    if method == "krum":
        return krum(updates, f)
    if method == "multi_krum":
        return multi_krum(updates, f, m)
    raise ValueError(f"unknown aggregation method: {method}")
