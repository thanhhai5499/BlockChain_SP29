"""The shared detection model: binary logistic regression (benign = 0, attack = 1).

Chosen for M1 because it is small (d = n_features + 1 parameters, so the communication
cost is easy to state), deterministic, and needs only numpy. Parameters are one flat
float vector [w_1..w_n, b]; a worker's delta is (local params - global params).
"""
from __future__ import annotations

import numpy as np


def init_params(n_features: int) -> np.ndarray:
    return np.zeros(n_features + 1)


def predict_proba(params: np.ndarray, X: np.ndarray) -> np.ndarray:
    z = X @ params[:-1] + params[-1]
    return 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))


def loss(params: np.ndarray, X: np.ndarray, y: np.ndarray, l2: float = 1e-4) -> float:
    p = np.clip(predict_proba(params, X), 1e-12, 1 - 1e-12)
    return float(-np.mean(y * np.log(p) + (1 - y) * np.log(1 - p)) + l2 * params[:-1] @ params[:-1])


def gradient(params: np.ndarray, X: np.ndarray, y: np.ndarray, l2: float = 1e-4) -> np.ndarray:
    err = predict_proba(params, X) - y
    g = np.empty_like(params)
    g[:-1] = X.T @ err / len(y) + 2 * l2 * params[:-1]
    g[-1] = err.mean()
    return g


def local_train(params: np.ndarray, X: np.ndarray, y: np.ndarray, *, epochs: int = 1, lr: float = 0.1,
                batch_size: int = 64, seed: int = 0) -> np.ndarray:
    """E epochs of mini-batch SGD from the global params (FedAvg's ClientUpdate)."""
    rng = np.random.default_rng(seed)
    w = params.astype(np.float64).copy()
    for _ in range(epochs):
        order = rng.permutation(len(y))
        for s in range(0, len(y), batch_size):
            b = order[s:s + batch_size]
            w -= lr * gradient(w, X[b], y[b])
    return w
