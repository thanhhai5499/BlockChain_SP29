"""fedlearn -- SP29 federated learning across organisations (FedAvg + Byzantine-robust aggregation).

Model deltas stay off-chain; their hashes are committed on-chain via FLCoordinator
(see docs/design.md). M1 skeleton: aggregators, commitments, model and schema
helpers are real; the CIC-IDS2017 loader and the round driver arrive in W2.
"""
from .aggregators import METHODS, Aggregate, aggregate, coordinate_median, krum, mean, multi_krum
from .commitments import commitment, delta_hash, model_hash, to_bytes

__all__ = ["METHODS", "Aggregate", "aggregate", "coordinate_median", "krum", "mean", "multi_krum",
           "commitment", "delta_hash", "model_hash", "to_bytes"]
