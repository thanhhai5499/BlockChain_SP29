"""Load and validate documents against the frozen SP29 JSON Schemas (schemas/)."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from eth_utils import keccak
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas"     # <sp29>/src/fedlearn -> <sp29>/schemas
NAMES = ("fl_round_config", "model_update_commitment", "aggregation_result", "alert", "labelled_flow")


@lru_cache(maxsize=None)
def load(name: str) -> dict:
    return json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _registry() -> Registry:
    docs = [load(p.name.removesuffix(".schema.json")) for p in SCHEMA_DIR.glob("*.schema.json")]
    return Registry().with_resources((d["$id"], Resource.from_contents(d)) for d in docs)


def validator(name: str) -> Draft202012Validator:
    return Draft202012Validator(load(name), registry=_registry(), format_checker=FormatChecker())


def validate(name: str, document: dict) -> None:
    """Raise jsonschema.ValidationError if `document` does not match schema `name`."""
    validator(name).validate(document)


def canonical_json(document: dict) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def result_hash(aggregation_result: dict) -> bytes:
    """The bytes32 passed to FLCoordinator.finalizeRound for an AggregationResult."""
    return keccak(canonical_json(aggregation_result))
