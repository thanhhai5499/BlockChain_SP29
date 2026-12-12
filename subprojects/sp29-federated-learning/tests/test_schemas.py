"""The frozen interfaces: every schema is valid JSON Schema and the examples conform."""
import copy
import json

import pytest
from jsonschema import Draft202012Validator, ValidationError

from fedlearn import schemas

EXAMPLES = schemas.SCHEMA_DIR / "examples"


@pytest.mark.parametrize("name", schemas.NAMES)
def test_schema_is_valid_draft_2020_12(name):
    Draft202012Validator.check_schema(schemas.load(name))


@pytest.mark.parametrize("name", schemas.NAMES)
def test_example_conforms(name):
    schemas.validate(name, json.loads((EXAMPLES / f"{name}.json").read_text(encoding="utf-8")))


def _example(name):
    return copy.deepcopy(json.loads((EXAMPLES / f"{name}.json").read_text(encoding="utf-8")))


@pytest.mark.parametrize("name, path, bad", [
    ("alert", ["severity"], 6),
    ("alert", ["evidence_hash"], "0x1234"),
    ("fl_round_config", ["method"], "trimmed_mean"),
    ("fl_round_config", ["model", "encoding"], "float64"),
    ("model_update_commitment", ["worker_address"], "not-an-address"),
    ("model_update_commitment", ["num_samples"], 0),
    ("aggregation_result", ["accepted"], []),
    ("labelled_flow", ["features"], {"Flow Duration": "long"}),
])
def test_bad_documents_are_rejected(name, path, bad):
    doc = _example(name)
    target = doc
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = bad
    with pytest.raises(ValidationError):
        schemas.validate(name, doc)


def test_unknown_fields_are_rejected_in_sp29_owned_schemas():
    for name in ("fl_round_config", "model_update_commitment", "aggregation_result", "labelled_flow"):
        doc = _example(name)
        doc["surprise"] = 1
        with pytest.raises(ValidationError):
            schemas.validate(name, doc)


def test_result_hash_is_canonical():
    doc = _example("aggregation_result")
    reordered = dict(reversed(list(doc.items())))
    assert schemas.result_hash(doc) == schemas.result_hash(reordered)
    doc["bytes_uploaded"] += 1
    assert schemas.result_hash(doc) != schemas.result_hash(reordered)
