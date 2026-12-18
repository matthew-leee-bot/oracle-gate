"""Strict loader and canonical hashing tests."""

from __future__ import annotations

import pytest

from oracle_gate.yaml_io import (
    DuplicateKeyError,
    StrictLoadError,
    canonical_json,
    canonical_sha256,
    load_json_text,
    load_yaml_text,
    sha256_bytes,
    sha256_raw,
)


def test_yaml_duplicate_keys_are_rejected_at_any_depth():
    with pytest.raises(DuplicateKeyError):
        load_yaml_text("a: 1\na: 2\n")
    with pytest.raises(DuplicateKeyError):
        load_yaml_text("a:\n  b: 1\n  b: 2\n")


def test_json_duplicate_keys_and_non_finite_numbers_are_rejected():
    with pytest.raises(DuplicateKeyError):
        load_json_text('{"a": 1, "a": 2}')
    with pytest.raises(StrictLoadError):
        load_json_text('{"a": NaN}')


def test_yaml_invalid_document_raises_strict_error():
    with pytest.raises(StrictLoadError):
        load_yaml_text("a: [1, 2\n")


def test_canonical_json_is_order_independent_and_deterministic():
    assert canonical_json({"b": 1, "a": [2, 3]}) == canonical_json(
        {"a": [2, 3], "b": 1}
    )
    assert canonical_json({"a": 1}) == '{"a":1}'
    assert canonical_sha256({"a": 1}) == canonical_sha256({"a": 1})
    assert canonical_sha256({"a": 1}) != canonical_sha256({"a": 2})


def test_raw_byte_hash_helpers_agree():
    payload = b"contract: 1.0\n"
    assert sha256_bytes(payload) == sha256_raw(payload)
    assert len(sha256_bytes(payload)) == 64
