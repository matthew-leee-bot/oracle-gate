"""Tests for engine.lock validation and `oracle-gate init --engine-lock` (SPEC.md §7.1(2))."""

from __future__ import annotations

import pathlib

import pytest
from click.testing import CliRunner

from oracle_gate.cli import cli
from oracle_gate.engine_lock import (
    ZERO_SHA,
    EngineLockError,
    is_valid_pinned_sha,
    load_engine_lock,
    validate_engine_lock,
)
from oracle_gate.results import codes
from oracle_gate.yaml_io import dump_json, dump_yaml

VALID_SHA = "1234567890abcdef1234567890abcdef12345678"
OTHER_SHA = "abcdef1234567890abcdef1234567890abcdef12"
VALID_DIGEST = "sha256:" + ("a" * 64)

runner = CliRunner()


def _valid_lock(**overrides) -> dict:
    data = {
        "schema_version": 1,
        "engine_repo": "owner/oracle-gate",
        "status": "promoted",
        "pinned_sha": VALID_SHA,
        "pinned_image_digest": VALID_DIGEST,
        "promoted_by": "owner",
    }
    data.update(overrides)
    return data


def test_is_valid_pinned_sha_rejects_zero_and_malformed():
    assert is_valid_pinned_sha(VALID_SHA)
    assert is_valid_pinned_sha(VALID_SHA.upper())
    assert not is_valid_pinned_sha(ZERO_SHA)
    assert not is_valid_pinned_sha(None)
    assert not is_valid_pinned_sha("")
    assert not is_valid_pinned_sha("1234")
    assert not is_valid_pinned_sha("z" * 40)


def test_validate_engine_lock_valid_promoted_with_and_without_digest():
    res = validate_engine_lock(_valid_lock())
    assert res["passed"], res["violations"]
    assert res["pinned_sha"] == VALID_SHA
    assert res["engine_repo"] == "owner/oracle-gate"
    assert res["pinned_image_digest"] == VALID_DIGEST
    assert res["promoted_by"] == "owner"

    minimal = _valid_lock()
    del minimal["pinned_image_digest"]
    res_min = validate_engine_lock(minimal)
    assert res_min["passed"], res_min["violations"]
    assert res_min["pinned_image_digest"] is None

    null_digest = _valid_lock(pinned_image_digest=None)
    assert validate_engine_lock(null_digest)["passed"]


@pytest.mark.parametrize(
    ("overrides", "expected_code"),
    [
        ({"status": "unpromoted"}, "ENGINE_LOCK_NOT_PROMOTED"),
        ({"status": "bootstrap"}, "ENGINE_LOCK_NOT_PROMOTED"),
        ({"status": "pending"}, "ENGINE_LOCK_NOT_PROMOTED"),
        ({"status": "revoked"}, "ENGINE_LOCK_NOT_PROMOTED"),
        ({"pinned_sha": None}, "ENGINE_LOCK_INVALID_SHA"),
        ({"pinned_sha": ZERO_SHA}, "ENGINE_LOCK_INVALID_SHA"),
        ({"pinned_sha": "short"}, "ENGINE_LOCK_INVALID_SHA"),
        ({"promoted_by": None}, "ENGINE_LOCK_MISSING_PROMOTER"),
        ({"promoted_by": ""}, "ENGINE_LOCK_MISSING_PROMOTER"),
        ({"pinned_image_digest": "sha256:nothex"}, "ENGINE_LOCK_INVALID_DIGEST"),
        ({"pinned_image_digest": "sha256:" + ("0" * 64)}, "ENGINE_LOCK_INVALID_DIGEST"),
        ({"schema_version": 2}, "ENGINE_LOCK_SCHEMA_INVALID"),
        ({"schema_version": True}, "ENGINE_LOCK_SCHEMA_INVALID"),
        ({"engine_repo": "not-a-slug"}, "ENGINE_LOCK_SCHEMA_INVALID"),
        ({"unexpected_field": 1}, "ENGINE_LOCK_SCHEMA_INVALID"),
    ],
)
def test_validate_engine_lock_fails_closed(overrides: dict, expected_code: str):
    res = validate_engine_lock(_valid_lock(**overrides))
    assert not res["passed"]
    assert expected_code in codes(res)


def test_load_engine_lock_yaml_json_and_missing_file(tmp_path: pathlib.Path):
    yaml_lock = tmp_path / "engine.lock"
    yaml_lock.write_text(dump_yaml(_valid_lock()), encoding="utf-8")
    loaded = load_engine_lock(yaml_lock)
    assert loaded["pinned_sha"] == VALID_SHA
    assert loaded["engine_repo"] == "owner/oracle-gate"

    json_lock = tmp_path / "engine.lock.json"
    json_lock.write_text(dump_json(_valid_lock()), encoding="utf-8")
    assert load_engine_lock(json_lock)["pinned_sha"] == VALID_SHA

    with pytest.raises(EngineLockError) as missing_exc:
        load_engine_lock(tmp_path / "does-not-exist.lock")
    assert missing_exc.value.code == "ENGINE_LOCK_NOT_FOUND"

    unpromoted = tmp_path / "unpromoted.lock"
    unpromoted.write_text(
        dump_yaml(_valid_lock(status="unpromoted", pinned_sha=None, promoted_by=None)),
        encoding="utf-8",
    )
    with pytest.raises(EngineLockError) as unp_exc:
        load_engine_lock(unpromoted)
    assert unp_exc.value.code == "ENGINE_LOCK_NOT_PROMOTED"


def test_cli_init_with_engine_lock_stamps_ci_and_rejects_zero_or_missing_sha(
    tmp_path: pathlib.Path, monkeypatch
):
    monkeypatch.delenv("ORACLE_GATE_ENGINE_SHA", raising=False)

    # 1. init with NO --engine-sha and NO --engine-lock fails closed (never writes all-zeros)
    empty_target = tmp_path / "no-pin"
    empty_target.mkdir()
    res_missing = runner.invoke(cli, ["init", "--path", str(empty_target)])
    assert res_missing.exit_code != 0
    assert not (empty_target / ".github" / "workflows" / "ci.yml").exists()

    # 2. init with all-zeros --engine-sha fails closed
    zero_target = tmp_path / "zero-pin"
    zero_target.mkdir()
    res_zero = runner.invoke(
        cli, ["init", "--path", str(zero_target), "--engine-sha", ZERO_SHA]
    )
    assert res_zero.exit_code != 0
    assert not (zero_target / ".github" / "workflows" / "ci.yml").exists()

    # 3. init with valid --engine-lock stamps pinned_sha & engine_repo into ci.yml
    lock_file = tmp_path / "engine.lock"
    lock_file.write_text(dump_yaml(_valid_lock()), encoding="utf-8")
    lock_target = tmp_path / "lock-init"
    lock_target.mkdir()
    res_lock = runner.invoke(
        cli, ["init", "--path", str(lock_target), "--engine-lock", str(lock_file)]
    )
    assert res_lock.exit_code == 0, res_lock.output
    ci_text = (lock_target / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert f"owner/oracle-gate@{VALID_SHA}" in ci_text
    assert "secrets." not in ci_text

    # 4. init rejects mismatched --engine-sha vs --engine-lock
    mismatch_target = tmp_path / "mismatch"
    mismatch_target.mkdir()
    res_mismatch = runner.invoke(
        cli,
        [
            "init",
            "--path",
            str(mismatch_target),
            "--engine-lock",
            str(lock_file),
            "--engine-sha",
            OTHER_SHA,
        ],
    )
    assert res_mismatch.exit_code != 0
    assert not (mismatch_target / ".github" / "workflows" / "ci.yml").exists()

    # 5. init rejects unpromoted engine.lock
    bad_lock = tmp_path / "bad.lock"
    bad_lock.write_text(
        dump_yaml(_valid_lock(status="unpromoted", pinned_sha=None, promoted_by=None)),
        encoding="utf-8",
    )
    bad_target = tmp_path / "bad-lock-init"
    bad_target.mkdir()
    res_bad_lock = runner.invoke(
        cli, ["init", "--path", str(bad_target), "--engine-lock", str(bad_lock)]
    )
    assert res_bad_lock.exit_code != 0
    assert not (bad_target / ".github" / "workflows" / "ci.yml").exists()
