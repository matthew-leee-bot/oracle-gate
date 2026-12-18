"""End-to-end integration tests for the three Phase 1 toy targets."""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys

import pytest
from click.testing import CliRunner

from oracle_gate.capabilities import check_unsupported_capabilities
from oracle_gate.cli import cli
from oracle_gate.contract_validator import validate_contract
from oracle_gate.schemas import validate_schema
from oracle_gate.yaml_io import load_yaml_file

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOY_TARGETS = [
    ("toy-cli", "contracts/sample_contract.yaml"),
    ("toy-http", "contracts/sample_contract.yaml"),
    ("toy-legacy-tests", "contracts/sample_refactor_contract.yaml"),
]


@pytest.mark.parametrize("toy_name,contract_rel", TOY_TARGETS)
def test_toy_config_and_contract_validate_strictly(toy_name: str, contract_rel: str):
    toy_dir = ROOT / "toys" / toy_name
    config_path = toy_dir / "oracle.config.yaml"
    contract_path = toy_dir / contract_rel

    assert (toy_dir / "Dockerfile").is_file()
    assert (toy_dir / "REVIEW.md").is_file()
    assert config_path.is_file()
    assert contract_path.is_file()

    config = load_yaml_file(config_path)
    schema_res = validate_schema("oracle.config", config)
    assert schema_res["valid"], schema_res["errors"]
    assert check_unsupported_capabilities(config) == []

    contract = load_yaml_file(contract_path)
    contract_res = validate_contract(contract, config=config, opaque_hashes=False)
    assert contract_res["passed"], contract_res["violations"]

    runner = CliRunner()
    val_out = runner.invoke(
        cli,
        [
            "validate-contract",
            "--contract",
            str(contract_path),
            "--config",
            str(config_path),
        ],
    )
    assert val_out.exit_code == 0, val_out.output

    proj_out = runner.invoke(
        cli,
        [
            "project-packet",
            "--contract",
            str(contract_path),
            "--config",
            str(config_path),
            "--format",
            "json",
        ],
    )
    assert proj_out.exit_code == 0, proj_out.output
    assert "private_oracle_a" not in proj_out.output
    assert "CASE-A01" not in proj_out.output


@pytest.mark.parametrize("toy_name,_contract_rel", TOY_TARGETS)
def test_toy_unit_test_suite_passes_fast(toy_name: str, _contract_rel: str):
    toy_dir = ROOT / "toys" / toy_name
    env = os.environ.copy()
    env["PYTHONPATH"] = str(toy_dir / "src")
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", str(toy_dir / "tests")],
        cwd=str(toy_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + "\n" + completed.stderr


def test_toy_legacy_has_ratchet_mode_and_exempt_json_fixture():
    toy_dir = ROOT / "toys" / "toy-legacy-tests"
    config = load_yaml_file(toy_dir / "oracle.config.yaml")
    assert config["static_policy"]["mode"] == "ratchet"
    assert (toy_dir / "tests" / "fixtures" / "pricing_cases.json").is_file()
    legacy_text = (toy_dir / "tests" / "test_legacy.py").read_text(encoding="utf-8")
    assert "patch(" in legacy_text
    assert "pytest.mark.skip" in legacy_text
