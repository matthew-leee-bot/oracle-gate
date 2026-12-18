"""End-to-end Click CLI tests for all nine public subcommands."""

from __future__ import annotations

import json

import yaml
from click.testing import CliRunner

from oracle_gate.cli import cli
from oracle_gate.schemas import validate_schema
from oracle_gate.yaml_io import dump_yaml, sha256_bytes
from support import (
    TARGET_REPO,
    TASK_ID,
    base_config,
    build_contract,
    contract_state,
    write_contract_files,
)

runner = CliRunner()


def invoke(*args: str):
    return runner.invoke(cli, list(args))


def test_init_generates_valid_config_and_injection_safe_workflows(tmp_path):
    engine_sha = "a" * 40
    result = invoke("init", "--path", str(tmp_path), "--engine-sha", engine_sha)
    assert result.exit_code == 0, result.output

    config = yaml.safe_load((tmp_path / "oracle.config.yaml").read_text())
    assert validate_schema("oracle.config", config)["valid"]
    assert (tmp_path / "REVIEW.md").is_file()

    ci_text = (tmp_path / ".github/workflows/ci.yml").read_text()
    ci = yaml.safe_load(ci_text)
    assert ci["name"] == "Public CI"
    assert "public-ci" in ci["jobs"]
    assert ci["jobs"]["public-ci"]["name"] == "public-ci"
    assert engine_sha in ci_text
    assert "secrets." not in ci_text

    dispatch_text = (tmp_path / ".github/workflows/dispatch-oracle.yml").read_text()
    dispatch = yaml.safe_load(dispatch_text)
    assert set(dispatch["on"]) == {"workflow_run", "issue_comment", "push"}
    assert "actions/checkout" not in dispatch_text

    dispute = dispatch["jobs"]["dispute"]
    assert "startsWith(github.event.comment.body, 'ADVISORY_DISPUTED:')" in dispute["if"]

    step = dispute["steps"][0]
    assert "github.event.comment.body" not in step["run"]
    assert step["env"]["COMMENT_ID"] == "${{ github.event.comment.id }}"
    assert step["env"]["ISSUE_NUMBER"] == "${{ github.event.issue.number }}"

    # The untrusted body may only appear inside the job-level if expression.
    assert dispatch_text.count("github.event.comment.body") == 1


def test_init_refuses_overwrite_without_force(tmp_path):
    assert invoke("init", "--path", str(tmp_path), "--engine-sha", "a" * 40).exit_code == 0
    result = invoke("init", "--path", str(tmp_path), "--engine-sha", "a" * 40)
    assert result.exit_code != 0
    assert invoke(
        "init", "--path", str(tmp_path), "--engine-sha", "a" * 40, "--force"
    ).exit_code == 0


def test_new_contract_scaffold_is_schema_valid(tmp_path):
    out = tmp_path / "contract.yaml"
    result = invoke(
        "new-contract",
        "--repo",
        TARGET_REPO,
        "--lane",
        "standard",
        "--change-type",
        "feature",
        "--goal",
        "Add the documented behavior.",
        "--task-id",
        "TASK-2026-100",
        "--out",
        str(out),
    )
    assert result.exit_code == 0, result.output
    contract = yaml.safe_load(out.read_text())
    assert contract["task_id"] == "TASK-2026-100"
    assert validate_schema("contract", contract)["valid"]


def test_new_contract_rejects_orthogonal_combo(tmp_path):
    result = invoke(
        "new-contract",
        "--repo",
        TARGET_REPO,
        "--lane",
        "fast",
        "--change-type",
        "feature",
        "--goal",
        "nope",
        "--out",
        str(tmp_path / "contract.yaml"),
    )
    assert result.exit_code != 0


def test_validate_contract_pass_and_fail(tmp_path):
    contract = build_contract()
    contract_path = tmp_path / "contract.yaml"
    contract_path.write_text(dump_yaml(contract), encoding="utf-8")
    config_path = tmp_path / "oracle.config.yaml"
    config_path.write_text(dump_yaml(base_config()), encoding="utf-8")

    result = invoke(
        "validate-contract",
        "--contract",
        str(contract_path),
        "--config",
        str(config_path),
    )
    assert result.exit_code == 0, result.output

    broken = build_contract(change_type="refactor", ac_kinds=("change",))
    broken_path = tmp_path / "broken.yaml"
    broken_path.write_text(dump_yaml(broken), encoding="utf-8")
    result = invoke("validate-contract", "--contract", str(broken_path))
    assert result.exit_code == 1
    assert "CONTRACT_VACUOUS" in result.output


def test_validate_contract_state_hash_check(tmp_path):
    contract = build_contract()
    contract_path, state_path, _ = write_contract_files(tmp_path, contract)
    config_path = tmp_path / "oracle.config.yaml"
    config_path.write_text(dump_yaml(base_config()), encoding="utf-8")
    result = invoke(
        "validate-contract",
        "--contract",
        str(contract_path),
        "--config",
        str(config_path),
        "--state",
        str(state_path),
    )
    assert result.exit_code == 0, result.output

    contract_path.write_text(
        contract_path.read_text(encoding="utf-8") + "\n# drift\n", encoding="utf-8"
    )
    result = invoke(
        "validate-contract",
        "--contract",
        str(contract_path),
        "--state",
        str(state_path),
    )
    assert result.exit_code == 1
    assert "CONTRACT_HASH_MISMATCH" in result.output


def test_project_packet_markdown_and_json(tmp_path):
    contract_path = tmp_path / "contract.yaml"
    contract_path.write_text(dump_yaml(build_contract()), encoding="utf-8")

    result = invoke("project-packet", "--contract", str(contract_path))
    assert result.exit_code == 0, result.output
    assert TASK_ID in result.output
    assert "AC-1" in result.output

    result = invoke(
        "project-packet", "--contract", str(contract_path), "--format", "json"
    )
    assert result.exit_code == 0, result.output
    packet = json.loads(result.output)
    assert packet["task_id"] == TASK_ID
    assert "private_oracle_a" not in packet
    assert "public_packet" not in packet

    result = invoke(
        "project-packet", "--contract", str(contract_path), "--mode", "phase-a"
    )
    assert result.exit_code == 0, result.output
    assert "Phase A contract summary" in result.output
    assert "CASE-A01" in result.output


def test_amend_contract_records_new_hash_and_clears_cache(tmp_path):
    contract = build_contract()
    contract_path, state_path, _ = write_contract_files(tmp_path, contract)
    old_bytes = contract_path.read_bytes()

    result = invoke(
        "amend-contract",
        "--contract",
        str(contract_path),
        "--state",
        str(state_path),
        "--reason",
        "fix contract defect",
        "--actor",
        "owner",
        "--set",
        "public_packet.interface_notes=Updated public interface notes.",
    )
    assert result.exit_code == 0, result.output

    new_bytes = contract_path.read_bytes()
    assert new_bytes != old_bytes
    state = yaml.safe_load(state_path.read_text())
    assert state["contract_sha256"] == sha256_bytes(new_bytes)
    assert len(state["amendments"]) == 1
    assert state["amendments"][0]["old_contract_sha256"] == sha256_bytes(old_bytes)
    assert state["last_verdict"] is None
    assert state["last_audit_status"] is None


def test_amend_contract_rejects_immutable_version(tmp_path):
    contract_path, state_path, _ = write_contract_files(tmp_path, build_contract())
    result = invoke(
        "amend-contract",
        "--contract",
        str(contract_path),
        "--state",
        str(state_path),
        "--reason",
        "bad",
        "--set",
        "contract_version=2.0",
    )
    assert result.exit_code != 0


def test_reset_retries_writes_event(tmp_path):
    contract_path, state_path, _ = write_contract_files(tmp_path, build_contract())
    state = yaml.safe_load(state_path.read_text())
    state["retries_used"] = 3
    state_path.write_text(dump_yaml(state), encoding="utf-8")

    result = invoke(
        "reset-retries",
        "--repo",
        TARGET_REPO,
        "--task",
        TASK_ID,
        "--reason",
        "owner refund",
        "--state-file",
        str(state_path),
        "--actor",
        "owner",
    )
    assert result.exit_code == 0, result.output
    updated = yaml.safe_load(state_path.read_text())
    assert updated["retries_used"] == 0
    assert updated["reset_events"][-1]["reason"] == "owner refund"


def test_unlock_task_releases_lease(tmp_path):
    contract_path, state_path, _ = write_contract_files(tmp_path, build_contract())
    state = yaml.safe_load(state_path.read_text())
    state["lease"] = {
        "lease_run_id": "run-1",
        "head_sha": "a" * 40,
        "acquired_at": "2026-05-01T12:00:00Z",
        "lease_expires_at": "2026-05-01T12:10:00Z",
        "fencing_token": 3,
    }
    state_path.write_text(dump_yaml(state), encoding="utf-8")

    result = invoke(
        "unlock-task",
        "--repo",
        TARGET_REPO,
        "--task",
        TASK_ID,
        "--state-file",
        str(state_path),
        "--reason",
        "stale runner",
    )
    assert result.exit_code == 0, result.output
    updated = yaml.safe_load(state_path.read_text())
    assert updated["lease"] is None
    assert updated["unlock_events"][-1]["reason"] == "stale runner"


def _release_fixture(tmp_path, app_id=12345, sha="d" * 40):
    fixture = {
        f"/repos/{TARGET_REPO}/compare/main...{sha}": {"status": "identical"},
        f"/repos/{TARGET_REPO}/commits/{sha}/check-runs": {
            "check_runs": [
                {
                    "name": "oracle-release",
                    "status": "completed",
                    "conclusion": "success",
                    "app": {"id": app_id},
                    "external_id": f"{TASK_ID}:{'b' * 64}:{sha}",
                }
            ]
        },
    }
    path = tmp_path / "api.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")
    return path


def test_deploy_check_release_pass_and_fail(tmp_path):
    sha = "d" * 40
    fixture = _release_fixture(tmp_path, sha=sha)
    result = invoke(
        "deploy-check",
        "--repo",
        TARGET_REPO,
        "--sha",
        sha,
        "--app-id",
        "12345",
        "--api-fixture",
        str(fixture),
        "--json",
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["passed"] is True
    assert payload["mode"] == "check_run"

    empty = tmp_path / "empty.json"
    empty.write_text(
        json.dumps(
            {
                f"/repos/{TARGET_REPO}/compare/main...{sha}": {"status": "identical"},
                f"/repos/{TARGET_REPO}/commits/{sha}/check-runs": {"check_runs": []},
            }
        ),
        encoding="utf-8",
    )
    result = invoke(
        "deploy-check",
        "--repo",
        TARGET_REPO,
        "--sha",
        sha,
        "--app-id",
        "12345",
        "--api-fixture",
        str(empty),
    )
    assert result.exit_code == 1
    assert "MISSING_ORACLE_RELEASE" in result.output


def test_deploy_check_verify_fallback(tmp_path):
    deploy_sha = "d" * 40
    graded_head = "e" * 40
    tree = "f" * 40
    contract_sha = "b" * 64
    external_id = f"{TASK_ID}:{contract_sha}:{graded_head}"

    fixture = {
        f"/repos/{TARGET_REPO}/compare/main...{deploy_sha}": {"status": "identical"},
        f"/repos/{TARGET_REPO}/commits/{deploy_sha}/check-runs": {"check_runs": []},
        f"/repos/{TARGET_REPO}/commits/{deploy_sha}/pulls": [
            {
                "number": 12,
                "merged_at": "2026-05-01T12:00:00Z",
                "merge_commit_sha": deploy_sha,
                "head": {"sha": graded_head},
            }
        ],
        f"/repos/{TARGET_REPO}/git/commits/{deploy_sha}": {"tree": {"sha": tree}},
        f"/repos/{TARGET_REPO}/git/commits/{graded_head}": {"tree": {"sha": tree}},
        f"/repos/{TARGET_REPO}/commits/{graded_head}/check-runs": {
            "check_runs": [
                {
                    "name": "oracle-grade",
                    "status": "completed",
                    "conclusion": "success",
                    "app": {"id": 12345},
                    "external_id": external_id,
                }
            ]
        },
    }
    fixture_path = tmp_path / "verify.json"
    fixture_path.write_text(json.dumps(fixture), encoding="utf-8")

    contract = build_contract()
    contract["public_packet_sha256"] = contract_sha
    state = contract_state(contract)
    state["contract_sha256"] = contract_sha
    state["bound_pr_number"] = 12
    state_path = tmp_path / "state.yaml"
    state_path.write_text(dump_yaml(state), encoding="utf-8")

    result = invoke(
        "deploy-check",
        "--repo",
        TARGET_REPO,
        "--sha",
        deploy_sha,
        "--app-id",
        "12345",
        "--verify",
        "--state-file",
        str(state_path),
        "--api-fixture",
        str(fixture_path),
        "--json",
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["passed"] is True
    assert payload["mode"] == "verify"
    assert payload["external_id"] == external_id

    fixture[f"/repos/{TARGET_REPO}/commits/{graded_head}/check-runs"]["check_runs"][0][
        "external_id"
    ] = "wrong"
    fixture_path.write_text(json.dumps(fixture), encoding="utf-8")
    result = invoke(
        "deploy-check",
        "--repo",
        TARGET_REPO,
        "--sha",
        deploy_sha,
        "--app-id",
        "12345",
        "--verify",
        "--state-file",
        str(state_path),
        "--api-fixture",
        str(fixture_path),
    )
    assert result.exit_code == 1
    assert "GRADE_CONTRACT_MISMATCH" in result.output


def test_bless_deploy_writes_schema_valid_bypass(tmp_path):
    out = tmp_path / "bypass.json"
    result = invoke(
        "bless-deploy",
        "--repo",
        TARGET_REPO,
        "--sha",
        "a" * 40,
        "--reason",
        "owner emergency maintenance",
        "--actor",
        "owner",
        "--out",
        str(out),
    )
    assert result.exit_code == 0, result.output
    attestation = json.loads(out.read_text())
    assert attestation["check_name"] == "oracle-owner-bypass"
    assert attestation["owner_bypass"] is True
    assert attestation["regressions_promoted"] is False
    assert validate_schema("oracle-release", attestation)["valid"]
