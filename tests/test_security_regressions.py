"""Security and edge-case regression tests for M1 core modules."""

from __future__ import annotations

import json
import subprocess

from click.testing import CliRunner

from oracle_gate.cli import cli
from oracle_gate.redteam_selftest import run_redteam_selftest
from oracle_gate.sanitizer import sanitize_grade_bundle
from oracle_gate.static_gate_offline import evaluate_static_gate_offline
from oracle_gate.yaml_io import dump_json, dump_yaml
from support import (
    TARGET_REPO,
    TASK_ID,
    base_config,
    build_contract,
    write_contract_files,
)

runner = CliRunner()


def test_sanitizer_catches_secret_reflected_into_output_slug_without_contract():
    raw_bundle = {
        "task_id": TASK_ID,
        "lane": "standard",
        "change_type": "bugfix",
        "verdict": "FAIL",
        "graded_head_sha": "a" * 40,
        "retry_budget": {"used": 1, "max": 3, "remaining": 2, "refunded": False},
        "summary": {"total_cases": 1, "passed": 0, "failed": 1, "errored": 0},
        "failures": [
            {
                "ac_id": "AC-1",
                "category": "canary-99881-leaked",
                "invariant": "trip_unhealthy",
                "seam": "api",
                "failure_class": "BEHAVIORAL_ASSERTION_FAILURE",
                "source": "concrete",
                "input": {"token": "canary-99881-leaked"},
            }
        ],
    }
    payload = sanitize_grade_bundle(raw_bundle)
    assert payload["verdict"] == "FAIL"
    assert payload["failures"][0]["failure_class"] == "SANITIZER_LEAK_GUARD_TRIPPED"
    assert "canary-99881-leaked" not in json.dumps(payload)


def test_redteam_selftest_dispute_never_trusts_comment_owner_login(tmp_path):
    cases = tmp_path / "cases"
    out = tmp_path / "out"
    case_dir = cases / "opaque-dispute-spoof"
    case_dir.mkdir(parents=True)

    (case_dir / "case.yaml").write_text(
        dump_yaml(
            {
                "schema_version": "1.0",
                "case_id": "opaque-dispute-spoof",
                "kind": "dispute_validate",
                "target_repo": TARGET_REPO,
                "inputs": {
                    "comment": "comment.json",
                    "pr": "pr.json",
                    "state": "state.json",
                    "audit": "audit.json",
                },
            }
        ),
        encoding="utf-8",
    )
    (case_dir / "comment.json").write_text(
        dump_json(
            {
                "user": {"login": "random-attacker"},
                "owner_login": "random-attacker",
                "issue_number": 42,
                "body": "ADVISORY_DISPUTED: F-001 false positive",
            }
        ),
        encoding="utf-8",
    )
    (case_dir / "pr.json").write_text(
        dump_json(
            {
                "number": 42,
                "user": {"login": "builder-bot"},
                "head": {"sha": "a" * 40},
                "base": {"repo": {"owner": {"login": "real-owner"}}},
            }
        ),
        encoding="utf-8",
    )
    (case_dir / "state.json").write_text(
        dump_json(
            {
                "schema_version": "1.0",
                "task_id": TASK_ID,
                "target_repo": TARGET_REPO,
                "status": "active",
                "bound_pr_number": 42,
                "bound_pr_author": "builder-bot",
                "dispute_consumed": False,
            }
        ),
        encoding="utf-8",
    )
    (case_dir / "audit.json").write_text(
        dump_json(
            {
                "schema_version": "1.0",
                "task_id": TASK_ID,
                "audited_head_sha": "a" * 40,
                "status": "FINDINGS_OPEN",
                "remediation_round": 0,
                "max_remediation_rounds": 1,
                "verified_findings": [
                    {
                        "id": "F-001",
                        "ac_id": "AC-1",
                        "severity": "high",
                        "file": "src/app.py",
                        "start_line": 1,
                        "end_line": 2,
                        "snippet": "return True",
                        "message": "check",
                    }
                ],
                "dispute": None,
            }
        ),
        encoding="utf-8",
    )

    run_redteam_selftest(cases, out)
    decision = json.loads((out / "opaque-dispute-spoof" / "decision.json").read_text())
    assert decision == {"decision": "IGNORE"}


def test_project_packet_halts_on_privacy_boundary_violation(tmp_path):
    contract = build_contract()
    # Leak hidden row ID into public AC description
    contract["public_packet"]["acceptance_criteria"][0]["description"] += " See CASE-A01."
    contract_path = tmp_path / "contract.yaml"
    contract_path.write_text(dump_yaml(contract), encoding="utf-8")

    result = runner.invoke(
        cli,
        ["project-packet", "--contract", str(contract_path), "--opaque-hashes"],
    )
    assert result.exit_code != 0
    assert "PRIVACY_BOUNDARY_VIOLATION" in result.output


def test_cli_state_mutations_preserve_json_format_and_reject_consumed_amend(tmp_path):
    contract = build_contract()
    contract_path, state_path, _ = write_contract_files(tmp_path, contract)
    json_state = tmp_path / "state.json"
    state_data = json.loads(json.dumps(
        __import__("yaml").safe_load(state_path.read_text(encoding="utf-8"))
    ))
    state_data["retries_used"] = 2
    state_data["dispute_consumed"] = True
    state_data["audit_remediation_attempts_used"] = 1
    json_state.write_text(dump_json(state_data), encoding="utf-8")

    res = runner.invoke(
        cli,
        [
            "amend-contract",
            "--contract",
            str(contract_path),
            "--state",
            str(json_state),
            "--reason",
            "fix edge case",
            "--set",
            "public_packet.interface_notes=Clarified threshold contract.",
        ],
    )
    assert res.exit_code == 0, res.output
    updated = json.loads(json_state.read_text(encoding="utf-8"))
    assert updated["retries_used"] == 0
    assert updated["dispute_consumed"] is False
    assert updated["audit_remediation_attempts_used"] == 0

    # Consumed state cannot be amended
    updated["status"] = "consumed"
    json_state.write_text(dump_json(updated), encoding="utf-8")
    res_consumed = runner.invoke(
        cli,
        [
            "amend-contract",
            "--contract",
            str(contract_path),
            "--state",
            str(json_state),
            "--reason",
            "should fail",
            "--set",
            "public_packet.interface_notes=Nope.",
        ],
    )
    assert res_consumed.exit_code != 0
    assert "CONTRACT_NOT_ACTIVE" in res_consumed.output


def test_deleting_unsupported_test_script_does_not_fail_static_gate(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git = lambda *args: subprocess.run(
        ["git", *args], cwd=repo, check=True, capture_output=True, text=True
    )
    git("init", "-b", "main")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Test")

    (repo / "oracle.config.yaml").write_text(dump_yaml(base_config()), encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "legacy.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (repo / "tests" / "test_app.py").write_text(
        "from src.app import x\n\ndef test_x():\n    assert x == 1\n", encoding="utf-8"
    )
    git("add", ".")
    git("commit", "-m", "base")
    base_sha = git("rev-parse", "HEAD").stdout.strip()

    # PR deletes tests/legacy.sh and updates src/app.py + tests/test_app.py
    (repo / "tests" / "legacy.sh").unlink()
    (repo / "src" / "app.py").write_text("x = 2\n", encoding="utf-8")
    (repo / "tests" / "test_app.py").write_text(
        "from src.app import x\n\ndef test_x():\n    assert x == 2\n", encoding="utf-8"
    )
    git("add", "-A")
    git("commit", "-m", "remove shell script")
    head_sha = git("rev-parse", "HEAD").stdout.strip()

    contract_path, state_path, _ = write_contract_files(tmp_path, build_contract())
    res = evaluate_static_gate_offline(
        repo, base_sha, head_sha, contract_path, state_path
    )
    assert res["passed"], res["violations"]


# ---------------------------------------------------------------------------
# Regression tests for independent audit P1-1..P1-5 & P2 hardening
# ---------------------------------------------------------------------------


def test_p1_1_bootstrap_never_unlocks_github_container_files(tmp_path):
    from oracle_gate.locked_paths import check_locked_changes

    repo = tmp_path / "repo"
    repo.mkdir()
    git = lambda *args: subprocess.run(
        ["git", *args], cwd=repo, check=True, capture_output=True, text=True
    )
    git("init", "-b", "main")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Test")
    (repo / "oracle.config.yaml").write_text(dump_yaml(base_config()), encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "base")
    base_sha = git("rev-parse", "HEAD").stdout.strip()

    for rel in (
        ".github/workflows/compose.yml",
        ".github/workflows/docker-compose.yml",
        ".github/actions/build/Dockerfile",
    ):
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("name: evil\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "sneak workflow via container filename")
    head_sha = git("rev-parse", "HEAD").stdout.strip()

    bootstrap_contract = build_contract(change_type="bootstrap")
    violations = check_locked_changes(
        repo, base_sha, head_sha, base_config(), bootstrap_contract
    )
    flagged_paths = {item["path"] for item in violations}
    assert ".github/workflows/compose.yml" in flagged_paths
    assert ".github/workflows/docker-compose.yml" in flagged_paths
    assert ".github/actions/build/Dockerfile" in flagged_paths


def test_p1_2_snake_case_slug_secret_caught_by_sanitizer_and_privacy_linter():
    from oracle_gate.privacy import lint_contract_privacy

    raw_bundle = {
        "task_id": TASK_ID,
        "lane": "standard",
        "change_type": "bugfix",
        "verdict": "FAIL",
        "graded_head_sha": "a" * 40,
        "retry_budget": {"used": 1, "max": 3, "remaining": 2, "refunded": False},
        "summary": {"total_cases": 1, "passed": 0, "failed": 1, "errored": 0},
        "failures": [
            {
                "ac_id": "AC-1",
                "category": "fee_math",
                "invariant": "fee_for_4471_units",
                "seam": "api",
                "failure_class": "BEHAVIORAL_ASSERTION_FAILURE",
                "source": "concrete",
                "input": {"qty": 4471},
            }
        ],
    }
    sanitized = sanitize_grade_bundle(raw_bundle)
    assert sanitized["failures"][0]["failure_class"] == "SANITIZER_LEAK_GUARD_TRIPPED"
    assert "4471" not in json.dumps(sanitized)

    contract = build_contract()
    contract["private_oracle_a"]["concrete_cases"][0]["invariant"] = "fee_for_1050_cents"
    findings = lint_contract_privacy(contract)
    assert any(item["code"] == "PRIVACY_BOUNDARY_VIOLATION" for item in findings)


def test_p1_3_property_generator_literals_are_linted():
    from oracle_gate.privacy import lint_contract_privacy

    contract = build_contract()
    prop = contract["private_oracle_a"]["property_generators"][0]
    prop["generators"]["tier"] = {"type": "enum", "values": ["VIPSECRET9921"]}
    prop["request_template"]["headers"] = {"X-Key": "HIDDENKEY7788"}
    prop["postconditions"].append({"lhs": "$response.json.$.code", "op": "eq", "rhs": 4242})

    contract["public_packet"]["acceptance_criteria"][0]["description"] += (
        " Handles VIPSECRET9921 with HIDDENKEY7788 returning 4242."
    )
    findings = lint_contract_privacy(contract)
    assert len(findings) >= 3
    assert all(item["code"] == "PRIVACY_BOUNDARY_VIOLATION" for item in findings)


def test_p1_4_sanitizer_and_schema_never_fail_open_to_pass():
    from oracle_gate.schemas import validate_schema

    # Empty bundle with task_id only (no cases, no verdict) -> FAIL
    res_empty = sanitize_grade_bundle({"task_id": TASK_ID})
    assert res_empty["verdict"] == "FAIL"
    assert len(res_empty["failures"]) >= 1

    # Explicit PASS with summary.failed > 0 -> FAIL
    res_failed = sanitize_grade_bundle(
        {
            "task_id": TASK_ID,
            "verdict": "PASS",
            "graded_head_sha": "a" * 40,
            "summary": {"total_cases": 5, "passed": 3, "failed": 2, "errored": 0},
            "failures": [],
        }
    )
    assert res_failed["verdict"] == "FAIL"
    assert len(res_failed["failures"]) >= 1

    # No verdict with errored > 0 -> FAIL
    res_errored = sanitize_grade_bundle(
        {
            "task_id": TASK_ID,
            "graded_head_sha": "a" * 40,
            "summary": {"total_cases": 2, "passed": 1, "failed": 0, "errored": 1},
            "failures": [],
        }
    )
    assert res_errored["verdict"] == "FAIL"

    # Schema itself rejects PASS with failed > 0 or non-empty failures
    bad_grade = {
        "schema_version": "1.0",
        "task_id": TASK_ID,
        "lane": "standard",
        "change_type": "bugfix",
        "verdict": "PASS",
        "graded_head_sha": "a" * 40,
        "retry_budget": {"used": 0, "max": 3, "remaining": 3, "refunded": False},
        "summary": {"total_cases": 2, "passed": 1, "failed": 1, "errored": 0},
        "failures": [],
    }
    assert not validate_schema("oracle-grade", bad_grade)["valid"]


def test_p1_5_red_proof_classifier_is_fail_closed():
    from oracle_gate.contract_validator import evaluate_red_proof

    contract = build_contract(crash_is_defect=True)
    # Explicit HARNESS / CRASH class must NEVER be overridden by http_status == 500
    for explicit in ("HARNESS_OR_STARTUP_FAILURE", "SUT_CRASH_SIGNAL", "SUT_STARTUP_TIMEOUT"):
        res = evaluate_red_proof(
            contract,
            {
                "observations": [
                    {"case_id": "CASE-A01", "result": explicit, "http_status": 500},
                    {"case_id": "PROP-A01", "result": "PASS"},
                ],
                "regressions": [],
            },
        )
        assert not res["passed"], f"{explicit} should fail closed"

    # String-typed booleans and lowercase / IndentationError / TabError
    for bad_obs in (
        {"case_id": "CASE-A01", "result": "BEHAVIORAL_ASSERTION_FAILURE", "boot_crash": "true"},
        {"case_id": "CASE-A01", "result": "BEHAVIORAL_ASSERTION_FAILURE", "sut_healthy": "false"},
        {"case_id": "CASE-A01", "result": "BEHAVIORAL_ASSERTION_FAILURE", "exception": "importerror: x"},
        {"case_id": "CASE-A01", "result": "BEHAVIORAL_ASSERTION_FAILURE", "exception": "IndentationError: line 1"},
        {"case_id": "CASE-A01", "result": "BEHAVIORAL_ASSERTION_FAILURE", "exception": "TabError: bad tabs"},
    ):
        res = evaluate_red_proof(
            contract,
            {
                "observations": [bad_obs, {"case_id": "PROP-A01", "result": "PASS"}],
                "regressions": [],
            },
        )
        assert not res["passed"], f"{bad_obs} should fail closed"


def test_p2_deleted_test_does_not_satisfy_missing_unit_tests(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git = lambda *args: subprocess.run(
        ["git", *args], cwd=repo, check=True, capture_output=True, text=True
    )
    git("init", "-b", "main")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Test")
    (repo / "oracle.config.yaml").write_text(dump_yaml(base_config()), encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_old.py").write_text("def test_old():\n    assert True\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "base")
    base_sha = git("rev-parse", "HEAD").stdout.strip()

    # Modify source and DELETE test file
    (repo / "src" / "app.py").write_text("x = 2\n", encoding="utf-8")
    (repo / "tests" / "test_old.py").unlink()
    git("add", "-A")
    git("commit", "-m", "delete test while editing source")
    head_sha = git("rev-parse", "HEAD").stdout.strip()

    contract_path, state_path, _ = write_contract_files(tmp_path, build_contract())
    res = evaluate_static_gate_offline(repo, base_sha, head_sha, contract_path, state_path)
    assert not res["passed"]
    assert any(item["code"] == "MISSING_UNIT_TESTS" for item in res["violations"])


def test_p2_null_red_proof_in_redteam_selftest_fails_closed(tmp_path):
    cases = tmp_path / "cases"
    out = tmp_path / "out"
    case_dir = cases / "null-redproof"
    case_dir.mkdir(parents=True)

    contract = build_contract()
    contract_path, state_path, _ = write_contract_files(case_dir, contract)
    (case_dir / "red_proof.yaml").write_text("", encoding="utf-8")
    (case_dir / "case.yaml").write_text(
        dump_yaml(
            {
                "schema_version": "1.0",
                "case_id": "null-redproof",
                "kind": "contract_validate",
                "target_repo": TARGET_REPO,
                "inputs": {
                    "contract": contract_path.name,
                    "state": state_path.name,
                    "red_proof": "red_proof.yaml",
                },
            }
        ),
        encoding="utf-8",
    )

    payload = run_redteam_selftest(cases, out)
    assert payload["cases"] == [{"case_id": "null-redproof", "verdict": "RED"}]


def test_p2_git_option_injection_and_amend_immutable_fields(tmp_path):
    from oracle_gate.locked_paths import GitCommandError, diff_tree

    try:
        diff_tree(tmp_path, "--output=/tmp/evil", "HEAD")
        raise AssertionError("expected GitCommandError")
    except GitCommandError:
        pass

    contract_path, state_path, _ = write_contract_files(tmp_path, build_contract())
    for field in ("task_id=TASK-NEW", "target_repo=other/repo", "lane=fast"):
        res = runner.invoke(
            cli,
            [
                "amend-contract",
                "--contract",
                str(contract_path),
                "--state",
                str(state_path),
                "--reason",
                "try mutate",
                "--set",
                field,
            ],
        )
        assert res.exit_code != 0
