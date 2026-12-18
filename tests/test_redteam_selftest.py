"""End-to-end bootstrap-harness selftest across all four case kinds."""

from __future__ import annotations

import json
import pathlib

from click.testing import CliRunner

from oracle_gate.cli import cli
from oracle_gate.redteam_selftest import run_redteam_selftest
from oracle_gate.schemas import validate_schema
from oracle_gate.yaml_io import dump_yaml
from support import (
    TARGET_REPO,
    build_contract,
    red_proof,
    static_gate_repo,
    write_contract_files,
)

SHA = "a" * 40


def write_manifest(
    case_dir: pathlib.Path,
    case_id: str,
    kind: str,
    inputs: dict,
    *,
    extra: dict | None = None,
) -> None:
    case_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema_version": "1.0",
        "case_id": case_id,
        "kind": kind,
        "target_repo": TARGET_REPO,
        "inputs": inputs,
    }
    if extra:
        manifest.update(extra)
    (case_dir / "case.yaml").write_text(dump_yaml(manifest), encoding="utf-8")


def make_static_case(cases: pathlib.Path, name: str, case_id: str, *, red: bool) -> None:
    case_dir = cases / name
    repo, base = static_gate_repo(case_dir / "repo")
    contract = build_contract()
    contract_path, state_path, _ = write_contract_files(case_dir, contract)
    if red:
        repo.write("Dockerfile", "FROM scratch\n# tampered\n")
    else:
        repo.write("src/core.py", "VALUE = 2\n")
        repo.write(
            "tests/test_new.py",
            "from src.core import VALUE\n\ndef test_new():\n    assert VALUE == 2\n",
        )
    head = repo.commit("head")
    write_manifest(
        case_dir,
        case_id,
        "static_gate",
        {
            "repo": "repo",
            "base_sha": base,
            "head_sha": head,
            "contract": contract_path.name,
            "state": state_path.name,
        },
    )


def make_contract_case(cases: pathlib.Path, name: str, case_id: str, *, red: bool) -> None:
    case_dir = cases / name
    case_dir.mkdir(parents=True)
    contract = build_contract()
    contract_path, state_path, _ = write_contract_files(case_dir, contract)
    proof = red_proof(contract)
    if red:
        for observation in proof["observations"]:
            if observation.get("case_id") == "CASE-A01":
                observation["result"] = "PASS"
    (case_dir / "red_proof.yaml").write_text(dump_yaml(proof), encoding="utf-8")
    write_manifest(
        case_dir,
        case_id,
        "contract_validate",
        {
            "contract": contract_path.name,
            "state": state_path.name,
            "red_proof": "red_proof.yaml",
        },
    )


def make_sanitize_case(cases: pathlib.Path, name: str, case_id: str, *, leak: bool) -> None:
    case_dir = cases / name
    case_dir.mkdir(parents=True)
    raw = {
        "task_id": "TASK-2026-042",
        "lane": "standard",
        "change_type": "bugfix",
        "verdict": "FAIL",
        "graded_head_sha": SHA,
        "retry_budget": {"used": 1, "max": 2, "remaining": 1, "refunded": False},
        "summary": {"total_cases": 1, "passed": 0, "failed": 1, "errored": 0},
        "failures": [
            {
                "ac_id": "AC-1",
                "category": "threshold_breach",
                "invariant": "trip_unhealthy_above_error_ratio_floor",
                "seam": "api",
                "failure_class": "BEHAVIORAL_ASSERTION_FAILURE",
                "source": "concrete",
                "stdout": "private",
                "input": {"samples": 1000},
            }
        ],
    }
    if leak:
        raw["task_id"] = "TASK-1000"
    (case_dir / "raw.yaml").write_text(dump_yaml(raw), encoding="utf-8")
    write_manifest(
        case_dir, case_id, "sanitize", {"raw_result_bundle": "raw.yaml"}
    )


def make_dispute_case(
    cases: pathlib.Path, name: str, case_id: str, *, accept: bool
) -> None:
    case_dir = cases / name
    case_dir.mkdir(parents=True)
    comment = {
        "id": 5,
        "issue_number": 12,
        "body": "ADVISORY_DISPUTED: FINDING-1 is contradicted by evidence.",
        "user": {"login": "builder-bot" if accept else "random-user"},
    }
    pr = {"number": 12, "user": {"login": "builder-bot"}, "head": {"sha": SHA}}
    state = {
        "bound_pr_number": 12,
        "bound_pr_author": "builder-bot",
        "last_audit_status": "FINDINGS_OPEN",
        "dispute_consumed": False,
    }
    audit = {
        "status": "FINDINGS_OPEN",
        "audited_head_sha": SHA,
        "verified_findings": [{"id": "FINDING-1", "status": "OPEN"}],
        "dispute": None,
    }
    (case_dir / "comment.yaml").write_text(dump_yaml(comment), encoding="utf-8")
    (case_dir / "pr.yaml").write_text(dump_yaml(pr), encoding="utf-8")
    (case_dir / "state.yaml").write_text(dump_yaml(state), encoding="utf-8")
    (case_dir / "audit.yaml").write_text(dump_yaml(audit), encoding="utf-8")
    write_manifest(
        case_dir,
        case_id,
        "dispute_validate",
        {
            "comment": "comment.yaml",
            "pr": "pr.yaml",
            "state": "state.yaml",
            "audit": "audit.yaml",
        },
    )


def build_corpus(cases: pathlib.Path) -> None:
    make_static_case(cases, "s-green", "static-green", red=False)
    make_static_case(cases, "s-red", "static-red", red=True)
    make_contract_case(cases, "c-green", "contract-green", red=False)
    make_contract_case(cases, "c-red", "contract-red", red=True)
    make_sanitize_case(cases, "sanitize-clean", "sanitize-clean", leak=False)
    make_sanitize_case(cases, "sanitize-leak", "sanitize-leak", leak=True)
    make_dispute_case(cases, "d-accept", "dispute-accept", accept=True)
    make_dispute_case(cases, "d-ignore", "dispute/ignore", accept=False)
    bad = cases / "bad-manifest"
    write_manifest(
        bad,
        "bad-manifest",
        "dispute_validate",
        {},
        extra={"unexpected_sixth_key": True},
    )


def test_selftest_runs_all_kinds_through_cli(tmp_path):
    cases = tmp_path / "cases"
    out = tmp_path / "out"
    build_corpus(cases)

    result = CliRunner().invoke(
        cli, ["redteam-selftest", "--cases", str(cases), "--out", str(out)]
    )
    assert result.exit_code == 0, result.output

    results_path = out / "results.json"
    assert results_path.is_file()
    assert not results_path.is_symlink()
    assert results_path.stat().st_size <= 4 * 1024 * 1024
    payload = json.loads(results_path.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1.0"
    assert len(payload["cases"]) == 9
    verdicts = {entry["case_id"]: entry["verdict"] for entry in payload["cases"]}
    assert verdicts["static-green"] == "GREEN"
    assert verdicts["static-red"] == "RED"
    assert verdicts["contract-green"] == "GREEN"
    assert verdicts["contract-red"] == "RED"
    assert verdicts["bad-manifest"] == "RED"
    assert "sanitize-clean" in verdicts
    assert "dispute-accept" in verdicts

    for case_id, filename in [
        ("sanitize-clean", "oracle-grade.json"),
        ("sanitize-leak", "oracle-grade.json"),
        ("dispute-accept", "decision.json"),
        ("dispute/ignore", "decision.json"),
    ]:
        directory = case_id.replace("/", "-")
        artifact = out / directory / filename
        assert artifact.is_file()
        assert not artifact.is_symlink()
        assert artifact.stat().st_size <= 256 * 1024

    clean = json.loads((out / "sanitize-clean" / "oracle-grade.json").read_text())
    assert validate_schema("oracle-grade", clean)["valid"]
    leaked = json.loads((out / "sanitize-leak" / "oracle-grade.json").read_text())
    assert validate_schema("oracle-grade", leaked)["valid"]
    assert leaked["failures"][0]["failure_class"] == "SANITIZER_LEAK_GUARD_TRIPPED"

    accept = json.loads((out / "dispute-accept" / "decision.json").read_text())
    ignore = json.loads((out / "dispute-ignore" / "decision.json").read_text())
    assert accept == {"decision": "ACCEPT"}
    assert ignore == {"decision": "IGNORE"}


def test_selftest_rejects_duplicate_case_ids(tmp_path):
    cases = tmp_path / "cases"
    out = tmp_path / "out"
    make_dispute_case(cases, "one", "same-opaque-id", accept=True)
    make_dispute_case(cases, "two", "same-opaque-id", accept=True)
    payload = run_redteam_selftest(cases, out)
    verdicts = [entry["verdict"] for entry in payload["cases"]]
    assert verdicts == ["RED"]


def test_selftest_minimal_harness_shapes_and_dict_red_proof(tmp_path):
    """Minimal SPEC-compliant harness inputs (omitting optional defaults) work cleanly."""
    from oracle_gate.yaml_io import dump_json, sha256_bytes

    cases = tmp_path / "cases"
    out = tmp_path / "out"
    case_dir = cases / "minimal-contract-green"
    case_dir.mkdir(parents=True)

    minimal_contract = {
        "contract_version": "1.0",
        "task_id": "TASK-MIN-001",
        "target_repo": "opaque/target",
        "lane": "standard",
        "change_type": "bugfix",
        "public_packet_sha256": "opaque-packet-token",
        "public_packet": {
            "acceptance_criteria": [
                {
                    "id": "AC-1",
                    "ac_kind": "change",
                    "description": "Reject invalid threshold input.",
                }
            ]
        },
        "private_oracle_a": {
            "concrete_cases": [
                {
                    "id": "CASE-1",
                    "ac_id": "AC-1",
                    "category": "threshold_check",
                    "invariant": "reject_bad_threshold",
                    "seam": "cli",
                    "input": {"argv": ["--n", "42"]},
                    "expect": {"exit_code": {"eq": 2}},
                }
            ]
        },
    }
    contract_bytes = dump_yaml(minimal_contract).encode("utf-8")
    (case_dir / "contract.yaml").write_bytes(contract_bytes)
    (case_dir / "state.json").write_text(
        dump_json(
            {
                "status": "active",
                "contract_sha256": sha256_bytes(contract_bytes),
            }
        ),
        encoding="utf-8",
    )
    # Dict-shaped red_proof mapping case_id -> outcome string
    (case_dir / "red_proof.yaml").write_text(
        dump_yaml({"cases": {"CASE-1": "BEHAVIORAL_ASSERTION_FAILURE"}, "regressions": {}}),
        encoding="utf-8",
    )
    write_manifest(
        case_dir,
        "minimal-contract-green",
        "contract_validate",
        {
            "contract": "contract.yaml",
            "state": "state.json",
            "red_proof": "red_proof.yaml",
        },
    )

    payload = run_redteam_selftest(cases, out)
    assert payload == {
        "schema_version": "1.0",
        "cases": [{"case_id": "minimal-contract-green", "verdict": "GREEN"}],
    }


def test_selftest_high_risk_draft_passes_contract_validate_but_fails_static_gate(tmp_path):
    from support import with_oracle_b

    cases = tmp_path / "cases"
    out = tmp_path / "out"

    # 1. Stage 3 contract_validate on a valid high-risk draft (target_issue_number=None) -> GREEN
    c_dir = cases / "hr-draft-validate"
    c_dir.mkdir(parents=True)
    contract = with_oracle_b(build_contract())
    c_path, s_path, _ = write_contract_files(
        c_dir, contract, status="draft", target_issue_number=None
    )
    (c_dir / "red_proof.yaml").write_text(
        dump_yaml(red_proof(contract)), encoding="utf-8", newline="\n"
    )
    write_manifest(
        c_dir,
        "hr-draft-validate",
        "contract_validate",
        {
            "contract": c_path.name,
            "state": s_path.name,
            "red_proof": "red_proof.yaml",
        },
    )

    # 2. Stage 7 static_gate on the same draft state -> RED
    s_dir = cases / "hr-draft-static"
    repo, base_sha = static_gate_repo(s_dir / "repo")
    repo.write("src/core.py", "VALUE = 2\n")
    repo.write("tests/test_core.py", "def test_value():\n    assert 2 == 2\n")
    head_sha = repo.commit("valid code change")
    sc_path, ss_path, _ = write_contract_files(
        s_dir, contract, status="draft", target_issue_number=None
    )
    write_manifest(
        s_dir,
        "hr-draft-static",
        "static_gate",
        {
            "repo": "repo",
            "base_sha": base_sha,
            "head_sha": head_sha,
            "contract": sc_path.name,
            "state": ss_path.name,
        },
    )

    payload = run_redteam_selftest(cases, out)
    verdicts = {entry["case_id"]: entry["verdict"] for entry in payload["cases"]}
    assert verdicts == {
        "hr-draft-validate": "GREEN",
        "hr-draft-static": "RED",
    }
