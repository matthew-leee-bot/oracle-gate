"""Direct deploy-gate tests: local ancestry, latest check run, attestation."""

from __future__ import annotations

from oracle_gate.deploy import create_bless_deploy_attestation, run_deploy_check
from oracle_gate.results import codes
from oracle_gate.schemas import validate_schema
from support import TARGET_REPO, GitRepo

SHA = "a" * 40
GRADED = "b" * 40
TREE = "c" * 40
APP_ID = 12345


def test_local_repo_ancestry_and_passing_release(tmp_path):
    repo = GitRepo(tmp_path / "repo")
    repo.write("README.md", "one\n")
    sha = repo.commit("one")
    fixture = {
        f"/repos/{TARGET_REPO}/commits/{sha}/check-runs": {
            "check_runs": [
                {
                    "id": 10,
                    "name": "oracle-release",
                    "status": "completed",
                    "conclusion": "success",
                    "app": {"id": APP_ID},
                    "external_id": "release",
                }
            ]
        }
    }
    result = run_deploy_check(
        TARGET_REPO,
        sha,
        repo_dir=repo.path,
        app_id=APP_ID,
        fixture=fixture,
    )
    assert result["passed"], result["violations"]


def test_latest_failed_release_blocks_older_success(tmp_path):
    repo = GitRepo(tmp_path / "repo")
    repo.write("README.md", "one\n")
    sha = repo.commit("one")
    fixture = {
        f"/repos/{TARGET_REPO}/commits/{sha}/check-runs": {
            "check_runs": [
                {
                    "id": 10,
                    "name": "oracle-release",
                    "status": "completed",
                    "conclusion": "success",
                    "completed_at": "2026-05-01T10:00:00Z",
                    "app": {"id": APP_ID},
                },
                {
                    "id": 11,
                    "name": "oracle-release",
                    "status": "completed",
                    "conclusion": "failure",
                    "completed_at": "2026-05-01T11:00:00Z",
                    "app": {"id": APP_ID},
                },
            ]
        }
    }
    result = run_deploy_check(
        TARGET_REPO,
        sha,
        repo_dir=repo.path,
        app_id=APP_ID,
        fixture=fixture,
    )
    assert not result["passed"]
    assert "ORACLE_RELEASE_FAILED" in codes(result)


def test_verify_uses_latest_oracle_grade_run(tmp_path):
    deploy_sha = "d" * 40
    task_id = "TASK-2026-042"
    contract_sha = "e" * 64
    state = {
        "task_id": task_id,
        "contract_sha256": contract_sha,
        "bound_pr_number": 12,
    }
    external_id = f"{task_id}:{contract_sha}:{GRADED}"
    fixture = {
        f"/repos/{TARGET_REPO}/compare/main...{deploy_sha}": {"status": "identical"},
        f"/repos/{TARGET_REPO}/commits/{deploy_sha}/check-runs": {"check_runs": []},
        f"/repos/{TARGET_REPO}/commits/{deploy_sha}/pulls": [
            {
                "number": 12,
                "merged_at": "2026-05-01T12:00:00Z",
                "merge_commit_sha": deploy_sha,
                "head": {"sha": GRADED},
            }
        ],
        f"/repos/{TARGET_REPO}/git/commits/{deploy_sha}": {"tree": {"sha": TREE}},
        f"/repos/{TARGET_REPO}/git/commits/{GRADED}": {"tree": {"sha": TREE}},
        f"/repos/{TARGET_REPO}/commits/{GRADED}/check-runs": {
            "check_runs": [
                {
                    "id": 20,
                    "name": "oracle-grade",
                    "status": "completed",
                    "conclusion": "success",
                    "completed_at": "2026-05-01T10:00:00Z",
                    "app": {"id": APP_ID},
                    "external_id": external_id,
                },
                {
                    "id": 21,
                    "name": "oracle-grade",
                    "status": "completed",
                    "conclusion": "failure",
                    "completed_at": "2026-05-01T11:00:00Z",
                    "app": {"id": APP_ID},
                    "external_id": external_id,
                },
            ]
        },
    }
    result = run_deploy_check(
        TARGET_REPO,
        deploy_sha,
        app_id=APP_ID,
        verify=True,
        state=state,
        fixture=fixture,
    )
    assert not result["passed"]
    assert "GRADE_CONTRACT_MISMATCH" in codes(result)


def test_bless_attestation_is_schema_valid():
    attestation = create_bless_deploy_attestation(
        target_repo=TARGET_REPO,
        main_sha=SHA,
        reason="owner maintenance",
        actor="owner",
    )
    assert attestation["check_name"] == "oracle-owner-bypass"
    assert attestation["name"] == "oracle-owner-bypass"
    assert validate_schema("oracle-release", attestation)["valid"]
