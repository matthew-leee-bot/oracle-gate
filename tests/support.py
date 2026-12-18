"""Shared builders for the oracle-gate test-suite."""

from __future__ import annotations

import copy
import pathlib
import subprocess
from typing import Any

from oracle_gate.yaml_io import canonical_sha256, dump_yaml, sha256_bytes

TASK_ID = "TASK-2026-042"
TARGET_REPO = "owner/example-service"


def base_config() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "security": {
            "profile": "lean",
            "locked_paths": ["config/production/**"],
            "fast_lane_allowlist": [
                "docs/**/*.md",
                "docs/**/*.txt",
                "**/*.png",
                "**/*.svg",
                "README.md",
                "LICENSE",
            ],
            "container_hardening": {
                "non_root_user": None,
                "read_only_rootfs": False,
                "cap_drop_all": False,
                "writable_tmpfs": ["/tmp:256m"],
            },
            "resource_limits": {
                "memory": "2g",
                "cpus": "2.0",
                "pids": 256,
                "build_memory": "4g",
                "build_cpus": "2.0",
                "build_pids": 512,
            },
        },
        "budgets": {
            "max_acceptance_criteria": 5,
            "max_contract_rows_per_examiner": 12,
            "max_public_smoke_examples": 2,
            "max_free_regrades_per_task": 3,
            "max_audit_remediation_rounds": 1,
            "max_sut_build_seconds": 600,
            "max_grade_seconds": 300,
            "max_case_timeout_seconds": 30,
            "sanitizer_max_slug_chars": 96,
            "by_lane": {
                "standard": {
                    "max_grading_retries_per_task": 3,
                    "property_samples_regression": 32,
                    "property_samples_ephemeral": 32,
                },
                "high-risk": {
                    "max_grading_retries_per_task": 2,
                    "property_samples_regression": 64,
                    "property_samples_ephemeral": 64,
                },
            },
        },
        "services": [
            {
                "name": "api",
                "dockerfile": "api/Dockerfile",
                "context": "api",
                "target_stage": "runtime",
                "allowed_build_args": [],
            }
        ],
        "static_policy": {
            "mode": "ratchet",
            "languages": ["python", "typescript"],
            "test_globs": ["tests/**", "**/*_test.*", "**/*.test.*", "**/*.spec.*"],
            "holdout_only_test_paths": [],
            "source_roots": ["src/**", "api/src/**", "lib/**"],
            "allowed_boundary_mocks": ["clock", "http_client_interface"],
            "allow_source_file_reads_in_tests": False,
            "rules": {
                "no_internal_mocking": True,
                "no_test_skipping": True,
                "no_vacuous_assertions": True,
                "no_test_deletion_or_weakening": True,
                "no_test_runner_tampering": True,
            },
        },
        "unit_tests": {
            "service": "api",
            "target_stage": "test",
            "command": ["pytest", "-q", "tests/unit"],
            "junit_arg_template": "--junitxml={path}",
            "require_tests_on_feature_bugfix": True,
            "reverse_classical_enabled": True,
            "mutation_gate": {
                "enabled": False,
                "tool": "mutmut",
                "scope_globs": ["src/core/**"],
                "min_diff_kill_ratio": 0.8,
                "blocking": False,
            },
        },
        "runtime_seams": [
            {
                "name": "api",
                "type": "http",
                "service": "api",
                "container_cmd": ["./server", "--port", "8080"],
                "port": 8080,
                "readiness": {
                    "path": "/healthz",
                    "expect_status": 200,
                    "timeout_seconds": 30,
                },
                "env_from_twins": {"BROKER_BASE_URL": "http://twin-broker:9001"},
                "ephemeral_services": [
                    {
                        "name": "db",
                        "image": "postgres:17-alpine@sha256:" + "a" * 64,
                        "init_scripts_in_oracle": "registry/example/db/init.sql",
                        "readonly_views_in_oracle": "registry/example/db/views.sql",
                        "sut_requires_superuser": False,
                    }
                ],
            }
        ],
        "digital_twins": [],
        "auditor": {
            "builder_model_family": "builder-family",
            "multimodal_screenshots": False,
        },
        "deploy_gate": {
            "enabled": True,
            "require_oracle_release_app_id": True,
            "allow_owner_bypass": False,
        },
    }


def build_contract(
    *,
    lane: str = "standard",
    change_type: str = "feature",
    ac_kinds: tuple[str, ...] = ("change", "preserve"),
    crash_is_defect: bool = False,
    red_proof_mode: str = "behavioral_mismatch",
    include_smoke: bool = True,
    public_hash: str | None = None,
) -> dict[str, Any]:
    acs = []
    for index, kind in enumerate(ac_kinds, start=1):
        acs.append(
            {
                "id": f"AC-{index}",
                "ac_kind": kind,
                "description": (
                    "Report the documented behavior once the declared minimum sample floor is met."
                    if kind == "change"
                    else "Preserve the documented cold-start behavior."
                ),
            }
        )

    smoke = []
    if include_smoke and acs:
        smoke.append(
            {
                "ac_id": acs[0]["id"],
                "input": {
                    "method": "POST",
                    "path": "/v1/evaluate",
                    "body": {"samples": 100, "errors": 95},
                },
                "expect_summary": "HTTP 200 with healthy=false",
            }
        )

    concrete_cases = []
    property_generators = []
    if acs:
        concrete_cases.append(
            {
                "id": "CASE-A01",
                "ac_id": acs[0]["id"],
                "category": "threshold_breach",
                "invariant": "trip_unhealthy_above_error_ratio_floor",
                "seam": "api",
                "red_proof_mode": red_proof_mode,
                "crash_is_defect": crash_is_defect,
                "input": {
                    "method": "POST",
                    "path": "/v1/evaluate",
                    "body": {
                        "samples": 25,
                        "errors": 20,
                        "qty": 10,
                        "entry_cents": 1000,
                        "exit_cents": 1050,
                    },
                },
                "expect": {
                    "response.status": {"eq": 200},
                    "response.json.$.healthy": {"eq": False},
                },
            }
        )
    if len(acs) > 1:
        property_generators.append(
            {
                "id": "PROP-A01",
                "ac_id": acs[1]["id"],
                "category": "cold_start",
                "invariant": "below_floor_healthy",
                "seam": "api",
                "registry_adapter": None,
                "generators": {
                    "samples": {"type": "int_range", "min": 0, "max": 9},
                    "errors": {"type": "int_range", "min": 0, "max_ref": "samples"},
                },
                "request_template": {
                    "method": "POST",
                    "path": "/v1/evaluate",
                    "body": {"samples": "$gen.samples", "errors": "$gen.errors"},
                },
                "postconditions": [
                    {"lhs": "$response.status", "op": "eq", "rhs": 200},
                    {"lhs": "$response.json.$.healthy", "op": "eq", "rhs": True},
                ],
            }
        )

    public_packet = {
        "acceptance_criteria": acs,
        "interface_notes": (
            "POST /v1/evaluate returns JSON { id: string, healthy: bool, fee_cents: int }."
        ),
        "smoke_examples": smoke,
    }
    contract = {
        "contract_version": "1.0",
        "task_id": TASK_ID,
        "target_repo": TARGET_REPO,
        "supersedes": [],
        "lane": lane,
        "change_type": change_type,
        "allowed_unlocked_paths": [],
        "allowed_path_globs": [],
        "allowed_test_removals": [],
        "new_exports": [],
        "public_packet_sha256": public_hash
        if public_hash is not None
        else canonical_sha256(public_packet),
        "public_packet": public_packet,
        "private_oracle_a": {
            "concrete_cases": concrete_cases,
            "property_generators": property_generators,
        },
        "private_oracle_b": None,
    }
    return contract


def with_oracle_b(contract: dict[str, Any], *, refactor: bool = False) -> dict[str, Any]:
    contract = copy.deepcopy(contract)
    contract["lane"] = "high-risk"
    if refactor:
        case = {
            "id": "CASE-B01",
            "ac_id": "AC-1",
            "category": "refactor_parity",
            "invariant": "preserve_cold_start",
            "seam": "api",
            "red_proof_mode": "behavioral_mismatch",
            "crash_is_defect": False,
            "input": {"method": "POST", "path": "/v1/evaluate", "body": {"samples": 77}},
            "expect": {"response.status": {"eq": 200}},
        }
    else:
        case = {
            "id": "CASE-B01",
            "ac_id": "AC-1",
            "category": "independent_threshold",
            "invariant": "independent_threshold_breach",
            "seam": "api",
            "red_proof_mode": "behavioral_mismatch",
            "crash_is_defect": False,
            "input": {"method": "POST", "path": "/v1/evaluate", "body": {"samples": 60}},
            "expect": {"response.status": {"eq": 200}},
        }
    contract["private_oracle_b"] = {
        "bound_public_packet_sha256": contract["public_packet_sha256"],
        "examiner_model_family": "cross-family-family",
        "concrete_cases": [case],
        "property_generators": [],
    }
    return contract


def red_proof(
    contract: dict[str, Any],
    *,
    overrides: dict[str, dict[str, Any]] | None = None,
    regressions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    overrides = overrides or {}
    observations: list[dict[str, Any]] = []
    for oracle_key in ("private_oracle_a", "private_oracle_b"):
        oracle = contract.get(oracle_key)
        if not isinstance(oracle, dict):
            continue
        for case in oracle.get("concrete_cases") or []:
            case_id = case["id"]
            kind = "PASS"
            if case["ac_id"] == "AC-1" and contract.get("change_type") in {
                "feature",
                "bugfix",
                "bootstrap",
            }:
                kind = "BEHAVIORAL_ASSERTION_FAILURE"
            observation = {"case_id": case_id, "result": kind}
            observation.update(overrides.get(case_id, {}))
            observations.append(observation)
        for prop in oracle.get("property_generators") or []:
            prop_id = prop["id"]
            kind = "PASS"
            observation = {"row_id": prop_id, "result": kind}
            observation.update(overrides.get(prop_id, {}))
            observations.append(observation)
    return {
        "observations": observations,
        "regressions": regressions
        if regressions is not None
        else [{"id": "REG-1", "result": "PASS"}],
    }


def contract_state(
    contract: dict[str, Any],
    *,
    status: str = "active",
    target_issue_number: int | None = 7,
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "task_id": contract["task_id"],
        "target_repo": contract["target_repo"],
        "status": status,
        "contract_sha256": sha256_bytes(dump_yaml(contract).encode("utf-8")),
        "public_packet_sha256": contract.get("public_packet_sha256"),
        "target_issue_number": target_issue_number,
        "bound_pr_number": 12,
        "bound_pr_author": "builder-bot",
        "retries_used": 0,
        "free_regrades_used": 0,
        "audit_remediation_attempts_used": 0,
        "dispute_consumed": False,
        "last_verdict": None,
        "last_audit_status": None,
        "audited_head_sha": None,
        "lease": None,
        "ledger_events": [],
        "amendments": [],
        "reset_events": [],
        "unlock_events": [],
    }


def write_contract_files(
    tmp_path: pathlib.Path,
    contract: dict[str, Any],
    *,
    status: str = "active",
    target_issue_number: int | None = 7,
) -> tuple[pathlib.Path, pathlib.Path, dict[str, Any]]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    contract_path = tmp_path / "contract.yaml"
    text = dump_yaml(contract)
    contract_path.write_text(text, encoding="utf-8", newline="\n")
    state = contract_state(
        contract, status=status, target_issue_number=target_issue_number
    )
    state["contract_sha256"] = sha256_bytes(text.encode("utf-8"))
    state_path = tmp_path / "state.yaml"
    state_path.write_text(dump_yaml(state), encoding="utf-8", newline="\n")
    return contract_path, state_path, state


class GitRepo:
    def __init__(self, path: pathlib.Path):
        self.path = path
        path.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Test")
        self.git("config", "commit.gpgsign", "false")

    def git(self, *args: str) -> str:
        completed = subprocess.run(
            ["git", *args],
            cwd=self.path,
            check=True,
            capture_output=True,
            text=True,
        )
        return completed.stdout

    def write(self, relative: str, content: str | bytes) -> pathlib.Path:
        target = self.path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8", newline="\n")
        return target

    def commit(self, message: str = "commit") -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD").strip()

    def head(self) -> str:
        return self.git("rev-parse", "HEAD").strip()

    def remove(self, relative: str) -> None:
        target = self.path / relative
        if target.is_dir():
            for child in sorted(target.rglob("*"), reverse=True):
                child.unlink() if child.is_file() else child.rmdir()
            target.rmdir()
        else:
            target.unlink()


def static_gate_repo(
    root: pathlib.Path,
    *,
    config: dict[str, Any] | None = None,
    base_files: dict[str, str | bytes] | None = None,
) -> tuple[GitRepo, str]:
    repo = GitRepo(root)
    repo.write("oracle.config.yaml", dump_yaml(config or base_config()))
    repo.write("api/Dockerfile", "FROM scratch\n")
    repo.write("api/.dockerignore", ".git\n")
    repo.write("Dockerfile", "FROM scratch\n")
    repo.write("README.md", "# example\n")
    repo.write("src/core.py", "VALUE = 1\n")
    repo.write("tests/test_core.py", "def test_value():\n    assert True\n")
    for relative, content in (base_files or {}).items():
        repo.write(relative, content)
    base = repo.commit("base")
    return repo, base
