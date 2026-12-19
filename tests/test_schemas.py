"""Schema-level tests for all nine Draft 2020-12 schemas."""

from __future__ import annotations

import copy
import json
import pathlib

import pytest

from oracle_gate.contract_validator import validate_contract
from oracle_gate.schemas import SCHEMAS, SCHEMA_DIR, available_schemas, validate_schema
from oracle_gate.yaml_io import canonical_sha256, dump_yaml
from support import base_config, build_contract, contract_state, with_oracle_b

SHA = "a" * 40
SHA256 = "b" * 64


def valid_grade() -> dict:
    return {
        "schema_version": "1.0",
        "task_id": "TASK-2026-042",
        "lane": "high-risk",
        "change_type": "bugfix",
        "verdict": "FAIL",
        "graded_head_sha": SHA,
        "retry_budget": {"used": 1, "max": 2, "remaining": 1, "refunded": False},
        "summary": {"total_cases": 18, "passed": 16, "failed": 2, "errored": 0},
        "failures": [
            {
                "ac_id": "AC-1",
                "category": "threshold_breach",
                "invariant": "trip_unhealthy_above_error_ratio_floor",
                "seam": "api",
                "failure_class": "BEHAVIORAL_ASSERTION_FAILURE",
                "source": "concrete_or_property",
            }
        ],
    }


def valid_audit(status: str = "CLEAN") -> dict:
    return {
        "schema_version": "1.0",
        "task_id": "TASK-2026-042",
        "audited_head_sha": SHA,
        "status": status,
        "remediation_round": 0,
        "max_remediation_rounds": 1,
        "unaudited_banner": status == "AUDIT_UNAVAILABLE",
        "checked_surfaces": ["diff", "ast_callers", "review_md"],
        "verified_findings": [],
        "dispute": None,
    }


def valid_release(**overrides) -> dict:
    release = {
        "schema_version": "1.0",
        "check_name": "oracle-release",
        "target_repo": "owner/example-service",
        "main_sha": SHA,
        "tree_sha": "c" * 40,
        "conclusion": "success",
        "external_id": f"TASK-2026-042:{SHA256}:{SHA}:{'c' * 40}",
        "task_id": "TASK-2026-042",
        "contract_sha256": SHA256,
        "graded_head_sha": SHA,
        "merged_pr_number": 12,
        "owner_bypass": False,
        "bypass_reason": None,
        "actor": "owner",
        "failure_reason": None,
        "regressions_promoted": True,
        "superseded_tasks": [],
        "stamped_at": "2026-05-01T12:00:00Z",
    }
    release.update(overrides)
    return release


def valid_case_file() -> dict:
    return {
        "schema_version": "1.0",
        "task_id": "TASK-2026-042",
        "generated_at": "2026-05-01T12:00:00Z",
        "verdict_banner": {
            "verdict": "PASS",
            "unaudited": False,
            "warnings": [],
        },
        "ac_evidence_table": {
            "rows": [
                {
                    "ac_id": "AC-1",
                    "ac_kind": "change",
                    "status": "PASS",
                    "evidence_count": 2,
                    "examiner_b_only": False,
                }
            ],
            "examiner_b_only_failures": [],
        },
        "dependency_diff_alert": {
            "added": ["example-package"],
            "removed": [],
            "changed": [],
        },
        "audit_and_dispute_panel": {
            "audit_status": "CLEAN",
            "audited_head_sha": SHA,
            "finding_id": None,
            "dispute_text_fenced": "",
            "untrusted": True,
        },
        "whitebox_hygiene": {
            "reverse_classical_status": "PASS",
            "mutation_status": "NOT_RUN",
        },
        "ephemeral_seeds": {"PROP-A01": "seed-value"},
        "artifact_links": [
            {
                "name": "case-file-evidence",
                "url": "https://example.invalid/artifact/1",
                "retention_days": 14,
            }
        ],
    }


def valid_twin() -> dict:
    return {
        "twin_name": "twin-broker",
        "vendor_schema": "registry/example/schemas/broker-openapi.json",
        "control_transport": "uds",
        "data_port": 9001,
        "endpoints": [
            {
                "id": "get_status",
                "method": "GET",
                "path": "/v1/status",
                "success_status": 200,
            }
        ],
        "scenarios": {
            "intermittent_503": {
                "description": "fail once then recover",
                "fault_schedule": [{"request": 1, "status": 503}],
            }
        },
        "drift_probe": {"enabled": True, "interval": "weekly"},
    }


def valid_db_view() -> dict:
    return {
        "service": "db",
        "view": "oracle_views.v_evaluations_readonly",
        "where": {"evaluation_id": {"eq": "$response.json.$.id"}},
        "expect_rows": [{"state": {"eq": "UNHEALTHY"}}],
        "expect_row_count": 1,
        "order_by": ["evaluation_id asc"],
    }


def valid_state() -> dict:
    return {
        "schema_version": "1.0",
        "task_id": "TASK-2026-042",
        "target_repo": "owner/example-service",
        "status": "active",
        "contract_sha256": SHA256,
        "lease": None,
    }


def valid_engine_lock() -> dict:
    return {
        "schema_version": 1,
        "engine_repo": "owner/oracle-gate",
        "status": "promoted",
        "pinned_sha": SHA,
        "pinned_image_digest": f"sha256:{SHA256}",
        "promoted_by": "owner",
    }


VALID_FIXTURES = {
    "oracle.config.schema.json": base_config(),
    "contract.schema.json": build_contract(),
    "state.schema.json": valid_state(),
    "oracle-grade.schema.json": valid_grade(),
    "oracle-audit.schema.json": valid_audit(),
    "oracle-release.schema.json": valid_release(),
    "case-file.schema.json": valid_case_file(),
    "twin-registry.schema.json": valid_twin(),
    "db-view-assertion.schema.json": valid_db_view(),
    "engine-lock.schema.json": valid_engine_lock(),
}


def test_all_schemas_present_with_offline_ids():
    assert len(SCHEMAS) == len(VALID_FIXTURES)
    assert set(SCHEMAS) == set(VALID_FIXTURES)
    for filename, schema in SCHEMAS.items():
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert schema["$id"] == f"https://oracle-gate.dev/schemas/{filename}"
    assert available_schemas() == sorted(VALID_FIXTURES)


@pytest.mark.parametrize("name", sorted(VALID_FIXTURES))
def test_valid_fixture_passes(name: str):
    result = validate_schema(name, copy.deepcopy(VALID_FIXTURES[name]))
    assert result["valid"], result["errors"]


def test_schema_name_aliases_and_package_directory():
    assert SCHEMA_DIR.is_dir()
    assert validate_schema("contract", build_contract())["valid"]
    assert validate_schema("contract.schema", build_contract())["valid"]
    assert (
        validate_schema(
            "https://oracle-gate.dev/schemas/contract.schema.json", build_contract()
        )["valid"]
    )


def test_offline_ref_to_db_view_assertion_resolves():
    contract = build_contract()
    contract["private_oracle_a"]["concrete_cases"][0]["expect"]["db_views"] = [
        valid_db_view()
    ]
    result = validate_schema("contract", contract)
    assert result["valid"], result["errors"]
    broken = copy.deepcopy(contract)
    broken["private_oracle_a"]["concrete_cases"][0]["expect"]["db_views"][0][
        "view"
    ] = "public.v_rows"
    assert not validate_schema("contract", broken)["valid"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c["budgets"].__setitem__("max_acceptance_criteria", 0),
        lambda c: c["budgets"].__setitem__("max_acceptance_criteria", 11),
        lambda c: c["budgets"].__setitem__("max_contract_rows_per_examiner", 26),
        lambda c: c["budgets"].__setitem__("max_public_smoke_examples", 4),
        lambda c: c["budgets"]["by_lane"]["standard"].__setitem__(
            "property_samples_regression", 7
        ),
        lambda c: c["budgets"]["by_lane"]["high-risk"].__setitem__(
            "max_grading_retries_per_task", 6
        ),
        lambda c: c["security"].__setitem__("profile", "paranoid"),
        lambda c: c.__setitem__("unknown_key", True),
        lambda c: c.__setitem__("schema_version", "2.0"),
    ],
)
def test_invalid_config_rejected(mutate):
    config = base_config()
    mutate(config)
    assert not validate_schema("oracle.config", config)["valid"]


def test_config_lane_bounds_are_enforced():
    config = base_config()
    config["budgets"]["by_lane"]["standard"]["property_samples_ephemeral"] = 513
    result = validate_schema("oracle.config", config)
    assert not result["valid"]
    assert any("property_samples_ephemeral" in error["path"] for error in result["errors"])


@pytest.mark.parametrize(
    "runtime_field",
    ["status", "bound_pr_number", "retries_used", "lease", "last_verdict"],
)
def test_contract_rejects_mutable_runtime_fields(runtime_field: str):
    contract = build_contract()
    contract[runtime_field] = 1
    assert not validate_schema("contract", contract)["valid"]


def test_contract_version_is_immutable():
    contract = build_contract(public_hash=canonical_sha256(build_contract()["public_packet"]))
    contract["contract_version"] = "2.0"
    assert not validate_schema("contract", contract)["valid"]


def test_contract_private_oracle_b_is_optional_and_nullable():
    contract = build_contract()
    assert contract["private_oracle_b"] is None
    assert validate_schema("contract", contract)["valid"]
    del contract["private_oracle_b"]
    assert validate_schema("contract", contract)["valid"]
    assert validate_schema("contract", with_oracle_b(build_contract()))["valid"]


def test_contract_rejects_bad_lane_values_at_schema_level():
    contract = build_contract(lane="turbo")
    assert not validate_schema("contract", contract)["valid"]
    contract = build_contract(change_type="cleanup")
    assert not validate_schema("contract", contract)["valid"]


def test_state_minimal_and_lease_shapes():
    minimal = valid_state()
    assert validate_schema("state", minimal)["valid"]
    leased = copy.deepcopy(minimal)
    leased["lease"] = {
        "lease_run_id": "run-1",
        "head_sha": SHA,
        "acquired_at": "2026-05-01T12:00:00Z",
        "lease_expires_at": "2026-05-01T12:10:00Z",
        "fencing_token": 4,
    }
    leased["status"] = "consumed"
    assert validate_schema("state", leased)["valid"]
    leased["status"] = "zombie"
    assert not validate_schema("state", leased)["valid"]
    leased["status"] = "active"
    leased["contract_sha256"] = "not-a-hash"
    assert not validate_schema("state", leased)["valid"]


@pytest.mark.parametrize("field", ["input", "expected", "actual", "diff", "stdout", "stderr", "body", "db_rows", "stack_trace", "audit_findings"])
def test_oracle_grade_rejects_forbidden_raw_fields(field: str):
    payload = valid_grade()
    payload[field] = "raw evidence"
    assert not validate_schema("oracle-grade", payload)["valid"]


def test_oracle_grade_rejects_non_allowlisted_failure_fields():
    payload = valid_grade()
    payload["failures"][0]["expected"] = 200
    assert not validate_schema("oracle-grade", payload)["valid"]
    payload = valid_grade()
    payload["failures"][0]["failure_class"] = "ASSERTION_ERROR"
    assert not validate_schema("oracle-grade", payload)["valid"]
    payload = valid_grade()
    payload["failures"][0]["ac_id"] = "AC 1 with spaces"
    assert not validate_schema("oracle-grade", payload)["valid"]


@pytest.mark.parametrize(
    "status",
    [
        "CLEAN",
        "FINDINGS_OPEN",
        "ADVISORY_DISPUTED",
        "ADVISORY_ESCALATED",
        "STALE_AUDIT",
        "AUDIT_UNAVAILABLE",
    ],
)
def test_oracle_audit_statuses(status: str):
    assert validate_schema("oracle-audit", valid_audit(status))["valid"]


def test_oracle_audit_rejects_unknown_status_and_missing_banner():
    audit = valid_audit()
    audit["status"] = "PASS"
    assert not validate_schema("oracle-audit", audit)["valid"]
    audit = valid_audit()
    del audit["unaudited_banner"]
    assert not validate_schema("oracle-audit", audit)["valid"]


def test_oracle_release_and_bypass_shapes():
    assert validate_schema("oracle-release", valid_release())["valid"]
    bypass = valid_release(
        check_name="oracle-owner-bypass",
        owner_bypass=True,
        bypass_reason="owner maintenance",
        regressions_promoted=False,
        task_id=None,
        contract_sha256=None,
        graded_head_sha=None,
        merged_pr_number=None,
    )
    assert validate_schema("oracle-release", bypass)["valid"]
    bad = valid_release(check_name="oracle-grade")
    assert not validate_schema("oracle-release", bad)["valid"]
    bad = valid_release(failure_reason="because")
    assert not validate_schema("oracle-release", bad)["valid"]


def test_case_file_banner_and_retention():
    assert validate_schema("case-file", valid_case_file())["valid"]
    case = valid_case_file()
    case["verdict_banner"]["unaudited"] = True
    case["verdict_banner"]["warnings"] = ["UNAUDITED"]
    assert validate_schema("case-file", case)["valid"]
    case["audit_and_dispute_panel"]["untrusted"] = False
    assert not validate_schema("case-file", case)["valid"]
    case = valid_case_file()
    case["artifact_links"][0]["retention_days"] = 0
    assert not validate_schema("case-file", case)["valid"]


def test_twin_registry_requires_uds_and_valid_methods():
    assert validate_schema("twin-registry", valid_twin())["valid"]
    twin = valid_twin()
    twin["control_transport"] = "tcp"
    assert not validate_schema("twin-registry", twin)["valid"]
    twin = valid_twin()
    twin["endpoints"][0]["method"] = "FETCH"
    assert not validate_schema("twin-registry", twin)["valid"]


def test_db_view_requires_oracle_views_and_safe_columns():
    assert validate_schema("db-view-assertion", valid_db_view())["valid"]
    view = valid_db_view()
    view["view"] = "public.evaluations"
    assert not validate_schema("db-view-assertion", view)["valid"]
    view = valid_db_view()
    view["where"] = {"evaluation_id; DROP TABLE x": {"eq": 1}}
    assert not validate_schema("db-view-assertion", view)["valid"]
    view = valid_db_view()
    del view["expect_rows"]
    del view["expect_row_count"]
    assert not validate_schema("db-view-assertion", view)["valid"]


def test_schema_json_files_are_valid_json():
    for path in pathlib.Path(SCHEMA_DIR).glob("*.json"):
        json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("lane", "change_type", "valid"),
    [
        ("fast", "docs_only", True),
        ("standard", "feature", True),
        ("standard", "bugfix", True),
        ("standard", "refactor", True),
        ("standard", "bootstrap", True),
        ("high-risk", "feature", True),
        ("high-risk", "bugfix", True),
        ("high-risk", "refactor", True),
        ("fast", "feature", False),
        ("fast", "bugfix", False),
        ("high-risk", "docs_only", False),
        ("high-risk", "bootstrap", False),
    ],
)
def test_lane_change_type_matrix(lane: str, change_type: str, valid: bool):
    contract = build_contract(
        lane=lane,
        change_type=change_type,
        ac_kinds=("change", "preserve")
        if change_type not in {"docs_only", "refactor"}
        else (() if change_type == "docs_only" else ("preserve",)),
        include_smoke=change_type != "docs_only",
    )
    result = validate_contract(
        contract,
        state=contract_state(contract),
        contract_bytes=dump_yaml(contract).encode("utf-8"),
        opaque_hashes=True,
    )
    lane_ok = "LANE_CHANGE_TYPE_INVALID" not in {
        item["code"] for item in result["violations"]
    }
    assert lane_ok is valid
