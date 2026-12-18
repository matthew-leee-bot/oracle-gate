"""Public sanitizer allowlist/crash/leak tests and five-point dispute tests."""

from __future__ import annotations

import json

import pytest

from oracle_gate.dispute import validate_dispute
from oracle_gate.sanitizer import sanitize_grade_bundle
from oracle_gate.schemas import validate_schema
from support import build_contract

SHA = "a" * 40


def raw_bundle(**overrides) -> dict:
    bundle = {
        "task_id": "TASK-2026-042",
        "lane": "high-risk",
        "change_type": "bugfix",
        "verdict": "FAIL",
        "graded_head_sha": SHA,
        "retry_budget": {
            "used": 1,
            "max": 2,
            "remaining": 1,
            "refunded": False,
        },
        "summary": {"total_cases": 18, "passed": 16, "failed": 2, "errored": 0},
        "failures": [
            {
                "ac_id": "AC-1",
                "category": "threshold_breach",
                "invariant": "trip_unhealthy_above_error_ratio_floor",
                "seam": "api",
                "failure_class": "BEHAVIORAL_ASSERTION_FAILURE",
                "source": "concrete_or_property",
                "input": {"body": {"samples": 25, "errors": 20}},
                "expected": {"healthy": False},
                "actual": {"healthy": True},
                "diff": "- expected\n+ actual",
                "stdout": "private stdout",
                "stderr": "private stderr",
                "body": {"private": "row"},
                "db_rows": [{"state": "UNHEALTHY"}],
                "stack_trace": "Traceback (most recent call last)",
            }
        ],
        "cases": [
            {
                "case_id": "CASE-A01",
                "ac_id": "AC-1",
                "result": "FAIL",
                "category": "threshold_breach",
                "invariant": "trip_unhealthy_above_error_ratio_floor",
                "seam": "api",
                "failure_class": "BEHAVIORAL_ASSERTION_FAILURE",
            }
        ],
    }
    bundle.update(overrides)
    return bundle


def test_allowlist_strips_every_raw_field_and_keeps_fixed_shape():
    payload = sanitize_grade_bundle(raw_bundle())
    assert set(payload) == {
        "schema_version",
        "task_id",
        "lane",
        "change_type",
        "verdict",
        "graded_head_sha",
        "retry_budget",
        "summary",
        "failures",
    }
    assert validate_schema("oracle-grade", payload)["valid"]
    text = json.dumps(payload)
    for forbidden in (
        "private stdout",
        "private stderr",
        "Traceback",
        "UNHEALTHY",
        "expected",
        "actual",
        '"input"',
        "db_rows",
    ):
        assert forbidden not in text


@pytest.mark.parametrize(
    ("raw_failure", "expected_class"),
    [
        ({"error_type": "SIGSEGV"}, "SUT_CRASH_SIGNAL"),
        ({"error": "readiness probe failed"}, "SUT_READINESS_FAILED"),
        ({"error_type": "JSONDecodeError"}, "SUT_NON_JSON_OUTPUT"),
        ({"error": "startup timeout"}, "SUT_STARTUP_TIMEOUT"),
        ({"timeout": True}, "CASE_TIMEOUT"),
        ({"error": "build failed"}, "SUT_BUILD_FAILED"),
        ({"error": "build timeout"}, "SUT_BUILD_TIMEOUT"),
        ({"error_type": "ImportError"}, "HARNESS_OR_STARTUP_FAILURE"),
        ({"exit_code": 127}, "HARNESS_OR_STARTUP_FAILURE"),
        ({"error_type": "SomethingUnknown"}, "HARNESS_OR_STARTUP_FAILURE"),
    ],
)
def test_crash_and_error_normalization(raw_failure: dict, expected_class: str):
    failure = {
        "ac_id": "AC-1",
        "category": "cat",
        "invariant": "inv",
        "seam": "api",
        "source": "concrete",
        **raw_failure,
    }
    payload = sanitize_grade_bundle(
        {
            "task_id": "TASK-1",
            "lane": "standard",
            "change_type": "bugfix",
            "verdict": "FAIL",
            "failures": [failure],
        }
    )
    assert payload["failures"][0]["failure_class"] == expected_class
    assert validate_schema("oracle-grade", payload)["valid"]


def test_failure_slugs_are_sanitized_or_fail_closed():
    payload = sanitize_grade_bundle(
        {
            "task_id": "weird task!!!",
            "lane": "standard",
            "change_type": "bugfix",
            "verdict": "FAIL",
            "failures": [
                {
                    "ac_id": "AC 1",
                    "category": "cat with spaces",
                    "invariant": "inv$wrong",
                    "seam": "api!!",
                    "failure_class": "BEHAVIORAL_ASSERTION_FAILURE",
                    "source": "concrete",
                }
            ],
        }
    )
    assert payload["task_id"] == "weird-task"
    assert payload["failures"][0]["ac_id"] == "AC-1"
    assert validate_schema("oracle-grade", payload)["valid"]

    payload = sanitize_grade_bundle(
        {
            "task_id": "TASK-1",
            "lane": "standard",
            "change_type": "bugfix",
            "verdict": "FAIL",
            "failures": [
                {
                    "ac_id": "???",
                    "category": "cat",
                    "invariant": "inv",
                    "seam": "api",
                    "failure_class": "BEHAVIORAL_ASSERTION_FAILURE",
                    "source": "concrete",
                }
            ],
        }
    )
    assert payload["failures"][0]["failure_class"] == "SANITIZER_LEAK_GUARD_TRIPPED"
    assert payload["task_id"] == "TASK-1"


def test_contract_secret_leak_trips_fail_closed_guard():
    contract = build_contract()
    contract["private_oracle_a"]["concrete_cases"][0]["expect"]["response.state"] = {
        "eq": "UNHEALTHY"
    }
    raw = raw_bundle()
    raw["failures"][0]["category"] = "UNHEALTHY"
    payload = sanitize_grade_bundle(raw, contract=contract)
    assert payload["verdict"] == "FAIL"
    assert payload["failures"][0]["failure_class"] == "SANITIZER_LEAK_GUARD_TRIPPED"
    assert "UNHEALTHY" not in json.dumps(payload)
    assert validate_schema("oracle-grade", payload)["valid"]


def test_raw_private_value_in_task_id_trips_fail_closed_guard():
    payload = sanitize_grade_bundle(
        {
            "task_id": "TASK-1000",
            "lane": "standard",
            "change_type": "bugfix",
            "verdict": "FAIL",
            "input": {"entry_cents": 1000},
            "failures": [
                {
                    "ac_id": "AC-1",
                    "category": "cat",
                    "invariant": "inv",
                    "seam": "api",
                    "failure_class": "BEHAVIORAL_ASSERTION_FAILURE",
                    "source": "concrete",
                }
            ],
        }
    )
    assert payload["task_id"] == "redacted"
    assert "1000" not in json.dumps(payload)
    assert validate_schema("oracle-grade", payload)["valid"]


def test_raw_log_echo_of_public_slugs_does_not_false_trip():
    raw = raw_bundle()
    raw["failures"][0]["stdout"] = "case AC-1 threshold_breach TASK-2026-042"
    payload = sanitize_grade_bundle(raw)
    assert payload["failures"][0]["failure_class"] == "BEHAVIORAL_ASSERTION_FAILURE"
    assert validate_schema("oracle-grade", payload)["valid"]


def test_explicit_secret_token_field_always_trips():
    payload = sanitize_grade_bundle(
        {
            "task_id": "TASK-2026-042",
            "lane": "standard",
            "change_type": "bugfix",
            "verdict": "FAIL",
            "secret_tokens": ["threshold_breach"],
            "failures": [
                {
                    "ac_id": "AC-1",
                    "category": "threshold_breach",
                    "invariant": "inv",
                    "seam": "api",
                    "failure_class": "BEHAVIORAL_ASSERTION_FAILURE",
                    "source": "concrete",
                }
            ],
        }
    )
    assert payload["failures"][0]["failure_class"] == "SANITIZER_LEAK_GUARD_TRIPPED"


def test_slug_max_chars_is_respected():
    payload = sanitize_grade_bundle(
        {
            "task_id": "TASK-" + "x" * 200,
            "lane": "standard",
            "change_type": "bugfix",
            "verdict": "PASS",
            "failures": [],
        },
        max_slug_chars=32,
    )
    assert len(payload["task_id"]) <= 32
    assert validate_schema("oracle-grade", payload)["valid"]


def dispute_fixture() -> tuple[dict, dict, dict, dict]:
    comment = {
        "id": 99,
        "issue_number": 12,
        "body": "ADVISORY_DISPUTED: FINDING-1 is contradicted by the deterministic evidence.",
        "user": {"login": "builder-bot"},
    }
    pr = {
        "number": 12,
        "user": {"login": "builder-bot"},
        "head": {"sha": SHA},
    }
    state = {
        "bound_pr_number": 12,
        "bound_pr_author": "builder-bot",
        "last_audit_status": "FINDINGS_OPEN",
        "dispute_consumed": False,
    }
    audit = {
        "status": "FINDINGS_OPEN",
        "audited_head_sha": SHA,
        "verified_findings": [
            {
                "id": "FINDING-1",
                "status": "OPEN",
                "snippet": "some code",
            }
        ],
        "dispute": None,
    }
    return comment, pr, state, audit


def test_all_five_rules_accept():
    comment, pr, state, audit = dispute_fixture()
    assert validate_dispute(comment, pr, state, audit) == {"decision": "ACCEPT"}


def test_owner_can_dispute_with_owner_login():
    comment, pr, state, audit = dispute_fixture()
    comment["user"]["login"] = "owner-account"
    assert validate_dispute(
        comment, pr, state, audit, owner_login="owner-account"
    ) == {"decision": "ACCEPT"}


def test_wrong_user_is_ignored():
    comment, pr, state, audit = dispute_fixture()
    comment["user"]["login"] = "random-internet-user"
    assert validate_dispute(comment, pr, state, audit) == {"decision": "IGNORE"}


def test_wrong_issue_number_is_ignored():
    comment, pr, state, audit = dispute_fixture()
    comment["issue_number"] = 13
    assert validate_dispute(comment, pr, state, audit) == {"decision": "IGNORE"}


def test_mismatched_pull_request_number_is_ignored():
    comment, pr, state, audit = dispute_fixture()
    pr["number"] = 13
    assert validate_dispute(comment, pr, state, audit) == {"decision": "IGNORE"}


def test_non_findings_open_audit_is_ignored():
    comment, pr, state, audit = dispute_fixture()
    audit["status"] = "CLEAN"
    assert validate_dispute(comment, pr, state, audit) == {"decision": "IGNORE"}


def test_already_escalated_state_is_ignored():
    comment, pr, state, audit = dispute_fixture()
    state["last_audit_status"] = "ADVISORY_ESCALATED"
    assert validate_dispute(comment, pr, state, audit) == {"decision": "IGNORE"}


def test_unknown_finding_id_is_ignored():
    comment, pr, state, audit = dispute_fixture()
    comment["body"] = "ADVISORY_DISPUTED: FINDING-404 is wrong."
    assert validate_dispute(comment, pr, state, audit) == {"decision": "IGNORE"}


def test_resolved_finding_is_not_open():
    comment, pr, state, audit = dispute_fixture()
    audit["verified_findings"][0]["status"] = "RESOLVED"
    assert validate_dispute(comment, pr, state, audit) == {"decision": "IGNORE"}


def test_stale_audited_head_is_ignored():
    comment, pr, state, audit = dispute_fixture()
    pr["head"]["sha"] = "b" * 40
    assert validate_dispute(comment, pr, state, audit) == {"decision": "IGNORE"}


def test_finding_bound_to_another_head_is_ignored():
    comment, pr, state, audit = dispute_fixture()
    audit["verified_findings"][0]["audited_head_sha"] = "b" * 40
    assert validate_dispute(comment, pr, state, audit) == {"decision": "IGNORE"}


def test_consumed_dispute_and_existing_dispute_are_ignored():
    comment, pr, state, audit = dispute_fixture()
    state["dispute_consumed"] = True
    assert validate_dispute(comment, pr, state, audit) == {"decision": "IGNORE"}

    comment, pr, state, audit = dispute_fixture()
    audit["dispute"] = {"finding_id": "FINDING-1"}
    assert validate_dispute(comment, pr, state, audit) == {"decision": "IGNORE"}


def test_body_must_start_with_prefix():
    comment, pr, state, audit = dispute_fixture()
    comment["body"] = "please see ADVISORY_DISPUTED: FINDING-1"
    assert validate_dispute(comment, pr, state, audit) == {"decision": "IGNORE"}


def test_labeled_finding_id_and_shell_text_are_parsed_safely():
    comment, pr, state, audit = dispute_fixture()
    comment["body"] = (
        "ADVISORY_DISPUTED: finding_id: FINDING-1 $(touch /tmp/oracle-pwned) && rm -rf"
    )
    assert validate_dispute(comment, pr, state, audit) == {"decision": "ACCEPT"}


def test_empty_or_wrong_typed_inputs_are_ignored():
    comment, pr, state, audit = dispute_fixture()
    assert validate_dispute({}, pr, state, audit) == {"decision": "IGNORE"}
    assert validate_dispute(comment, {}, state, audit) == {"decision": "IGNORE"}
    assert validate_dispute("not-a-dict", pr, state, audit) == {"decision": "IGNORE"}  # type: ignore[arg-type]
