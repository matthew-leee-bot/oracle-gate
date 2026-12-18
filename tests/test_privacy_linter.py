"""Contrastive Overlap Linter and Sanitizer Leak Guard tests."""

from __future__ import annotations

import copy

from oracle_gate.privacy import (
    check_sanitizer_leak,
    extract_hidden_row_ids,
    extract_secret_tokens,
    lint_contract_privacy,
)
from support import build_contract


def codes(findings: list[dict]) -> list[str]:
    return [finding["code"] for finding in findings]


def test_spec_example_contract_passes_with_zero_false_positives():
    contract = build_contract(lane="high-risk")
    assert lint_contract_privacy(contract) == []


def test_hidden_row_ids_are_extracted_and_rejected_in_public_packet():
    contract = build_contract()
    rows = dict(extract_hidden_row_ids(contract))
    assert "CASE-A01" in rows
    assert "PROP-A01" in rows

    contract["public_packet"]["acceptance_criteria"][0]["description"] += " CASE-A01"
    findings = lint_contract_privacy(contract)
    assert findings
    assert all(finding["code"] == "PRIVACY_BOUNDARY_VIOLATION" for finding in findings)
    assert all("CASE-A01" not in finding["message"] for finding in findings)


def test_secret_concrete_values_in_ac_descriptions_are_rejected():
    contract = build_contract()
    contract["public_packet"]["acceptance_criteria"][0]["description"] = (
        "Require exactly 1000 entry cents and 1050 exit cents."
    )
    findings = lint_contract_privacy(contract)
    paths = {finding.get("path") for finding in findings}
    assert "/public_packet/acceptance_criteria/0/description" in paths
    assert len(findings) >= 2


def test_smoke_vs_hidden_collision_is_rejected():
    contract = build_contract()
    hidden = contract["private_oracle_a"]["concrete_cases"][0]
    hidden["input"] = copy.deepcopy(
        contract["public_packet"]["smoke_examples"][0]["input"]
    )
    findings = lint_contract_privacy(contract)
    assert any(
        "duplicates a public smoke example" in finding["message"]
        for finding in findings
    )


def test_public_exemptions_do_not_trigger_false_positives():
    contract = build_contract()
    contract["public_packet"]["interface_notes"] = (
        "POST /v1/evaluate returns JSON { id: string, healthy: bool, fee_cents: int }; "
        "the declared public bound is 42."
    )
    hidden = contract["private_oracle_a"]["concrete_cases"][0]
    hidden["input"] = {
        "method": "POST",
        "path": "/v1/evaluate",
        "body": {"healthy": True, "fee_cents": 200, "qty": 7, "bound": 42},
    }
    hidden["expect"] = {
        "response.status": {"eq": 200},
        "response.json.$.healthy": {"eq": True},
    }
    contract["public_packet"]["acceptance_criteria"][0]["description"] = (
        "POST /v1/evaluate returns healthy=true with fee_cents and HTTP 200; "
        "a single digit 7 and the declared bound 42 stay public."
    )
    contract["public_packet"]["smoke_examples"][0]["expect_summary"] = (
        "HTTP 200 with healthy=false"
    )
    assert lint_contract_privacy(contract) == []


def test_undisclosed_expected_output_leak_into_smoke_summary():
    contract = build_contract()
    contract["private_oracle_a"]["concrete_cases"][0]["expect"]["db_views"] = [
        {
            "service": "db",
            "view": "oracle_views.v_evaluations_readonly",
            "expect_rows": [{"state": {"eq": "UNHEALTHY"}}],
        }
    ]
    assert lint_contract_privacy(contract) == []
    contract["public_packet"]["smoke_examples"][0]["expect_summary"] = (
        "HTTP 200 with state UNHEALTHY"
    )
    findings = lint_contract_privacy(contract)
    assert any(
        finding.get("path") == "/public_packet/smoke_examples/0/expect_summary"
        for finding in findings
    )


def test_secret_tokens_exclude_public_exemptions_and_include_expected_outputs():
    contract = build_contract()
    contract["private_oracle_a"]["concrete_cases"][0]["expect"]["response.state"] = {
        "eq": "UNHEALTHY"
    }
    tokens = extract_secret_tokens(contract, declared_exempt=False)
    assert "CASE-A01" in tokens
    assert "PROP-A01" in tokens
    assert "UNHEALTHY" in tokens
    assert "1000" in tokens
    for exempt in {"POST", "/v1/evaluate", "200", "true", "7", "false"}:
        assert exempt.casefold() not in {token.casefold() for token in tokens}


def test_sanitizer_leak_guard_catches_string_leaks():
    payload = {
        "task_id": "TASK-2026-042",
        "lane": "standard",
        "change_type": "bugfix",
        "verdict": "FAIL",
        "graded_head_sha": "a" * 40,
        "retry_budget": {"used": 0, "max": 1, "remaining": 1, "refunded": False},
        "summary": {"total_cases": 1, "passed": 0, "failed": 1, "errored": 0},
        "failures": [
            {
                "ac_id": "AC-1",
                "category": "UNHEALTHY",
                "invariant": "inv",
                "seam": "api",
                "failure_class": "BEHAVIORAL_ASSERTION_FAILURE",
                "source": "concrete",
            }
        ],
    }
    findings = check_sanitizer_leak(payload, {"UNHEALTHY"})
    assert findings
    assert findings[0]["code"] == "SANITIZER_LEAK_GUARD_TRIPPED"
    assert "UNHEALTHY" not in findings[0]["message"]


def test_sanitizer_leak_guard_does_not_false_match_shas_or_partial_numbers():
    payload = {
        "task_id": "TASK-10000",
        "verdict": "PASS",
        "graded_head_sha": "deadbeef" + "0" * 32,
        "summary": {"total_cases": 1, "passed": 1, "failed": 0, "errored": 0},
        "failures": [],
    }
    assert check_sanitizer_leak(payload, {"deadbeef", "1000", "a" * 40}) == []


def test_sanitizer_leak_guard_respects_explicit_exemptions():
    payload = {"task_id": "TASK-2026-042", "category": "documented-term"}
    assert (
        check_sanitizer_leak(
            payload, {"documented-term"}, exempt_tokens={"documented-term"}
        )
        == []
    )
