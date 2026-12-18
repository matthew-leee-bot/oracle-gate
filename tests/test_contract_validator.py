"""Contract validation, non-vacuity, binding and Red-Proof matrix tests."""

from __future__ import annotations

import copy

import pytest

from oracle_gate.contract_validator import evaluate_red_proof, validate_contract
from oracle_gate.results import codes
from oracle_gate.yaml_io import dump_yaml
from support import (
    base_config,
    build_contract,
    contract_state,
    red_proof,
    with_oracle_b,
)


def run(
    contract,
    *,
    config=None,
    state=None,
    proof="default",
    opaque=True,
    require_active=False,
):
    if state is None:
        state = contract_state(contract)
    if proof == "default":
        proof = red_proof(contract)
    return validate_contract(
        contract,
        config=config,
        state=state,
        contract_bytes=dump_yaml(contract).encode("utf-8"),
        red_proof=proof,
        opaque_hashes=opaque,
        require_active=require_active,
    )


def test_valid_standard_contract_passes():
    contract = build_contract()
    result = run(contract)
    assert result["passed"], result["violations"]


def test_zero_acceptance_criteria_is_vacuous_on_feature():
    contract = build_contract(ac_kinds=(), include_smoke=False)
    result = run(contract)
    assert "CONTRACT_VACUOUS" in codes(result)


@pytest.mark.parametrize("change_type", ["feature", "bugfix", "bootstrap"])
def test_all_preserve_contract_is_vacuous(change_type: str):
    contract = build_contract(
        change_type=change_type, ac_kinds=("preserve",), include_smoke=False
    )
    result = run(contract)
    assert "CONTRACT_VACUOUS" in codes(result)


def test_change_acceptance_criterion_is_vacuous_on_refactor():
    contract = build_contract(
        change_type="refactor", ac_kinds=("change",), include_smoke=False
    )
    result = run(contract)
    assert "CONTRACT_VACUOUS" in codes(result)


def test_empty_high_risk_examiner_b_is_vacuous():
    contract = with_oracle_b(build_contract())
    contract["private_oracle_b"]["concrete_cases"] = []
    contract["private_oracle_b"]["property_generators"] = []
    result = run(contract)
    assert "CONTRACT_VACUOUS" in codes(result)


def test_uncovered_acceptance_criterion_is_rejected():
    contract = build_contract()
    contract["private_oracle_a"]["property_generators"] = []
    result = run(contract)
    assert "UNCOVERED_AC" in codes(result)


def test_missing_high_risk_oracle_b_is_incomplete():
    contract = build_contract(lane="high-risk")
    contract["private_oracle_b"] = None
    result = run(contract)
    assert "CONTRACT_INCOMPLETE" in codes(result)


def test_phase_b_binding_mismatch_is_incomplete_even_when_opaque():
    contract = with_oracle_b(build_contract())
    contract["private_oracle_b"]["bound_public_packet_sha256"] = "different"
    result = run(contract, opaque=True)
    assert "CONTRACT_INCOMPLETE" in codes(result)


def test_high_risk_requires_target_issue_number():
    contract = with_oracle_b(build_contract())
    state = contract_state(contract, target_issue_number=None)
    result = run(contract, state=state)
    assert "CONTRACT_INCOMPLETE" in codes(result)


def test_missing_capability_allowed_only_on_feature_change():
    contract = build_contract(red_proof_mode="missing_capability")
    proof = red_proof(
        contract,
        overrides={"CASE-A01": {"result": "MISSING_CAPABILITY"}},
    )
    result = run(contract, proof=proof)
    assert result["passed"], result["violations"]

    bugfix = build_contract(change_type="bugfix", red_proof_mode="missing_capability")
    bugfix_proof = red_proof(
        bugfix,
        overrides={"CASE-A01": {"result": "MISSING_CAPABILITY"}},
    )
    bugfix_result = run(bugfix, proof=bugfix_proof)
    assert "INVALID_RED_PROOF_MODE" in codes(bugfix_result)
    assert "INVALID_MISSING_CAPABILITY" in codes(bugfix_result)


def test_budget_caps_are_enforced_from_config():
    contract = build_contract()
    config = base_config()
    config["budgets"]["max_acceptance_criteria"] = 1
    result = run(contract, config=config)
    assert "BUDGET_EXCEEDED" in codes(result)

    config = base_config()
    config["budgets"]["max_contract_rows_per_examiner"] = 1
    result = run(contract, config=config)
    assert "BUDGET_EXCEEDED" in codes(result)

    config = base_config()
    config["budgets"]["max_public_smoke_examples"] = 0
    result = run(contract, config=config)
    assert "BUDGET_EXCEEDED" in codes(result)


@pytest.mark.parametrize(
    ("lane", "change_type"),
    [
        ("fast", "feature"),
        ("fast", "standard"),
        ("high-risk", "docs_only"),
        ("high-risk", "bootstrap"),
        ("standard", "nonsense"),
    ],
)
def test_lane_change_type_matrix(lane: str, change_type: str):
    contract = build_contract(lane=lane, change_type=change_type)
    result = run(contract)
    assert "LANE_CHANGE_TYPE_INVALID" in codes(result)


def test_public_packet_hash_is_verified_unless_opaque():
    contract = build_contract(public_hash="c" * 64)
    result = run(contract, opaque=False)
    assert "PUBLIC_PACKET_HASH_MISMATCH" in codes(result)
    assert run(contract, opaque=True)["passed"]


def test_duplicate_and_unknown_ids_are_rejected():
    contract = build_contract()
    contract["public_packet"]["acceptance_criteria"].append(
        copy.deepcopy(contract["public_packet"]["acceptance_criteria"][0])
    )
    result = run(contract)
    assert "DUPLICATE_ID" in codes(result)

    contract = build_contract()
    contract["private_oracle_a"]["concrete_cases"][0]["ac_id"] = "AC-99"
    result = run(contract)
    assert "UNKNOWN_AC_REFERENCE" in codes(result)


@pytest.mark.parametrize("status", ["consumed", "superseded", "tainted"])
def test_terminal_states_are_rejected_even_in_draft_preflight(status: str):
    contract = build_contract()
    state = contract_state(contract, status=status)
    result = run(contract, state=state, require_active=False)
    assert "CONTRACT_NOT_ACTIVE" in codes(result)


@pytest.mark.parametrize("status", ["consumed", "superseded", "tainted", "draft"])
def test_inactive_states_are_rejected_when_require_active(status: str):
    contract = build_contract()
    state = contract_state(contract, status=status)
    result = run(contract, state=state, require_active=True)
    assert "CONTRACT_NOT_ACTIVE" in codes(result)


def test_pending_phase_b_is_incomplete():
    contract = build_contract()
    state = contract_state(contract, status="pending_phase_b")
    assert "CONTRACT_INCOMPLETE" in codes(run(contract, state=state, require_active=False))
    assert "CONTRACT_INCOMPLETE" in codes(run(contract, state=state, require_active=True))


def test_stage3_draft_high_risk_passes_preflight_but_stage7_job_r_rejects(tmp_path):
    from oracle_gate.static_gate_offline import evaluate_static_gate_offline
    from support import static_gate_repo, write_contract_files

    contract = with_oracle_b(build_contract())
    draft_state = contract_state(contract, status="draft", target_issue_number=None)
    draft_state["bound_pr_number"] = None

    # Stage 3 pre-flight / Red Proof (require_active=False): valid high-risk draft passes
    preflight = run(contract, state=draft_state, require_active=False)
    assert preflight["passed"], preflight["violations"]

    # Draft pre-flight STILL enforces contract_sha256, bindings, privacy, and non-vacuity
    bad_hash = validate_contract(
        contract,
        state=draft_state,
        contract_bytes=b"tampered",
        red_proof=red_proof(contract),
        opaque_hashes=True,
        require_active=False,
    )
    assert "CONTRACT_HASH_MISMATCH" in codes(bad_hash)

    bad_binding = copy.deepcopy(draft_state)
    bad_binding["task_id"] = "TASK-WRONG"
    assert "CONTRACT_BINDING_MISMATCH" in codes(
        run(contract, state=bad_binding, require_active=False)
    )

    bad_schema = copy.deepcopy(draft_state)
    bad_schema["contract_sha256"] = "not-hex"
    assert "STATE_SCHEMA_INVALID" in codes(
        run(contract, state=bad_schema, require_active=False)
    )

    # Stage 7 PR grading (require_active=True): rejects draft AND missing target_issue_number
    grading = run(contract, state=draft_state, require_active=True)
    assert not grading["passed"]
    assert "CONTRACT_NOT_ACTIVE" in codes(grading)
    assert "CONTRACT_INCOMPLETE" in codes(grading)

    # Job R (evaluate_static_gate_offline) passes require_active=True and rejects draft & pending_phase_b
    repo, base_sha = static_gate_repo(tmp_path / "repo")
    repo.write("src/core.py", "VALUE = 2\n")
    repo.write("tests/test_core.py", "def test_value():\n    assert 2 == 2\n")
    head_sha = repo.commit("valid change")

    c_path, s_draft_path, _ = write_contract_files(
        tmp_path / "draft", contract, status="draft", target_issue_number=None
    )
    res_draft = evaluate_static_gate_offline(
        repo.path, base_sha, head_sha, c_path, s_draft_path, opaque_hashes=True
    )
    assert not res_draft["passed"]
    assert "CONTRACT_NOT_ACTIVE" in codes(res_draft)

    c_path_pb, s_pb_path, _ = write_contract_files(
        tmp_path / "pending", contract, status="pending_phase_b", target_issue_number=None
    )
    res_pb = evaluate_static_gate_offline(
        repo.path, base_sha, head_sha, c_path_pb, s_pb_path, opaque_hashes=True
    )
    assert not res_pb["passed"]
    assert "CONTRACT_INCOMPLETE" in codes(res_pb)


def test_state_contract_hash_and_binding_checks():
    contract = build_contract()
    state = contract_state(contract)
    mismatched = validate_contract(
        contract, state=state, contract_bytes=b"different bytes", opaque_hashes=True
    )
    assert "CONTRACT_HASH_MISMATCH" in codes(mismatched)

    state = contract_state(contract)
    state["task_id"] = "TASK-OTHER"
    result = run(contract, state=state)
    assert "CONTRACT_BINDING_MISMATCH" in codes(result)

    state = contract_state(contract)
    state["target_repo"] = "owner/other-repo"
    result = run(contract, state=state)
    assert "CONTRACT_BINDING_MISMATCH" in codes(result)


def test_privacy_lint_is_part_of_contract_validation():
    contract = build_contract()
    contract["public_packet"]["acceptance_criteria"][0]["description"] += " 1000"
    result = run(contract)
    assert "PRIVACY_BOUNDARY_VIOLATION" in codes(result)


# ---------------------------------------------------------------------------
# Red Proof matrix
# ---------------------------------------------------------------------------


def test_change_ac_with_only_pass_observations_is_vacuous():
    contract = build_contract()
    proof = red_proof(contract, overrides={"CASE-A01": {"result": "PASS"}})
    result = run(contract, proof=proof)
    assert "CONTRACT_VACUOUS" in codes(result)


def test_preserve_ac_with_failure_observation_is_rejected():
    contract = build_contract()
    proof = red_proof(
        contract, overrides={"PROP-A01": {"result": "BEHAVIORAL_ASSERTION_FAILURE"}}
    )
    result = run(contract, proof=proof)
    assert "RED_PROOF_PRESERVE_FAILURE" in codes(result)


def test_harness_failure_is_always_rejected():
    contract = build_contract()
    proof = red_proof(
        contract,
        overrides={
            "CASE-A01": {
                "result": "PASS",
                "sut_healthy": False,
            }
        },
    )
    result = run(contract, proof=proof)
    assert "HARNESS_OR_STARTUP_FAILURE" in codes(result)


def test_regression_holdouts_must_all_pass():
    contract = build_contract()
    proof = red_proof(contract, regressions=[{"id": "REG-1", "result": "FAIL"}])
    result = run(contract, proof=proof)
    assert "RED_PROOF_REGRESSION_FAILURE" in codes(result)


def test_healthy_sut_500_is_behavioral_only_when_crash_is_defect():
    contract = build_contract(crash_is_defect=True)
    proof = red_proof(
        contract,
        overrides={"CASE-A01": {"result": "PASS", "http_status": 500}},
    )
    assert run(contract, proof=proof)["passed"]

    contract = build_contract(crash_is_defect=False)
    proof = red_proof(
        contract,
        overrides={"CASE-A01": {"result": "PASS", "http_status": 500}},
    )
    result = run(contract, proof=proof)
    assert "HARNESS_OR_STARTUP_FAILURE" in codes(result)


@pytest.mark.parametrize(
    "overrides",
    [
        {"result": "PASS", "boot_crash": True},
        {"result": "PASS", "exception": "ImportError: no module"},
        {"result": "PASS", "exception": "SyntaxError: invalid syntax"},
        {"result": "PASS", "exit_code": 127},
        {"result": "PASS", "exit_code": 126},
    ],
)
def test_boot_crash_and_import_failures_are_harness_errors(overrides: dict):
    contract = build_contract()
    proof = red_proof(contract, overrides={"CASE-A01": overrides})
    result = run(contract, proof=proof)
    assert "HARNESS_OR_STARTUP_FAILURE" in codes(result)


def test_docs_only_and_bootstrap_are_exempt_from_main_failures():
    docs = build_contract(
        lane="fast", change_type="docs_only", ac_kinds=(), include_smoke=False
    )
    assert run(docs, proof={"observations": [], "regressions": []})["passed"]

    bootstrap = build_contract(change_type="bootstrap")
    assert run(bootstrap, proof={"observations": [], "regressions": []})["passed"]

    harness = build_contract(change_type="bootstrap")
    proof = red_proof(
        harness, overrides={"CASE-A01": {"result": "PASS", "boot_crash": True}}
    )
    result = run(harness, proof=proof)
    assert "HARNESS_OR_STARTUP_FAILURE" in codes(result)


def test_high_risk_refactor_requires_all_examiner_b_passes():
    contract = with_oracle_b(
        build_contract(change_type="refactor", ac_kinds=("preserve",)),
        refactor=True,
    )
    assert run(contract)["passed"]
    proof = red_proof(
        contract,
        overrides={"CASE-B01": {"result": "BEHAVIORAL_ASSERTION_FAILURE"}},
    )
    result = run(contract, proof=proof)
    assert "RED_PROOF_ORACLE_B_FAILURE" in codes(result)


def test_high_risk_feature_requires_an_examiner_b_failure():
    contract = with_oracle_b(build_contract())
    proof = red_proof(contract, overrides={"CASE-B01": {"result": "PASS"}})
    result = run(contract, proof=proof)
    assert "CONTRACT_VACUOUS" in codes(result)

    proof = red_proof(contract)
    proof["observations"] = [
        observation
        for observation in proof["observations"]
        if observation.get("case_id") != "CASE-B01"
    ]
    result = run(contract, proof=proof)
    assert "CONTRACT_VACUOUS" in codes(result)


def test_unknown_observation_classes_fail_closed():
    contract = build_contract()
    proof = red_proof(
        contract, overrides={"CASE-A01": {"result": "TOTALLY_FINE"}}
    )
    result = run(contract, proof=proof)
    assert "INVALID_RED_PROOF_OBSERVATION" in codes(result)
    assert "HARNESS_OR_STARTUP_FAILURE" in codes(result)


def test_red_proof_requires_resolvable_acceptance_criteria():
    contract = build_contract()
    proof = red_proof(contract)
    proof["observations"].append({"case_id": "CASE-ZZZ", "result": "PASS"})
    result = evaluate_red_proof(contract, proof)
    assert "INVALID_RED_PROOF_OBSERVATION" in codes(result)
