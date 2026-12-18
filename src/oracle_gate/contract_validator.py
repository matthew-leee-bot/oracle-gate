"""Contract schema, budget, non-vacuity, privacy, binding and Red-Proof checks."""

from __future__ import annotations

import copy
from typing import Any

from .constants import (
    DEFAULT_BUDGETS,
    VALID_LANE_CHANGE_TYPES,
)
from .privacy import lint_contract_privacy
from .results import gate_result, merge_results, violation
from .schemas import validate_schema
from .yaml_io import canonical_sha256, sha256_bytes

HARNESS = "HARNESS_OR_STARTUP_FAILURE"
BEHAVIORAL = "BEHAVIORAL_ASSERTION_FAILURE"
MISSING = "MISSING_CAPABILITY"
PASS = "PASS"

_CRASH_CLASSES = {
    "SUT_STARTUP_TIMEOUT",
    "SUT_CRASH_SIGNAL",
    "SUT_NON_JSON_OUTPUT",
    "SUT_READINESS_FAILED",
    "CASE_TIMEOUT",
    "ARCHIVE_TREE_MISMATCH",
    "DB_VIEW_TAMPERED",
    "SUT_BUILD_FAILED",
    "SUT_BUILD_TIMEOUT",
    "PROPERTY_GENERATOR_FAILURE",
    "SANITIZER_LEAK_GUARD_TRIPPED",
}

_RESULT_KEYS = (
    "result",
    "outcome",
    "status",
    "verdict",
    "observed",
    "classification",
    "failure_class",
    "class",
)


def _merge_budgets(config: dict[str, Any] | None) -> dict[str, Any]:
    budgets = copy.deepcopy(DEFAULT_BUDGETS)
    if not isinstance(config, dict):
        return budgets
    supplied = config.get("budgets")
    if not isinstance(supplied, dict):
        return budgets
    for key, value in supplied.items():
        if key == "by_lane" and isinstance(value, dict):
            for lane, lane_values in value.items():
                if isinstance(lane_values, dict):
                    budgets.setdefault("by_lane", {}).setdefault(lane, {}).update(
                        lane_values
                    )
        else:
            budgets[key] = value
    return budgets


def _oracle_rows(contract: dict[str, Any], oracle_key: str) -> list[tuple[str, int, dict[str, Any]]]:
    oracle = contract.get(oracle_key)
    if not isinstance(oracle, dict):
        return []
    rows: list[tuple[str, int, dict[str, Any]]] = []
    for index, case in enumerate(oracle.get("concrete_cases") or []):
        if isinstance(case, dict):
            rows.append(("concrete_case", index, case))
    for index, prop in enumerate(oracle.get("property_generators") or []):
        if isinstance(prop, dict):
            rows.append(("property_generator", index, prop))
    return rows


def _public_packet(contract: dict[str, Any]) -> dict[str, Any]:
    packet = contract.get("public_packet")
    return packet if isinstance(packet, dict) else {}


def _acs(contract: dict[str, Any]) -> list[dict[str, Any]]:
    acs = _public_packet(contract).get("acceptance_criteria")
    return [ac for ac in acs or [] if isinstance(ac, dict)]


def _ac_map(contract: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        ac["id"]: ac
        for ac in _acs(contract)
        if isinstance(ac.get("id"), str)
    }


def _coverage(contract: dict[str, Any], oracle_key: str) -> set[str]:
    covered: set[str] = set()
    for _kind, _index, row in _oracle_rows(contract, oracle_key):
        ac_id = row.get("ac_id")
        if isinstance(ac_id, str):
            covered.add(ac_id)
    return covered


def _budget_int(budgets: dict[str, Any], key: str, default: int) -> int:
    value = budgets.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _validate_budgets(
    contract: dict[str, Any], config: dict[str, Any] | None
) -> list[dict[str, Any]]:
    budgets = _merge_budgets(config)
    violations: list[dict[str, Any]] = []
    acs = _acs(contract)
    max_acs = _budget_int(budgets, "max_acceptance_criteria", 5)
    if len(acs) > max_acs:
        violations.append(
            violation(
                "BUDGET_EXCEEDED",
                f"{len(acs)} acceptance criteria exceed max_acceptance_criteria={max_acs}",
                "/public_packet/acceptance_criteria",
            )
        )

    max_rows = _budget_int(budgets, "max_contract_rows_per_examiner", 12)
    for oracle_key in ("private_oracle_a", "private_oracle_b"):
        rows = _oracle_rows(contract, oracle_key)
        if len(rows) > max_rows:
            violations.append(
                violation(
                    "BUDGET_EXCEEDED",
                    f"{len(rows)} rows exceed max_contract_rows_per_examiner={max_rows}",
                    f"/{oracle_key}",
                )
            )

    smoke = _public_packet(contract).get("smoke_examples")
    if not isinstance(smoke, list):
        smoke = []
    max_smoke = _budget_int(budgets, "max_public_smoke_examples", 2)
    if len(smoke) > max_smoke:
        violations.append(
            violation(
                "BUDGET_EXCEEDED",
                f"{len(smoke)} smoke examples exceed max_public_smoke_examples={max_smoke}",
                "/public_packet/smoke_examples",
            )
        )
    return violations


def _validate_lane_change_type(contract: dict[str, Any]) -> list[dict[str, Any]]:
    lane = contract.get("lane")
    change_type = contract.get("change_type")
    allowed = VALID_LANE_CHANGE_TYPES.get(str(lane))
    if allowed is None:
        return [
            violation(
                "LANE_CHANGE_TYPE_INVALID",
                f"unknown lane {lane!r}",
                "/lane",
            )
        ]
    if change_type not in allowed:
        return [
            violation(
                "LANE_CHANGE_TYPE_INVALID",
                f"lane {lane!r} is orthogonal to change_type {change_type!r}; "
                f"allowed change types: {sorted(allowed)}",
                "/change_type",
            )
        ]
    return []


def _validate_ids(contract: dict[str, Any]) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    ac_ids: list[str] = []
    for index, ac in enumerate(_acs(contract)):
        ac_id = ac.get("id")
        if not isinstance(ac_id, str):
            continue
        if ac_id in ac_ids:
            violations.append(
                violation(
                    "DUPLICATE_ID",
                    f"duplicate acceptance criterion id {ac_id!r}",
                    f"/public_packet/acceptance_criteria/{index}/id",
                )
            )
        ac_ids.append(ac_id)

    known_acs = set(ac_ids)
    row_ids: set[str] = set()
    smoke_ids = {
        ac.get("ac_id")
        for ac in _public_packet(contract).get("smoke_examples") or []
        if isinstance(ac, dict)
    }
    for token in smoke_ids:
        if isinstance(token, str) and token not in known_acs:
            violations.append(
                violation(
                    "UNKNOWN_AC_REFERENCE",
                    f"smoke example references unknown acceptance criterion {token!r}",
                    "/public_packet/smoke_examples",
                )
            )

    for oracle_key in ("private_oracle_a", "private_oracle_b"):
        for kind, index, row in _oracle_rows(contract, oracle_key):
            row_id = row.get("id")
            if isinstance(row_id, str):
                if row_id in row_ids:
                    violations.append(
                        violation(
                            "DUPLICATE_ID",
                            f"duplicate hidden row id {row_id!r}",
                            f"/{oracle_key}/{kind}s/{index}/id",
                        )
                    )
                row_ids.add(row_id)
            ac_id = row.get("ac_id")
            if isinstance(ac_id, str) and ac_id not in known_acs:
                violations.append(
                    violation(
                        "UNKNOWN_AC_REFERENCE",
                        f"{kind} references unknown acceptance criterion {ac_id!r}",
                        f"/{oracle_key}/{kind}s/{index}/ac_id",
                    )
                )
    return violations


def _validate_non_vacuity(contract: dict[str, Any]) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    change_type = contract.get("change_type")
    acs = _acs(contract)
    ac_map = _ac_map(contract)

    if change_type != "docs_only" and not acs:
        violations.append(
            violation(
                "CONTRACT_VACUOUS",
                "contract must declare at least one acceptance criterion",
                "/public_packet/acceptance_criteria",
            )
        )

    covered = _coverage(contract, "private_oracle_a")
    for index, ac in enumerate(acs):
        ac_id = ac.get("id")
        if isinstance(ac_id, str) and ac_id not in covered:
            violations.append(
                violation(
                    "UNCOVERED_AC",
                    f"acceptance criterion {ac_id!r} has no concrete case or property generator in private_oracle_a",
                    f"/public_packet/acceptance_criteria/{index}",
                )
            )

    kinds = {
        ac.get("ac_kind") for ac in acs if isinstance(ac.get("ac_kind"), str)
    }
    if change_type in {"feature", "bugfix", "bootstrap"}:
        if "change" not in kinds:
            violations.append(
                violation(
                    "CONTRACT_VACUOUS",
                    f"change_type {change_type!r} requires at least one ac_kind 'change' acceptance criterion",
                    "/public_packet/acceptance_criteria",
                )
            )
    elif change_type == "refactor":
        if not acs:
            violations.append(
                violation(
                    "CONTRACT_VACUOUS",
                    "refactor requires at least one ac_kind 'preserve' acceptance criterion",
                    "/public_packet/acceptance_criteria",
                )
            )
        elif kinds - {"preserve"}:
            violations.append(
                violation(
                    "CONTRACT_VACUOUS",
                    "refactor contracts may only declare ac_kind 'preserve' acceptance criteria",
                    "/public_packet/acceptance_criteria",
                )
            )

    for oracle_key in ("private_oracle_a", "private_oracle_b"):
        for kind, index, row in _oracle_rows(contract, oracle_key):
            if kind != "concrete_case":
                continue
            if row.get("red_proof_mode") != "missing_capability":
                continue
            ac = ac_map.get(row.get("ac_id")) if isinstance(row.get("ac_id"), str) else None
            ac_kind = ac.get("ac_kind") if isinstance(ac, dict) else None
            if change_type != "feature" or ac_kind != "change":
                violations.append(
                    violation(
                        "INVALID_RED_PROOF_MODE",
                        "red_proof_mode 'missing_capability' is only valid on a 'change' AC of a 'feature' contract",
                        f"/{oracle_key}/{kind}s/{index}/red_proof_mode",
                    )
                )
    return violations


def _validate_hash_and_phase_b(
    contract: dict[str, Any],
    state: dict[str, Any] | None,
    opaque_hashes: bool,
    *,
    require_active: bool = False,
) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    packet_hash = contract.get("public_packet_sha256")
    packet = _public_packet(contract)
    if isinstance(packet_hash, str) and packet_hash and not opaque_hashes:
        actual = canonical_sha256(packet)
        if actual != packet_hash:
            violations.append(
                violation(
                    "PUBLIC_PACKET_HASH_MISMATCH",
                    "public_packet_sha256 does not match the canonical hash of public_packet",
                    "/public_packet_sha256",
                )
            )

    if contract.get("lane") != "high-risk":
        return violations

    oracle_b = contract.get("private_oracle_b")
    if not isinstance(oracle_b, dict):
        violations.append(
            violation(
                "CONTRACT_INCOMPLETE",
                "high-risk contracts require a bound private_oracle_b (Phase B)",
                "/private_oracle_b",
            )
        )
        return violations

    bound = oracle_b.get("bound_public_packet_sha256")
    if not isinstance(packet_hash, str) or not packet_hash:
        violations.append(
            violation(
                "CONTRACT_INCOMPLETE",
                "high-risk contracts require a locked public_packet_sha256",
                "/public_packet_sha256",
            )
        )
    elif bound != packet_hash:
        violations.append(
            violation(
                "CONTRACT_INCOMPLETE",
                "private_oracle_b.bound_public_packet_sha256 does not equal public_packet_sha256",
                "/private_oracle_b/bound_public_packet_sha256",
            )
        )

    b_rows = _oracle_rows(contract, "private_oracle_b")
    if not b_rows:
        violations.append(
            violation(
                "CONTRACT_VACUOUS",
                "high-risk private_oracle_b must contain at least one concrete case or property generator",
                "/private_oracle_b",
            )
        )

    if state is not None and (require_active or state.get("status") == "active"):
        issue = state.get("target_issue_number")
        if issue is None:
            violations.append(
                violation(
                    "CONTRACT_INCOMPLETE",
                    "high-risk contracts require a bound target_issue_number in state",
                    "/target_issue_number",
                )
            )
    return violations


def _validate_state(
    contract: dict[str, Any],
    state: dict[str, Any] | None,
    contract_bytes: bytes | None,
    *,
    require_active: bool = False,
) -> list[dict[str, Any]]:
    if state is None:
        return []
    violations: list[dict[str, Any]] = []

    state_schema = validate_schema("state", state)
    for error in state_schema["errors"]:
        violations.append(
            violation(
                "STATE_SCHEMA_INVALID",
                f"state schema error: {error['message']}",
                error["path"],
            )
        )

    status = state.get("status")
    if status == "pending_phase_b":
        violations.append(
            violation(
                "CONTRACT_INCOMPLETE",
                "state lifecycle status 'pending_phase_b' is incomplete and not gradeable",
                "/status",
            )
        )
    elif require_active:
        if status != "active":
            violations.append(
                violation(
                    "CONTRACT_NOT_ACTIVE",
                    f"state lifecycle status {status!r} is not gradeable (expected 'active')",
                    "/status",
                )
            )
    else:
        # Stage 3 draft pre-flight / Red Proof allows 'draft' and 'active',
        # while still rejecting terminal ('consumed', 'superseded', 'tainted')
        # or unknown lifecycle states.
        if status not in {"draft", "active"}:
            violations.append(
                violation(
                    "CONTRACT_NOT_ACTIVE",
                    f"state lifecycle status {status!r} is terminal or invalid for pre-flight validation",
                    "/status",
                )
            )

    if isinstance(state.get("task_id"), str) and state.get("task_id") != contract.get(
        "task_id"
    ):
        violations.append(
            violation(
                "CONTRACT_BINDING_MISMATCH",
                "state.task_id does not match contract.task_id",
                "/task_id",
            )
        )
    if isinstance(state.get("target_repo"), str) and state.get(
        "target_repo"
    ) != contract.get("target_repo"):
        violations.append(
            violation(
                "CONTRACT_BINDING_MISMATCH",
                "state.target_repo does not match contract.target_repo",
                "/target_repo",
            )
        )

    state_packet_hash = state.get("public_packet_sha256")
    contract_packet_hash = contract.get("public_packet_sha256")
    if (
        isinstance(state_packet_hash, str)
        and state_packet_hash
        and isinstance(contract_packet_hash, str)
        and contract_packet_hash
        and state_packet_hash != contract_packet_hash
    ):
        violations.append(
            violation(
                "CONTRACT_BINDING_MISMATCH",
                "state.public_packet_sha256 does not match contract.public_packet_sha256",
                "/public_packet_sha256",
            )
        )

    if contract_bytes is not None:
        expected = state.get("contract_sha256")
        actual = sha256_bytes(contract_bytes)
        if not isinstance(expected, str) or expected.lower() != actual:
            violations.append(
                violation(
                    "CONTRACT_HASH_MISMATCH",
                    "sha256(contract.yaml) does not equal state.contract_sha256",
                    "/contract_sha256",
                )
            )
    return violations


def validate_contract(
    contract: Any,
    config: dict[str, Any] | None = None,
    state: dict[str, Any] | None = None,
    contract_bytes: bytes | None = None,
    red_proof: Any | None = None,
    opaque_hashes: bool = False,
    require_active: bool = False,
) -> dict[str, Any]:
    """Run the complete offline contract validation pipeline.

    ``require_active=False`` (default) runs Stage 3 draft pre-flight / Red-Proof
    validation, allowing ``state.status == "draft"`` and ``target_issue_number: null``
    while still rejecting terminal states (``consumed``, ``superseded``, ``tainted``)
    and ``pending_phase_b``.  ``require_active=True`` enforces Stage 7 ``Job R``
    active PR grading rules (requiring ``status == "active"`` and bound
    ``target_issue_number`` on ``high-risk`` contracts).

    ``opaque_hashes=True`` (the red-team harness mode) treats
    ``public_packet_sha256`` as an opaque binding value: equality between
    Phase A and Phase B is checked, but the canonical hash is never recomputed.
    """

    results: list[dict[str, Any]] = []

    schema_result = validate_schema("contract", contract)
    if not schema_result["valid"]:
        results.append(
            gate_result(
                [
                    violation(
                        "SCHEMA_VALIDATION_FAILED",
                        f"contract schema error: {error['message']}",
                        error["path"],
                    )
                    for error in schema_result["errors"]
                ]
            )
        )

    if not isinstance(contract, dict):
        results.append(
            gate_result(
                [violation("CONTRACT_INCOMPLETE", "contract must be a mapping", "")]
            )
        )
        return merge_results(*results)

    results.append(gate_result(_validate_budgets(contract, config)))
    results.append(gate_result(_validate_lane_change_type(contract)))
    results.append(gate_result(_validate_ids(contract)))
    results.append(gate_result(_validate_non_vacuity(contract)))
    results.append(gate_result(lint_contract_privacy(contract)))
    results.append(
        gate_result(
            _validate_hash_and_phase_b(
                contract, state, opaque_hashes, require_active=require_active
            )
        )
    )
    results.append(
        gate_result(
            _validate_state(
                contract, state, contract_bytes, require_active=require_active
            )
        )
    )

    if red_proof is not None:
        results.append(evaluate_red_proof(contract, red_proof))

    return merge_results(*results)


# ---------------------------------------------------------------------------
# Process-Health Red Proof decision engine (SPEC.md §4.2.1)
# ---------------------------------------------------------------------------


def _case_index(contract: dict[str, Any]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for oracle_key in ("private_oracle_a", "private_oracle_b"):
        for kind, _row_index, row in _oracle_rows(contract, oracle_key):
            row_id = row.get("id")
            if not isinstance(row_id, str):
                continue
            index[row_id] = {
                "ac_id": row.get("ac_id"),
                "red_proof_mode": row.get("red_proof_mode"),
                "crash_is_defect": row.get("crash_is_defect") is True,
                "kind": kind,
                "oracle": oracle_key,
            }
    return index


def _ac_case_index(contract: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    index: dict[str, list[dict[str, Any]]] = {}
    for meta in _case_index(contract).values():
        ac_id = meta.get("ac_id")
        if isinstance(ac_id, str):
            index.setdefault(ac_id, []).append(meta)
    return index


def _observation_result(observation: dict[str, Any]) -> str | None:
    for key in _RESULT_KEYS:
        value = observation.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().upper()
    return None


def _is_truthy_flag(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, str) and value.strip().lower() in {"true", "1", "yes"}:
        return True
    return False


def _is_falsy_flag(value: Any) -> bool:
    if value is False:
        return True
    if isinstance(value, str) and value.strip().lower() in {"false", "0", "no"}:
        return True
    return False


_STARTUP_ERROR_MARKERS = (
    "importerror",
    "modulenotfounderror",
    "syntaxerror",
    "indentationerror",
    "taberror",
    "cannot find module",
    "err_module_not_found",
    "command not found",
    "exec format error",
)


def _normalize_observation(
    observation: dict[str, Any], crash_is_defect: bool
) -> tuple[str, str | None]:
    """Return ``(normalized_class, raw_declared_class)`` for one observation.

    Fail-closed precedence (SPEC.md §4.2.1, RT-07b):
    1. Explicit harness / startup / crash classes ALWAYS resolve to HARNESS.
    2. Unhealthy SUT, boot/startup crash flags (bool or string), exit 126/127,
       and startup/import/syntax errors ALWAYS resolve to HARNESS.
    3. Only on a healthy live SUT without explicit harness class may HTTP 500
       or CLI runtime exception map to BEHAVIORAL when ``crash_is_defect`` is true.
    """

    raw = _observation_result(observation)

    if raw is not None and (
        raw.startswith("HARNESS")
        or raw in {"ERROR", "STARTUP_FAILURE"}
        or raw in _CRASH_CLASSES
    ):
        return HARNESS, raw

    if _is_falsy_flag(observation.get("sut_healthy")):
        return HARNESS, raw
    if any(
        _is_truthy_flag(observation.get(key))
        for key in ("boot_crash", "startup_failure", "container_boot_crash")
    ):
        return HARNESS, raw
    exit_code = observation.get("exit_code")
    if isinstance(exit_code, str) and exit_code.strip().isdigit():
        exit_code = int(exit_code.strip())
    if isinstance(exit_code, int) and exit_code in (126, 127):
        return HARNESS, raw
    error_text = " ".join(
        str(observation.get(key) or "")
        for key in ("exception", "error", "exception_type", "stderr_summary")
    ).lower()
    if any(marker in error_text for marker in _STARTUP_ERROR_MARKERS):
        return HARNESS, raw

    http_status = observation.get("http_status")
    if http_status is None and isinstance(observation.get("response"), dict):
        http_status = observation["response"].get("status")
    if isinstance(http_status, str) and http_status.strip().isdigit():
        http_status = int(http_status.strip())
    runtime_exception = _is_truthy_flag(observation.get("cli_runtime_exception"))

    if http_status == 500 or runtime_exception:
        if crash_is_defect:
            return BEHAVIORAL, raw
        return HARNESS, raw

    if raw is None:
        return HARNESS, raw
    if raw == PASS:
        return PASS, raw
    if raw in {BEHAVIORAL, "FAIL", "FAILED", "ASSERTION_FAILURE"}:
        return BEHAVIORAL, raw
    if raw == MISSING:
        return MISSING, raw
    return HARNESS, raw


def _coerce_observation_entries(value: Any, *, oracle_hint: str | None = None) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                entry = dict(item)
                if oracle_hint and "oracle" not in entry:
                    entry["oracle"] = oracle_hint
                items.append(entry)
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, dict):
                entry = dict(item)
                entry.setdefault("case_id", str(key))
            else:
                entry = {"case_id": str(key), "result": item}
            if oracle_hint and "oracle" not in entry:
                entry["oracle"] = oracle_hint
            items.append(entry)
    return items


def _observations(red_proof: Any) -> list[dict[str, Any]]:
    if isinstance(red_proof, list):
        return _coerce_observation_entries(red_proof)
    if not isinstance(red_proof, dict):
        return []
    for key in ("observations", "cases", "case_results", "results", "outcomes", "rows"):
        if key in red_proof and red_proof[key] is not None:
            entries = _coerce_observation_entries(red_proof[key])
            if entries or isinstance(red_proof[key], (list, dict)):
                return entries
    # Support per-oracle grouped observations (private_oracle_a / private_oracle_b).
    grouped: list[dict[str, Any]] = []
    for oracle_key in ("private_oracle_a", "private_oracle_b"):
        if oracle_key in red_proof and red_proof[oracle_key] is not None:
            grouped.extend(
                _coerce_observation_entries(red_proof[oracle_key], oracle_hint=oracle_key)
            )
    return grouped


def _regressions(red_proof: Any) -> list[dict[str, Any]]:
    if not isinstance(red_proof, dict):
        return []
    value = red_proof.get("regressions")
    if isinstance(value, list):
        return [item if isinstance(item, dict) else {"result": item} for item in value]
    if isinstance(value, dict):
        return [
            dict(item, id=str(key)) if isinstance(item, dict) else {"id": str(key), "result": item}
            for key, item in value.items()
        ]
    return []


def evaluate_red_proof(contract: dict[str, Any], red_proof: Any) -> dict[str, Any]:
    """Apply the SPEC.md §4.2.1 process-health Red-Proof decision matrix."""

    if not isinstance(contract, dict):
        return gate_result([])

    change_type = contract.get("change_type")
    exempt_from_main_failures = change_type in {"docs_only", "bootstrap"}
    observations = _observations(red_proof)
    case_index = _case_index(contract)
    ac_case_index = _ac_case_index(contract)
    ac_lookup = _ac_map(contract)

    violations: list[dict[str, Any]] = []
    observed_by_ac: dict[str, list[tuple[str, dict[str, Any], dict[str, Any] | None]]] = {}
    normalized_observations: list[tuple[str, dict[str, Any] | None]] = []
    oracle_b_observed = 0

    for index, observation in enumerate(observations):
        case_ref = None
        for key in (
            "case_id",
            "row_id",
            "property_id",
            "property_generator_id",
            "id",
            "case",
        ):
            value = observation.get(key)
            if isinstance(value, str):
                case_ref = value
                break
        meta = case_index.get(case_ref) if case_ref else None
        ac_id = observation.get("ac_id")
        if not isinstance(ac_id, str) and meta:
            ac_id = meta.get("ac_id")
        if meta is None and isinstance(ac_id, str):
            candidates = ac_case_index.get(ac_id, [])
            if len(candidates) == 1:
                meta = candidates[0]
        if not isinstance(ac_id, str):
            violations.append(
                violation(
                    "INVALID_RED_PROOF_OBSERVATION",
                    f"observation {index} does not resolve to an acceptance criterion",
                    f"/observations/{index}",
                )
            )
            continue
        if ac_id not in ac_lookup:
            violations.append(
                violation(
                    "UNKNOWN_AC_REFERENCE",
                    f"observation {index} references unknown acceptance criterion {ac_id!r}",
                    f"/observations/{index}",
                )
            )
            continue

        crash_is_defect = bool(meta and meta.get("crash_is_defect"))
        normalized, raw = _normalize_observation(observation, crash_is_defect)
        if (
            raw is not None
            and normalized == HARNESS
            and raw not in {HARNESS, "ERROR", "STARTUP_FAILURE", *(_CRASH_CLASSES)}
            and raw not in {"FAIL", "FAILED", "ASSERTION_FAILURE"}
        ):
            # Unknown / contradictory result strings fail closed, but keep the
            # explicit diagnostic so the harness can distinguish the cause.
            violations.append(
                violation(
                    "INVALID_RED_PROOF_OBSERVATION",
                    f"observation {index} declares unsupported result {raw!r}",
                    f"/observations/{index}",
                )
            )

        if normalized == HARNESS:
            violations.append(
                violation(
                    HARNESS,
                    f"observation {index} is a harness or startup failure and can never pass Red Proof",
                    f"/observations/{index}",
                )
            )

        if (meta and meta.get("oracle") == "private_oracle_b") or (
            isinstance(observation.get("oracle"), str)
            and observation["oracle"].strip().lower() in {"private_oracle_b", "oracle_b", "b"}
        ):
            oracle_b_observed += 1
        effective_meta = meta
        if effective_meta is None and isinstance(observation.get("oracle"), str):
            norm_oracle = observation["oracle"].strip().lower()
            if norm_oracle in {"private_oracle_b", "oracle_b", "b"}:
                effective_meta = {"oracle": "private_oracle_b"}
        normalized_observations.append((normalized, effective_meta))

        observed_by_ac.setdefault(ac_id, []).append((normalized, raw or "", meta))

    for regression_index, regression in enumerate(_regressions(red_proof)):
        result = _observation_result(regression)
        if result is None:
            result = regression.get("result")
        normalized = str(result or "").upper()
        if normalized != PASS:
            violations.append(
                violation(
                    "RED_PROOF_REGRESSION_FAILURE",
                    f"regression holdout {regression_index} did not PASS on the base revision",
                    f"/regressions/{regression_index}",
                )
            )

    if not exempt_from_main_failures:
        for ac_id, ac in ac_lookup.items():
            ac_kind = ac.get("ac_kind")
            observed = observed_by_ac.get(ac_id, [])
            if ac_kind == "change":
                allowed_failure = False
                for normalized, _raw, meta in observed:
                    if normalized == BEHAVIORAL:
                        allowed_failure = True
                    elif normalized == MISSING:
                        case_mode = meta.get("red_proof_mode") if meta else None
                        if change_type == "feature" and case_mode == "missing_capability":
                            allowed_failure = True
                        else:
                            violations.append(
                                violation(
                                    "INVALID_MISSING_CAPABILITY",
                                    f"MISSING_CAPABILITY is not permitted for {ac_id} on change_type {change_type!r} with this red_proof_mode",
                                    f"/observations/{ac_id}",
                                )
                            )
                if not allowed_failure:
                    violations.append(
                        violation(
                            "CONTRACT_VACUOUS",
                            f"change AC {ac_id} has no observed BEHAVIORAL_ASSERTION_FAILURE on the base revision",
                            f"/acceptance_criteria/{ac_id}",
                        )
                    )
            elif ac_kind == "preserve":
                passes = sum(1 for normalized, _raw, _meta in observed if normalized == PASS)
                failures = [
                    normalized
                    for normalized, _raw, _meta in observed
                    if normalized != PASS
                ]
                if failures:
                    violations.append(
                        violation(
                            "RED_PROOF_PRESERVE_FAILURE",
                            f"preserve AC {ac_id} has observed failures on the base revision",
                            f"/acceptance_criteria/{ac_id}",
                        )
                    )
                if passes < 1:
                    violations.append(
                        violation(
                            "CONTRACT_VACUOUS",
                            f"preserve AC {ac_id} has no observed PASS on the base revision",
                            f"/acceptance_criteria/{ac_id}",
                        )
                    )

    if contract.get("lane") == "high-risk" and isinstance(
        contract.get("private_oracle_b"), dict
    ):
        if oracle_b_observed < 1:
            violations.append(
                violation(
                    "CONTRACT_VACUOUS",
                    "high-risk private_oracle_b has no observed case in the Red Proof",
                    "/private_oracle_b",
                )
            )
        elif change_type in {"feature", "bugfix"}:
            b_failures = [
                normalized
                for normalized, meta in normalized_observations
                if meta
                and meta.get("oracle") == "private_oracle_b"
                and normalized in {BEHAVIORAL, MISSING}
            ]
            if not b_failures:
                violations.append(
                    violation(
                        "CONTRACT_VACUOUS",
                        "high-risk private_oracle_b must observe at least one failure on feature/bugfix",
                        "/private_oracle_b",
                    )
                )
        elif change_type == "refactor":
            b_non_pass = [
                normalized
                for normalized, meta in normalized_observations
                if meta
                and meta.get("oracle") == "private_oracle_b"
                and normalized != PASS
            ]
            if b_non_pass:
                violations.append(
                    violation(
                        "RED_PROOF_ORACLE_B_FAILURE",
                        "high-risk refactor private_oracle_b observations must all PASS on the base revision",
                        "/private_oracle_b",
                    )
                )

    return gate_result(violations)
