"""Allowlist-only public ``oracle-grade`` serializer (SPEC.md §4.3.1)."""

from __future__ import annotations

import re
from typing import Any, Iterable, Iterator

from .constants import ALLOWED_FAILURE_CLASSES
from .privacy import (
    check_sanitizer_leak,
    extract_public_exempt_terms,
    extract_secret_tokens,
    is_public_exempt_value,
)
from .schemas import validate_schema

SLUG_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}\Z")
_SLUG_DISALLOWED = re.compile(r"[^A-Za-z0-9_.:/-]")
_MULTI_DASH = re.compile(r"-{2,}")
_SHA_RE = re.compile(r"^[a-fA-F0-9]{40}([a-fA-F0-9]{24})?$")

_RAW_PRIVATE_KEYS = (
    "input",
    "expected",
    "expect",
    "actual",
    "diff",
    "stdout",
    "stderr",
    "body",
    "response_body",
    "db_rows",
    "stack_trace",
    "secret_tokens",
    "private_values",
    "private",
)

_FAILURE_CLASSES = set(ALLOWED_FAILURE_CLASSES)


class SanitizerError(RuntimeError):
    """The sanitizer could not produce a schema-valid public payload."""


def _slug(value: Any, max_chars: int) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        text = str(value)
    elif isinstance(value, str):
        text = value
    else:
        return None
    text = _SLUG_DISALLOWED.sub("-", text.strip())
    text = _MULTI_DASH.sub("-", text).strip("-.")
    if not text:
        return None
    if len(text) > max_chars:
        text = text[:max_chars].rstrip("-.")
    return text or None


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value if value >= 0 else default
    if isinstance(value, float) and value.is_integer() and value >= 0:
        return int(value)
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return default


def _sha(value: Any) -> str:
    if isinstance(value, str) and _SHA_RE.match(value.strip()):
        return value.strip()
    return "0" * 40


def _iter_scalar_leaves(value: Any) -> Iterator[Any]:
    if isinstance(value, dict):
        for item in value.values():
            yield from _iter_scalar_leaves(item)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_scalar_leaves(item)
    else:
        yield value


def _add_private_leaf(tokens: set[str], leaf: Any, exempt: set[str]) -> None:
    if is_public_exempt_value(leaf):
        return
    if isinstance(leaf, str):
        text = leaf.strip()
        if len(text) < 2 or text.casefold() in exempt:
            return
        tokens.add(text)
    elif isinstance(leaf, int):
        tokens.add(str(leaf))
    elif isinstance(leaf, float):
        if leaf.is_integer():
            tokens.add(str(int(leaf)))
        else:
            tokens.add(format(leaf, ".15g"))


_EXPLICIT_SECRET_KEYS = frozenset({"secret_tokens", "private_values"})


def _collect_private_tokens(
    value: Any, tokens: set[str], exempt: set[str]
) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in _RAW_PRIVATE_KEYS:
                key_exempt = set() if key in _EXPLICIT_SECRET_KEYS else exempt
                for leaf in _iter_scalar_leaves(item):
                    _add_private_leaf(tokens, leaf, key_exempt)
            else:
                _collect_private_tokens(item, tokens, exempt)
    elif isinstance(value, list):
        for item in value:
            _collect_private_tokens(item, tokens, exempt)


def _raw_public_values(raw_bundle: dict[str, Any]) -> set[str]:
    """Fixed schema enum values that are never secrets.

    Never exempt free-form output slugs (``task_id``, ``ac_id``, ``category``,
    ``invariant``, ``seam``): those are the exact fields the leak guard must
    protect against reflected private values.
    """

    public: set[str] = {
        "pass",
        "fail",
        "fast",
        "standard",
        "high-risk",
        "feature",
        "bugfix",
        "refactor",
        "docs_only",
        "bootstrap",
        "concrete",
        "property",
        "concrete_or_property",
    }
    public |= {name.casefold() for name in _FAILURE_CLASSES}
    return public


def _raw_private_tokens(
    raw_bundle: dict[str, Any], exempt_tokens: Iterable[str] = ()
) -> set[str]:
    exempt = {str(item).casefold() for item in exempt_tokens if str(item).strip()}
    exempt |= _raw_public_values(raw_bundle)
    tokens: set[str] = set()
    _collect_private_tokens(raw_bundle, tokens, exempt)
    return tokens


def _normalize_failure_class(raw_failure: dict[str, Any]) -> str:
    explicit = None
    for key in ("failure_class", "class", "result", "outcome", "status", "verdict"):
        value = raw_failure.get(key)
        if isinstance(value, str) and value.strip():
            explicit = value.strip().upper()
            break
    if explicit in _FAILURE_CLASSES:
        return explicit
    if explicit in {"PASS", "OK", "SUCCESS", "SUCCEEDED", "GREEN"}:
        return "PASS"
    if explicit and ("BEHAVIORAL" in explicit or explicit.startswith("ASSERT")):
        return "BEHAVIORAL_ASSERTION_FAILURE"
    if explicit and ("HARNESS" in explicit or explicit.startswith("STARTUP")):
        return "HARNESS_OR_STARTUP_FAILURE"
    if explicit == "MISSING_CAPABILITY":
        return "MISSING_CAPABILITY"

    text = " ".join(
        str(raw_failure.get(key) or "")
        for key in (
            "error_type",
            "error_class",
            "exception",
            "error",
            "failure",
            "signal",
            "reason",
            "crash",
            "crash_type",
            "crash_reason",
            "message",
        )
    )
    lowered = text.lower()
    crash = raw_failure.get("crash")
    if isinstance(crash, dict):
        lowered += " " + " ".join(str(value) for value in crash.values()).lower()

    exit_code = raw_failure.get("exit_code")
    if isinstance(exit_code, str) and exit_code.strip().isdigit():
        exit_code = int(exit_code.strip())
    if isinstance(exit_code, int) and exit_code in (126, 127):
        return "HARNESS_OR_STARTUP_FAILURE"
    if isinstance(exit_code, int) and exit_code in (137, 139, 143):
        return "SUT_CRASH_SIGNAL"
    if isinstance(exit_code, int) and exit_code == 124:
        return "CASE_TIMEOUT"
    if raw_failure.get("oom_killed") is True or any(
        signal in text.upper()
        for signal in ("SIGSEGV", "SIGKILL", "SIGABRT", "SIGBUS", "SIGTERM", "SIGINT")
    ):
        return "SUT_CRASH_SIGNAL"
    if raw_failure.get("db_view_tampered") is True or "db_view_tampered" in lowered:
        return "DB_VIEW_TAMPERED"
    if raw_failure.get("archive_tree_mismatch") is True or "archive_tree_mismatch" in lowered:
        return "ARCHIVE_TREE_MISMATCH"
    if "import error" in lowered or "importerror" in lowered or "syntaxerror" in lowered:
        return "HARNESS_OR_STARTUP_FAILURE"
    if "boot_crash" in lowered or "startup failure" in lowered or "startup_failure" in lowered:
        return "HARNESS_OR_STARTUP_FAILURE"
    if "build" in lowered and "timeout" in lowered:
        return "SUT_BUILD_TIMEOUT"
    if "build" in lowered and ("fail" in lowered or "error" in lowered):
        return "SUT_BUILD_FAILED"
    if "readiness" in lowered:
        return "SUT_READINESS_FAILED"
    if "startup" in lowered and "timeout" in lowered:
        return "SUT_STARTUP_TIMEOUT"
    if "non_json" in lowered or "non-json" in lowered or "jsondecode" in lowered or "invalid json" in lowered:
        return "SUT_NON_JSON_OUTPUT"
    timeout_value = raw_failure.get("timeout")
    if "case_timeout" in lowered or timeout_value is True:
        return "CASE_TIMEOUT"
    if isinstance(timeout_value, str) and timeout_value.strip().upper() in {
        "CASE",
        "CASE_TIMEOUT",
        "GRADE",
    }:
        return "CASE_TIMEOUT"
    if isinstance(timeout_value, str) and "STARTUP" in timeout_value.strip().upper():
        return "SUT_STARTUP_TIMEOUT"
    if "timeout" in lowered or "timed out" in lowered:
        return "CASE_TIMEOUT"
    if "assert" in lowered or explicit in {"FAIL", "FAILED", "ASSERTION_FAILURE", "ERROR"}:
        return "BEHAVIORAL_ASSERTION_FAILURE"
    return "HARNESS_OR_STARTUP_FAILURE"


def _is_failed_case(raw_case: dict[str, Any]) -> bool:
    for key in ("failure_class", "class", "result", "outcome", "status", "verdict"):
        value = raw_case.get(key)
        if isinstance(value, str) and value.strip():
            normalized = value.strip().upper()
            return normalized not in {"PASS", "OK", "SUCCESS", "SUCCEEDED", "GREEN"}
    return any(
        raw_case.get(key) is not None
        for key in ("crash", "timeout", "error_type", "signal", "oom_killed")
    )


def _sanitize_failure(
    raw_failure: dict[str, Any], max_chars: int
) -> tuple[dict[str, Any] | None, bool]:
    failure_class = _normalize_failure_class(raw_failure)
    if failure_class == "PASS":
        return None, False

    ac_id = _slug(raw_failure.get("ac_id"), max_chars)
    category = _slug(raw_failure.get("category"), max_chars)
    invariant = _slug(raw_failure.get("invariant"), max_chars)
    seam = _slug(raw_failure.get("seam"), max_chars)
    if not all((ac_id, category, invariant, seam)):
        return None, True

    source = raw_failure.get("source")
    if source not in {"concrete", "property", "concrete_or_property"}:
        source = "concrete_or_property"

    return (
        {
            "ac_id": ac_id,
            "category": category,
            "invariant": invariant,
            "seam": seam,
            "failure_class": failure_class,
            "source": source,
        },
        False,
    )


def _fail_closed_payload(
    *,
    task_id: str,
    lane: str,
    change_type: str,
    graded_head_sha: str,
    retry_budget: dict[str, Any],
    summary: dict[str, Any],
) -> dict[str, Any]:
    total = max(1, _as_int(summary.get("total_cases"), 1))
    failed = max(1, _as_int(summary.get("failed"), 1))
    payload = {
        "schema_version": "1.0",
        "task_id": task_id if SLUG_RE.match(task_id) else "redacted",
        "lane": lane,
        "change_type": change_type,
        "verdict": "FAIL",
        "graded_head_sha": graded_head_sha,
        "retry_budget": retry_budget,
        "summary": {
            "total_cases": max(total, failed),
            "passed": 0,
            "failed": failed,
            "errored": 0,
        },
        "failures": [
            {
                "ac_id": "redacted",
                "category": "redacted",
                "invariant": "sanitizer_leak_guard",
                "seam": "sanitizer",
                "failure_class": "SANITIZER_LEAK_GUARD_TRIPPED",
                "source": "concrete_or_property",
            }
        ],
    }
    return payload


def _validate_final(payload: dict[str, Any]) -> dict[str, Any]:
    result = validate_schema("oracle-grade", payload)
    if not result["valid"]:
        details = "; ".join(
            f"{error['path'] or '/'}: {error['message']}" for error in result["errors"]
        )
        raise SanitizerError(f"sanitized oracle-grade payload is invalid: {details}")
    return payload


def sanitize_grade_bundle(
    raw_bundle: Any,
    contract: dict[str, Any] | None = None,
    max_slug_chars: int = 96,
) -> dict[str, Any]:
    """Serialize a raw grading bundle into the public allowlist-only schema.

    Every non-allowlisted raw field is dropped.  Crash/error evidence is
    normalized to fixed enums.  Any unsalvageable slug or detected secret leak
    yields a schema-valid fail-closed ``SANITIZER_LEAK_GUARD_TRIPPED`` payload.
    """

    max_chars = max(32, min(int(max_slug_chars or 96), 128))
    if not isinstance(raw_bundle, dict):
        raw_bundle = {}

    lane = raw_bundle.get("lane")
    if lane not in {"fast", "standard", "high-risk"}:
        lane = contract.get("lane") if isinstance(contract, dict) else None
    if lane not in {"fast", "standard", "high-risk"}:
        lane = "standard"

    change_type = raw_bundle.get("change_type")
    if change_type not in {
        "feature",
        "bugfix",
        "refactor",
        "docs_only",
        "bootstrap",
    }:
        change_type = contract.get("change_type") if isinstance(contract, dict) else None
    if change_type not in {
        "feature",
        "bugfix",
        "refactor",
        "docs_only",
        "bootstrap",
    }:
        change_type = "feature"

    raw_task_id = raw_bundle.get("task_id")
    if raw_task_id is None and isinstance(raw_bundle.get("task"), dict):
        raw_task_id = raw_bundle["task"].get("id")
    task_id = _slug(raw_task_id, max_chars)

    graded_head_sha = _sha(
        raw_bundle.get("graded_head_sha")
        or raw_bundle.get("head_sha")
        or raw_bundle.get("graded_sha")
    )

    raw_retry = raw_bundle.get("retry_budget")
    if not isinstance(raw_retry, dict):
        raw_retry = raw_bundle.get("retries")
    if not isinstance(raw_retry, dict):
        raw_retry = {}
    used = _as_int(raw_retry.get("used", raw_bundle.get("retries_used")), 0)
    maximum = _as_int(raw_retry.get("max", raw_bundle.get("max_retries")), 0)
    remaining = _as_int(
        raw_retry.get("remaining"), max(0, maximum - used)
    )
    refunded = raw_retry.get("refunded") is True or raw_bundle.get("refunded") is True
    retry_budget = {
        "used": used,
        "max": maximum,
        "remaining": remaining,
        "refunded": refunded,
    }

    raw_cases = raw_bundle.get("cases")
    if not isinstance(raw_cases, list):
        raw_cases = raw_bundle.get("observations")
    cases = [case for case in raw_cases or [] if isinstance(case, dict)]

    raw_failures = raw_bundle.get("failures")
    failure_source: list[dict[str, Any]] = []
    if isinstance(raw_failures, list):
        failure_source.extend(item for item in raw_failures if isinstance(item, dict))
    else:
        failed_cases = raw_bundle.get("failed_cases")
        if isinstance(failed_cases, list):
            failure_source.extend(
                item for item in failed_cases if isinstance(item, dict)
            )
        else:
            failure_source.extend(case for case in cases if _is_failed_case(case))

    failures: list[dict[str, Any]] = []
    unsalvageable = False
    for raw_failure in failure_source:
        failure, broken = _sanitize_failure(raw_failure, max_chars)
        if broken:
            unsalvageable = True
            continue
        if failure is not None:
            failures.append(failure)

    raw_summary = raw_bundle.get("summary")
    if not isinstance(raw_summary, dict):
        raw_summary = raw_bundle.get("counts")
    if not isinstance(raw_summary, dict):
        raw_summary = {}
    errored = _as_int(raw_summary.get("errored"), 0)
    total = _as_int(raw_summary.get("total_cases", raw_summary.get("total")), len(cases))
    failed = _as_int(raw_summary.get("failed"), len(failures))
    passed = _as_int(raw_summary.get("passed"), max(0, total - failed - errored))
    summary = {
        "total_cases": max(total, len(cases), failed + errored),
        "passed": passed,
        "failed": failed,
        "errored": errored,
    }

    raw_verdict = raw_bundle.get("verdict")
    if not isinstance(raw_verdict, str):
        raw_verdict = raw_bundle.get("result")
    explicit_pass = isinstance(raw_verdict, str) and raw_verdict.strip().upper() in {
        "PASS",
        "GREEN",
        "SUCCESS",
        "SUCCEEDED",
    }
    explicit_fail = isinstance(raw_verdict, str) and bool(raw_verdict.strip()) and not explicit_pass

    # Fail-closed verdict derivation (SPEC.md §4.3.1):
    # PASS requires zero failures, zero unsalvageable rows, failed == 0, errored == 0,
    # and either total_cases > 0 (all passed) or explicit fast-lane docs_only PASS.
    has_nonzero_failures = bool(failures) or summary["failed"] > 0 or summary["errored"] > 0
    fast_empty_pass = lane == "fast" and change_type == "docs_only" and explicit_pass
    can_pass = (
        not unsalvageable
        and not explicit_fail
        and not has_nonzero_failures
        and (
            fast_empty_pass
            or (
                summary["total_cases"] > 0
                and summary["passed"] >= summary["total_cases"]
                and (explicit_pass or raw_verdict is None)
            )
        )
    )
    verdict = "PASS" if can_pass else "FAIL"
    if verdict == "FAIL" and not failures and not unsalvageable:
        failures.append(
            {
                "ac_id": "redacted",
                "category": "redacted",
                "invariant": "unspecified_failure",
                "seam": "grader",
                "failure_class": "HARNESS_OR_STARTUP_FAILURE",
                "source": "concrete_or_property",
            }
        )
        if summary["failed"] == 0 and summary["errored"] == 0:
            summary["failed"] = 1
            summary["total_cases"] = max(summary["total_cases"], 1)

    fail_closed_base = {
        "task_id": task_id or "redacted",
        "lane": lane,
        "change_type": change_type,
        "graded_head_sha": graded_head_sha,
        "retry_budget": retry_budget,
        "summary": summary,
    }

    if unsalvageable or task_id is None:
        return _validate_final(_fail_closed_payload(**fail_closed_base))

    payload = {
        "schema_version": "1.0",
        "task_id": task_id,
        "lane": lane,
        "change_type": change_type,
        "verdict": verdict,
        "graded_head_sha": graded_head_sha,
        "retry_budget": retry_budget,
        "summary": summary,
        "failures": failures,
    }

    secret_tokens: set[str] = set()
    exempt_tokens: set[str] = set()
    if isinstance(contract, dict):
        secret_tokens |= extract_secret_tokens(contract, declared_exempt=True)
        exempt_tokens |= extract_public_exempt_terms(contract)
    secret_tokens |= _raw_private_tokens(raw_bundle, exempt_tokens)

    leaks = check_sanitizer_leak(payload, secret_tokens, exempt_tokens)
    if leaks:
        task_id_leaked = any(item.get("path") == "/task_id" for item in leaks)
        safe_task_id = "redacted" if task_id_leaked else task_id
        return _validate_final(
            _fail_closed_payload(**{**fail_closed_base, "task_id": safe_task_id})
        )

    return _validate_final(payload)
