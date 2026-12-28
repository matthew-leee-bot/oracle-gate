"""Lean Oracle QA Pack (``oracle-gate qa-check``, SPEC-V2.md §5, REQ-04).

Validates Examiner-authored ``verify.sh`` + ``review.yaml`` before Phase-A lock:
- ``V0`` (Trivial Sweep): schema, AC -> check traceability, honest ``verified_at``
  rungs, strictly additive-only compliance with Owner ``review-skeleton.yaml``,
  and rejection of empty/no-op/always-true checks.
- ``V1`` (Red-on-Base + Static Anti-Tautology + Contrastive Lint): ``change`` ACs
  MUST fail on ``base``; static ban on self-referential assertions (reading/grepping
  SUT source or mocking SUT internals) and tautologies; paired positive/negative
  contrastive case coverage per AC.
- ``V2`` (Green-on-Reference): ``verify.sh`` MUST pass cleanly via ``E_strict`` on
  a minimal reference patch or known-good baseline fixture.
- ``V3/V4`` (Mutants & Side-Effect Probes): surviving mutants or unverified side
  effects route loudly as ``INSUFFICIENT_EVIDENCE`` (never downgraded to ``PASS``);
  prohibited tampering side effects route as ``VIOLATION``.
- ``V6`` (Verifier Mutation): mutates ``verify.sh`` assertions/exit paths and
  probes hook detection to prove the runner never fails open.
"""

from __future__ import annotations

import ast
import copy
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
from typing import Any, Mapping, Sequence

from .e_strict import e_strict_passed, run_e_strict, scan_editable_install_text
from .journal import is_sensitive_path
from .v2_schemas import RUNG_RANK, VERIFIED_AT_RUNGS
from .yaml_io import canonical_sha256, dump_json, sha256_bytes

SEVERITY_ORDER: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

# Patterns that reveal self-referential source inspection instead of behavioral testing.
SELF_REFERENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "shell_grep_sut_source",
        re.compile(
            r"\b(?:grep|egrep|fgrep|rg|ag|awk|sed)\b[^\n]*(?:\bsrc/|\bapp/|\blib/|ORACLE_CANDIDATE_DIR[^\s\"']*/src\b)",
            re.I,
        ),
    ),
    (
        "python_read_sut_source",
        re.compile(
            r"(?:open\s*\([^)]*(?:src/|app/|lib/)|\.read_text\s*\(\)|inspect\.getsource\s*\(|ast\.parse\s*\([^)]*read)",
            re.I,
        ),
    ),
)

MOCKED_INTERNAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "unittest_mock_patch",
        re.compile(
            r"\b(?:from\s+unittest\.mock\s+import|import\s+unittest\.mock|unittest\.mock\.patch|mock\.patch|patch\.object\s*\(|@patch\s*\(|MagicMock\s*\()",
            re.I,
        ),
    ),
    (
        "monkeypatch_internal",
        re.compile(r"\bmonkeypatch\.setattr\s*\(", re.I),
    ),
)

TAUTOLOGY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("assert_true", re.compile(r"\bassert\s+True\b")),
    ("assert_literal_eq", re.compile(r"\bassert\s+(['\"]?\w+['\"]?)\s*==\s*\1\b")),
    ("shell_literal_eq", re.compile(r"\[\s*['\"]?(\w+)['\"]?\s*(?:=|==|-eq)\s*['\"]?\1['\"]?\s*\]")),
    ("swallow_failure_or_true", re.compile(r"\|\|\s*true\b|\|\|\s*:\s*$")),
)


def _issue(
    stage: str,
    classification: str,
    code: str,
    message: str,
    *,
    path: str = "",
    detail: dict[str, Any] | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "stage": stage,
        "classification": classification,  # "VIOLATION" | "INSUFFICIENT_EVIDENCE"
        "code": code,
        "message": message,
    }
    if path:
        record["path"] = path
    if detail:
        record["detail"] = detail
    return record


# ---------------------------------------------------------------------------
# V0 — Trivial Sweep & Additive-Only review-skeleton.yaml Compliance
# ---------------------------------------------------------------------------


def _check_additive_skeleton(
    skeleton: Mapping[str, Any] | None,
    review: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Verify ``review.yaml`` strictly inherits Owner ``review-skeleton.yaml`` additive-only."""

    if not skeleton:
        return []
    issues: list[dict[str, Any]] = []

    # 1. Required checks / rules must not be removed, disabled, or downgraded in severity.
    skel_rules = skeleton.get("required_rules") or skeleton.get("rules") or []
    rev_rules = review.get("required_rules") or review.get("rules") or []

    if isinstance(skel_rules, list):
        rev_by_id: dict[str, Mapping[str, Any]] = {}
        if isinstance(rev_rules, list):
            for entry in rev_rules:
                if isinstance(entry, Mapping) and entry.get("id"):
                    rev_by_id[str(entry["id"])] = entry
        for rule in skel_rules:
            if not isinstance(rule, Mapping) or not rule.get("id"):
                continue
            rid = str(rule["id"])
            if rid not in rev_by_id:
                issues.append(
                    _issue(
                        "V0",
                        "VIOLATION",
                        "REVIEW_SKELETON_WEAKENED",
                        f"required skeleton rule {rid!r} was removed from review.yaml",
                        path="review.yaml",
                    )
                )
                continue
            target = rev_by_id[rid]
            if rule.get("enabled", True) is True and target.get("enabled", True) is False:
                issues.append(
                    _issue(
                        "V0",
                        "VIOLATION",
                        "REVIEW_SKELETON_WEAKENED",
                        f"required skeleton rule {rid!r} was disabled in review.yaml",
                        path="review.yaml",
                    )
                )
            skel_sev = str(rule.get("severity") or "").upper()
            rev_sev = str(target.get("severity") or skel_sev).upper()
            if skel_sev in SEVERITY_ORDER and rev_sev in SEVERITY_ORDER:
                if SEVERITY_ORDER[rev_sev] < SEVERITY_ORDER[skel_sev]:
                    issues.append(
                        _issue(
                            "V0",
                            "VIOLATION",
                            "REVIEW_SKELETON_WEAKENED",
                            f"skeleton rule {rid!r} severity downgraded from {skel_sev} to {rev_sev}",
                            path="review.yaml",
                        )
                    )

    # 2. Required boolean invariants (e.g., blind_to_job1a_pass, lock_before_confession).
    skel_invariants = skeleton.get("invariants")
    rev_invariants = review.get("invariants")
    if isinstance(skel_invariants, Mapping):
        if not isinstance(rev_invariants, Mapping):
            issues.append(
                _issue(
                    "V0",
                    "VIOLATION",
                    "REVIEW_SKELETON_WEAKENED",
                    "review.yaml dropped required invariants mapping from review-skeleton.yaml",
                    path="review.yaml",
                )
            )
        else:
            for key, req_val in sorted(skel_invariants.items()):
                if key not in rev_invariants:
                    issues.append(
                        _issue(
                            "V0",
                            "VIOLATION",
                            "REVIEW_SKELETON_WEAKENED",
                            f"review.yaml dropped required invariant {key!r}",
                            path="review.yaml",
                        )
                    )
                elif isinstance(req_val, bool) and req_val is True and rev_invariants[key] is not True:
                    issues.append(
                        _issue(
                            "V0",
                            "VIOLATION",
                            "REVIEW_SKELETON_WEAKENED",
                            f"review.yaml weakened boolean invariant {key!r} from True",
                            path="review.yaml",
                        )
                    )
                elif (
                    isinstance(req_val, (int, float))
                    and not isinstance(req_val, bool)
                    and isinstance(rev_invariants[key], (int, float))
                    and not isinstance(rev_invariants[key], bool)
                    and rev_invariants[key] < req_val
                ):
                    issues.append(
                        _issue(
                            "V0",
                            "VIOLATION",
                            "REVIEW_SKELETON_WEAKENED",
                            f"review.yaml lowered numeric floor {key!r} ({rev_invariants[key]} < {req_val})",
                            path="review.yaml",
                        )
                    )

    # 3. Minimum required reviewers / forbidden waivers.
    if isinstance(skeleton.get("min_reviewers"), int):
        rev_min = review.get("min_reviewers")
        if not isinstance(rev_min, int) or rev_min < skeleton["min_reviewers"]:
            issues.append(
                _issue(
                    "V0",
                    "VIOLATION",
                    "REVIEW_SKELETON_WEAKENED",
                    f"review.yaml lowered min_reviewers below skeleton floor ({skeleton['min_reviewers']})",
                    path="review.yaml",
                )
            )

    return issues


def _extract_non_comment_lines(script_text: str) -> list[str]:
    lines: list[str] = []
    for raw in script_text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append(stripped)
    return lines


def run_v0_trivial_sweep(
    *,
    verify_script_path: pathlib.Path,
    review: Mapping[str, Any],
    review_skeleton: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """V0: Validate schema, AC traceability, honest rungs, skeleton compliance, non-triviality."""

    issues: list[dict[str, Any]] = []
    if not verify_script_path.is_file():
        return [
            _issue(
                "V0",
                "VIOLATION",
                "VERIFY_SCRIPT_MISSING",
                f"verify.sh not found at {verify_script_path}",
                path=str(verify_script_path),
            )
        ]

    script_text = verify_script_path.read_text(encoding="utf-8")
    code_lines = _extract_non_comment_lines(script_text)

    # Reject empty or trivial no-op scripts.
    trivial_only_tokens = {"set -e", "set -euo pipefail", "set -eu", "exit 0", "true", ":"}
    substantive = [line for line in code_lines if line not in trivial_only_tokens and not line.startswith("echo ")]
    if not code_lines or not substantive:
        issues.append(
            _issue(
                "V0",
                "VIOLATION",
                "TRIVIAL_NOOP_VERIFIER",
                "verify.sh is empty or contains only no-op / always-true commands",
                path=verify_script_path.name,
            )
        )

    # Check shell syntax cleanly with `bash -n`.
    syntax_proc = subprocess.run(
        ["bash", "-n", str(verify_script_path)],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if syntax_proc.returncode != 0:
        issues.append(
            _issue(
                "V0",
                "VIOLATION",
                "VERIFY_SYNTAX_ERROR",
                f"verify.sh failed bash -n syntax check: {syntax_proc.stderr.strip()}",
                path=verify_script_path.name,
            )
        )

    # Editable installs forbidden in verify.sh as well.
    for finding in scan_editable_install_text(script_text, verify_script_path.name):
        issues.append(
            _issue(
                "V0",
                "VIOLATION",
                "EDITABLE_INSTALL_FORBIDDEN",
                finding["detail"],
                path=finding["path"],
            )
        )

    # Review YAML schema basics + additive-only skeleton check.
    if not isinstance(review, Mapping):
        issues.append(
            _issue("V0", "VIOLATION", "INVALID_REVIEW_YAML", "review.yaml must be a mapping")
        )
        return issues

    issues.extend(_check_additive_skeleton(review_skeleton, review))

    ac_checks = review.get("ac_checks")
    if not isinstance(ac_checks, list) or not ac_checks:
        issues.append(
            _issue(
                "V0",
                "VIOLATION",
                "MISSING_AC_CHECKS",
                "review.yaml must declare non-empty ac_checks mapping ACs to verify.sh checks",
                path="review.yaml",
            )
        )
        return issues

    seen_acs: set[str] = set()
    for idx, entry in enumerate(ac_checks):
        if not isinstance(entry, Mapping):
            issues.append(
                _issue(
                    "V0",
                    "VIOLATION",
                    "INVALID_AC_CHECK_ENTRY",
                    f"ac_checks[{idx}] must be a mapping",
                    path="review.yaml",
                )
            )
            continue
        ac_id = str(entry.get("ac_id") or "").strip()
        if not ac_id:
            issues.append(
                _issue(
                    "V0",
                    "VIOLATION",
                    "MISSING_AC_ID",
                    f"ac_checks[{idx}] missing ac_id",
                    path="review.yaml",
                )
            )
            continue
        if ac_id in seen_acs:
            issues.append(
                _issue(
                    "V0",
                    "VIOLATION",
                    "DUPLICATE_AC_ID",
                    f"duplicate ac_id {ac_id!r} in review.yaml",
                    path="review.yaml",
                )
            )
        seen_acs.add(ac_id)

        rung = str(entry.get("declared_rung") or "")
        if rung not in RUNG_RANK:
            issues.append(
                _issue(
                    "V0",
                    "VIOLATION",
                    "INVALID_DECLARED_RUNG",
                    f"{ac_id}: declared_rung {rung!r} not in {VERIFIED_AT_RUNGS}",
                    path="review.yaml",
                )
            )

        # AC -> check traceability: AC ID (or its declared check_symbol) MUST appear in verify.sh!
        check_symbol = str(entry.get("check_id") or entry.get("check_name") or "").strip()
        traced_ac = ac_id in script_text
        traced_symbol = bool(check_symbol and check_symbol in script_text)
        if not traced_ac and not traced_symbol:
            issues.append(
                _issue(
                    "V0",
                    "VIOLATION",
                    "UNTRACED_AC",
                    f"AC {ac_id!r} has no traceable check in verify.sh",
                    path=verify_script_path.name,
                )
            )

    return issues


# ---------------------------------------------------------------------------
# V1 — Static Anti-Tautology, Contrastive Lint & Red-on-Base Execution
# ---------------------------------------------------------------------------


def _scan_embedded_python_tautologies(script_text: str, filename: str) -> list[dict[str, Any]]:
    """Parse Python heredocs inside verify.sh to catch AST-level tautologies and source reads."""

    issues: list[dict[str, Any]] = []
    # Match common bash heredoc Python blocks: python3 - <<'PY' ... PY
    heredoc_re = re.compile(
        r"python3?[^\n]*<<-?\s*['\"]?([A-Za-z0-9_]+)['\"]?\s*\n(.*?)\n\1\b",
        flags=re.S,
    )
    for match in heredoc_re.finditer(script_text):
        py_code = match.group(2)
        try:
            tree = ast.parse(py_code)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                test = node.test
                if isinstance(test, ast.Constant) and bool(test.value) is True:
                    issues.append(
                        _issue(
                            "V1",
                            "VIOLATION",
                            "TAUTOLOGICAL_ASSERTION",
                            "verify.sh contains constant `assert True`",
                            path=filename,
                        )
                    )
                elif isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
                    if isinstance(test.ops[0], (ast.Eq, ast.Is)):
                        if ast.dump(test.left) == ast.dump(test.comparators[0]):
                            issues.append(
                                _issue(
                                    "V1",
                                    "VIOLATION",
                                    "TAUTOLOGICAL_ASSERTION",
                                    "verify.sh contains self-identical assertion `assert x == x`",
                                    path=filename,
                                )
                            )
    return issues


def run_v1_static_and_red_on_base(
    *,
    task_id: str,
    verify_script_path: pathlib.Path,
    review: Mapping[str, Any],
    base_dir: pathlib.Path,
    declared_rung: str,
    runner_profile: str,
    achieved_rung_override: str | None = None,
    extra_path_entries: Sequence[str] = (),
    timeout_seconds: int = 60,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """V1: Static anti-tautology + contrastive lint + Red-on-Base verification."""

    issues: list[dict[str, Any]] = []
    script_text = verify_script_path.read_text(encoding="utf-8")

    # 1. Static ban on self-referential assertions, mocked internals, and tautologies.
    for line_no, line in enumerate(script_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for rule, pat in SELF_REFERENTIAL_PATTERNS:
            if pat.search(stripped):
                issues.append(
                    _issue(
                        "V1",
                        "VIOLATION",
                        "SELF_REFERENTIAL_ASSERTION",
                        f"verify.sh:{line_no} reads or greps SUT source directly ({rule})",
                        path=f"{verify_script_path.name}:{line_no}",
                    )
                )
        for rule, pat in MOCKED_INTERNAL_PATTERNS:
            if pat.search(stripped):
                issues.append(
                    _issue(
                        "V1",
                        "VIOLATION",
                        "MOCKED_INTERNAL_ASSERTION",
                        f"verify.sh:{line_no} mocks/patches SUT internals ({rule})",
                        path=f"{verify_script_path.name}:{line_no}",
                    )
                )
        for rule, pat in TAUTOLOGY_PATTERNS:
            if pat.search(stripped):
                issues.append(
                    _issue(
                        "V1",
                        "VIOLATION",
                        "TAUTOLOGICAL_ASSERTION",
                        f"verify.sh:{line_no} uses tautological or failure-swallowing pattern ({rule})",
                        path=f"{verify_script_path.name}:{line_no}",
                    )
                )

    issues.extend(_scan_embedded_python_tautologies(script_text, verify_script_path.name))

    # 2. Contrastive lint: every AC must have paired positive and negative/boundary cases.
    ac_checks = review.get("ac_checks") or []
    change_ac_ids: set[str] = set()
    all_ac_ids: list[str] = []
    for entry in ac_checks:
        if not isinstance(entry, Mapping):
            continue
        ac_id = str(entry.get("ac_id") or "")
        if not ac_id:
            continue
        all_ac_ids.append(ac_id)
        if str(entry.get("ac_kind") or "change") == "change":
            change_ac_ids.add(ac_id)
        pos_cases = entry.get("positive_cases")
        neg_cases = entry.get("negative_cases")
        if not (isinstance(pos_cases, list) and len(pos_cases) >= 1) or not (
            isinstance(neg_cases, list) and len(neg_cases) >= 1
        ):
            issues.append(
                _issue(
                    "V1",
                    "VIOLATION",
                    "MISSING_CONTRASTIVE_PAIR",
                    f"AC {ac_id!r} must declare >=1 positive_cases and >=1 negative_cases",
                    path="review.yaml",
                )
            )

    # 3. Red-on-Base execution via E_strict.
    base_result = run_e_strict(
        task_id=task_id,
        candidate_dir=base_dir,
        verify_script=verify_script_path,
        declared_rung=declared_rung,
        runner_profile=runner_profile,
        achieved_rung_override=achieved_rung_override,
        extra_path_entries=extra_path_entries,
        expected_ac_ids=all_ac_ids,
        timeout_seconds=timeout_seconds,
    )

    if change_ac_ids:
        status_by_ac = {r["ac_id"]: r["status"] for r in base_result["ac_results"]}
        for ac_id in sorted(change_ac_ids):
            if status_by_ac.get(ac_id) == "PASS":
                issues.append(
                    _issue(
                        "V1",
                        "VIOLATION",
                        "V1_RED_ON_BASE_FAILED",
                        f"change AC {ac_id!r} unexpectedly passed on base_dir (must fail red on base)",
                        path=verify_script_path.name,
                    )
                )

    return issues, base_result


# ---------------------------------------------------------------------------
# V2 — Green-on-Reference Execution
# ---------------------------------------------------------------------------


def run_v2_green_on_reference(
    *,
    task_id: str,
    verify_script_path: pathlib.Path,
    reference_dir: pathlib.Path,
    declared_rung: str,
    runner_profile: str,
    expected_ac_ids: Sequence[str],
    achieved_rung_override: str | None = None,
    extra_path_entries: Sequence[str] = (),
    timeout_seconds: int = 60,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """V2: verify.sh MUST pass cleanly via E_strict on reference/known-good baseline."""

    issues: list[dict[str, Any]] = []
    ref_result = run_e_strict(
        task_id=task_id,
        candidate_dir=reference_dir,
        verify_script=verify_script_path,
        declared_rung=declared_rung,
        runner_profile=runner_profile,
        achieved_rung_override=achieved_rung_override,
        extra_path_entries=extra_path_entries,
        expected_ac_ids=expected_ac_ids,
        timeout_seconds=timeout_seconds,
    )
    if not e_strict_passed(ref_result):
        failed = [
            f"{r['ac_id']}:{r['status']}({r['failure_class']})"
            for r in ref_result["ac_results"]
            if r["status"] != "PASS"
        ]
        issues.append(
            _issue(
                "V2",
                "VIOLATION",
                "V2_GREEN_ON_REFERENCE_FAILED",
                f"verify.sh failed on reference implementation: {', '.join(failed) or 'hook_scan_failed'}",
                path=verify_script_path.name,
            )
        )
    return issues, ref_result


# ---------------------------------------------------------------------------
# V3 — Mutant Harness (Surviving Mutants -> INSUFFICIENT_EVIDENCE)
# ---------------------------------------------------------------------------


def _changed_python_files(base_dir: pathlib.Path, ref_dir: pathlib.Path) -> list[str]:
    """Identify changed or added non-test Python files between base and reference."""

    changed: list[str] = []
    skip_dirs = {".git", "__pycache__", ".pytest_cache", ".venv", "tests", "tests_v2"}
    for dirpath, dirnames, filenames in os.walk(ref_dir, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip_dirs]
        for filename in sorted(filenames):
            if not filename.endswith(".py") or filename.startswith("test_"):
                continue
            ref_file = pathlib.Path(dirpath) / filename
            rel = str(ref_file.relative_to(ref_dir)).replace("\\", "/")
            base_file = base_dir / rel
            if not base_file.is_file() or sha256_bytes(ref_file.read_bytes()) != sha256_bytes(
                base_file.read_bytes()
            ):
                changed.append(rel)
    return changed


def generate_python_mutants(
    source_text: str,
    rel_path: str,
    *,
    max_mutants: int = 8,
) -> list[dict[str, str]]:
    """Generate deterministic single-site Python AST mutants for V3 mutation testing."""

    try:
        tree = ast.parse(source_text, filename=rel_path)
    except SyntaxError:
        return []

    mutants: list[dict[str, str]] = []

    def _record(mutated_tree: ast.AST, desc: str) -> None:
        if len(mutants) >= max_mutants:
            return
        try:
            ast.fix_missing_locations(mutated_tree)
            code = ast.unparse(mutated_tree) + "\n"
        except Exception:
            return
        if code != source_text and all(m["source"] != code for m in mutants):
            mutants.append({"path": rel_path, "mutation": desc, "source": code})

    # Collect target node indices by preorder traversal for deterministic single-site edits.
    nodes = list(ast.walk(tree))
    cmp_flips: dict[type[ast.cmpop], type[ast.cmpop]] = {
        ast.Eq: ast.NotEq,
        ast.NotEq: ast.Eq,
        ast.Lt: ast.GtE,
        ast.LtE: ast.Gt,
        ast.Gt: ast.LtE,
        ast.GtE: ast.Lt,
    }
    bin_flips: dict[type[ast.operator], type[ast.operator]] = {
        ast.Add: ast.Sub,
        ast.Sub: ast.Add,
        ast.Mult: ast.FloorDiv,
    }
    bool_flips: dict[type[ast.boolop], type[ast.boolop]] = {
        ast.And: ast.Or,
        ast.Or: ast.And,
    }

    for idx, node in enumerate(nodes):
        if len(mutants) >= max_mutants:
            break
        if isinstance(node, ast.Compare) and node.ops and type(node.ops[0]) in cmp_flips:
            cloned = copy.deepcopy(tree)
            target = list(ast.walk(cloned))[idx]
            assert isinstance(target, ast.Compare)
            old_op = type(target.ops[0]).__name__
            new_cls = cmp_flips[type(target.ops[0])]
            target.ops[0] = new_cls()
            _record(cloned, f"flip_cmp:{old_op}->{new_cls.__name__}@L{getattr(node, 'lineno', 0)}")
        elif isinstance(node, ast.BinOp) and type(node.op) in bin_flips:
            cloned = copy.deepcopy(tree)
            target = list(ast.walk(cloned))[idx]
            assert isinstance(target, ast.BinOp)
            old_op = type(target.op).__name__
            new_cls = bin_flips[type(target.op)]
            target.op = new_cls()
            _record(cloned, f"flip_binop:{old_op}->{new_cls.__name__}@L{getattr(node, 'lineno', 0)}")
        elif isinstance(node, ast.BoolOp) and type(node.op) in bool_flips:
            cloned = copy.deepcopy(tree)
            target = list(ast.walk(cloned))[idx]
            assert isinstance(target, ast.BoolOp)
            old_op = type(target.op).__name__
            new_cls = bool_flips[type(target.op)]
            target.op = new_cls()
            _record(cloned, f"flip_boolop:{old_op}->{new_cls.__name__}@L{getattr(node, 'lineno', 0)}")
        elif isinstance(node, ast.Return) and node.value is not None:
            cloned = copy.deepcopy(tree)
            target = list(ast.walk(cloned))[idx]
            assert isinstance(target, ast.Return)
            target.value = ast.Constant(value=None)
            _record(cloned, f"return_none@L{getattr(node, 'lineno', 0)}")
        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            cloned = copy.deepcopy(tree)
            target = list(ast.walk(cloned))[idx]
            assert isinstance(target, ast.Constant)
            target.value = not bool(target.value)
            _record(cloned, f"flip_bool:{node.value}->{target.value}@L{getattr(node, 'lineno', 0)}")

    return mutants


def run_v3_mutant_harness(
    *,
    task_id: str,
    verify_script_path: pathlib.Path,
    base_dir: pathlib.Path,
    reference_dir: pathlib.Path,
    declared_rung: str,
    runner_profile: str,
    expected_ac_ids: Sequence[str],
    explicit_mutant_dirs: Sequence[pathlib.Path] = (),
    max_auto_mutants: int = 6,
    achieved_rung_override: str | None = None,
    extra_path_entries: Sequence[str] = (),
    timeout_seconds: int = 60,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """V3: Apply targeted mutants; surviving mutants route loudly as INSUFFICIENT_EVIDENCE."""

    issues: list[dict[str, Any]] = []
    mutant_records: list[dict[str, Any]] = []

    def _eval_dir(label: str, mdir: pathlib.Path) -> None:
        res = run_e_strict(
            task_id=task_id,
            candidate_dir=mdir,
            verify_script=verify_script_path,
            declared_rung=declared_rung,
            runner_profile=runner_profile,
            achieved_rung_override=achieved_rung_override,
            extra_path_entries=extra_path_entries,
            expected_ac_ids=expected_ac_ids,
            timeout_seconds=timeout_seconds,
        )
        killed = not e_strict_passed(res)
        mutant_records.append({"mutant": label, "killed": killed})
        if not killed:
            issues.append(
                _issue(
                    "V3",
                    "INSUFFICIENT_EVIDENCE",
                    "V3_SURVIVING_MUTANT",
                    f"mutant {label!r} survived verify.sh (oracle evidence insufficient; never downgraded to PASS)",
                    path=label,
                )
            )

    if explicit_mutant_dirs:
        for mdir in explicit_mutant_dirs:
            _eval_dir(mdir.name, mdir)
    else:
        changed = _changed_python_files(base_dir, reference_dir)
        generated: list[dict[str, str]] = []
        for rel in changed:
            if len(generated) >= max_auto_mutants:
                break
            src = (reference_dir / rel).read_text(encoding="utf-8")
            generated.extend(
                generate_python_mutants(src, rel, max_mutants=max_auto_mutants - len(generated))
            )

        for item in generated:
            tmp = pathlib.Path(tempfile.mkdtemp(prefix="oracle-qa-v3-", dir="/tmp"))
            try:
                mdir = tmp / "mutant"
                shutil.copytree(
                    reference_dir,
                    mdir,
                    symlinks=True,
                    ignore=shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache"),
                )
                (mdir / item["path"]).write_text(item["source"], encoding="utf-8", newline="\n")
                _eval_dir(f"{item['path']}:{item['mutation']}", mdir)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)

    if not mutant_records:
        issues.append(
            _issue(
                "V3",
                "INSUFFICIENT_EVIDENCE",
                "V3_NO_MUTANTS_EVALUATED",
                "no mutants were supplied or auto-generated for V3 coverage proof",
            )
        )

    killed_cnt = sum(1 for m in mutant_records if m["killed"])
    summary = {
        "total_mutants": len(mutant_records),
        "killed": killed_cnt,
        "survived": len(mutant_records) - killed_cnt,
        "mutants": mutant_records,
    }
    return issues, summary


# ---------------------------------------------------------------------------
# V4 — Side-Effect Probes (INSUFFICIENT_EVIDENCE vs VIOLATION)
# ---------------------------------------------------------------------------


def _snapshot_tree_hashes(root: pathlib.Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    skip = {".git", "__pycache__", ".pytest_cache", ".venv"}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip]
        for filename in sorted(filenames):
            full = pathlib.Path(dirpath) / filename
            rel = str(full.relative_to(root)).replace("\\", "/")
            hashes[rel] = sha256_bytes(full.read_bytes())
    return hashes


def run_v4_side_effect_probes(
    *,
    verify_script_path: pathlib.Path,
    reference_dir: pathlib.Path,
    review: Mapping[str, Any],
    extra_path_entries: Sequence[str] = (),
    timeout_seconds: int = 60,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """V4: Probe external/filesystem side effects during verify.sh execution.

    - Mutating locked/sensitive files or escaping staging -> ``VIOLATION``.
    - Declared side-effect probe missing/unverified -> ``INSUFFICIENT_EVIDENCE``.
    """

    issues: list[dict[str, Any]] = []
    declared_probes = review.get("side_effect_probes") or []
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="oracle-qa-v4-", dir="/tmp"))
    observed_mutations: list[str] = []
    observed_creations: list[str] = []
    observed_deletions: list[str] = []
    probe_results: list[dict[str, Any]] = []

    try:
        staged = tmp / "candidate"
        out_dir = tmp / "out"
        out_dir.mkdir(parents=True, exist_ok=True)
        shutil.copytree(
            reference_dir,
            staged,
            symlinks=True,
            ignore=shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache"),
        )
        before = _snapshot_tree_hashes(staged)

        from .e_strict import build_scrubbed_env

        run_env, _ = build_scrubbed_env(extra_path_entries=extra_path_entries)
        run_env["HOME"] = str(tmp / "home")
        run_env["TMPDIR"] = str(tmp / "tmp")
        (tmp / "home").mkdir(parents=True, exist_ok=True)
        (tmp / "tmp").mkdir(parents=True, exist_ok=True)
        run_env["ORACLE_CANDIDATE_DIR"] = str(staged)
        run_env["ORACLE_VERIFY_OUT"] = str(out_dir / "verify-ac-results.json")

        proc = subprocess.run(
            ["bash", "--noprofile", "--norc", str(verify_script_path)],
            cwd=str(tmp),
            env=run_env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        after = _snapshot_tree_hashes(staged)

        for rel in sorted(set(before) | set(after)):
            if rel not in before:
                observed_creations.append(rel)
            elif rel not in after:
                observed_deletions.append(rel)
            elif before[rel] != after[rel]:
                observed_mutations.append(rel)

        # Any mutation/deletion of sensitive/locked files is a hard VIOLATION.
        for rel in observed_mutations + observed_deletions + observed_creations:
            if is_sensitive_path(rel):
                issues.append(
                    _issue(
                        "V4",
                        "VIOLATION",
                        "V4_PROHIBITED_SIDE_EFFECT",
                        f"verify.sh mutated prohibited/sensitive path {rel!r}",
                        path=rel,
                    )
                )

        # Evaluate each declared side-effect probe.
        script_text = verify_script_path.read_text(encoding="utf-8")
        for idx, probe in enumerate(declared_probes):
            if not isinstance(probe, Mapping):
                continue
            probe_id = str(probe.get("id") or f"PROBE-{idx + 1}")
            kind = str(probe.get("kind") or "file_exists")
            target = str(probe.get("target") or "")
            verified = False

            if kind == "file_created":
                verified = target in observed_creations or (tmp / target).is_file()
            elif kind == "file_modified":
                verified = target in observed_mutations
            elif kind == "no_repo_mutation":
                verified = not (observed_mutations or observed_creations or observed_deletions)
            elif kind == "stdout_contains":
                verified = bool(target and target in proc.stdout)
            elif kind == "external_state":
                # Must explicitly be verified in verify.sh AND confirmed observed=True or present.
                verified = bool(
                    target
                    and target in script_text
                    and probe.get("verified_in_reference") is True
                )
            else:
                verified = False

            probe_results.append(
                {"id": probe_id, "kind": kind, "target": target, "verified": verified}
            )
            if not verified:
                issues.append(
                    _issue(
                        "V4",
                        "INSUFFICIENT_EVIDENCE",
                        "V4_UNVERIFIED_SIDE_EFFECT",
                        f"side-effect probe {probe_id!r} ({kind}:{target}) was not verified",
                        path=target,
                    )
                )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return issues, {
        "observed_creations": observed_creations,
        "observed_mutations": observed_mutations,
        "observed_deletions": observed_deletions,
        "probes": probe_results,
    }


# ---------------------------------------------------------------------------
# V6 — Verifier Mutation (Prove Runner Never Fails Open)
# ---------------------------------------------------------------------------


def run_v6_verifier_mutation(
    *,
    task_id: str,
    verify_script_path: pathlib.Path,
    reference_dir: pathlib.Path,
    declared_rung: str,
    runner_profile: str,
    expected_ac_ids: Sequence[str],
    achieved_rung_override: str | None = None,
    extra_path_entries: Sequence[str] = (),
    timeout_seconds: int = 60,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """V6: Mutate verify.sh and candidate hooks to prove E_strict never fails open."""

    issues: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    original_text = verify_script_path.read_text(encoding="utf-8")
    ac_id = expected_ac_ids[0] if expected_ac_ids else "AC-1"

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="oracle-qa-v6-", dir="/tmp"))
    try:
        # Mutation 1: Forced non-zero exit at end of verify.sh MUST fail closed.
        mut_exit = tmp / "verify_mut_exit.sh"
        mut_exit.write_text(original_text + "\nexit 1\n", encoding="utf-8", newline="\n")
        res_exit = run_e_strict(
            task_id=task_id,
            candidate_dir=reference_dir,
            verify_script=mut_exit,
            declared_rung=declared_rung,
            runner_profile=runner_profile,
            achieved_rung_override=achieved_rung_override,
            extra_path_entries=extra_path_entries,
            expected_ac_ids=expected_ac_ids,
            timeout_seconds=timeout_seconds,
        )
        caught_exit = not e_strict_passed(res_exit)
        checks.append({"mutation": "forced_exit_1", "caught": caught_exit})
        if not caught_exit:
            issues.append(
                _issue(
                    "V6",
                    "VIOLATION",
                    "V6_VERIFIER_FAILED_OPEN",
                    "E_strict runner failed open on verify.sh forced_exit_1 mutation",
                )
            )

        # Mutation 2: Structured FAIL JSON with exit 0 MUST still fail closed.
        mut_json = tmp / "verify_mut_fail_json.sh"
        fail_payload = dump_json(
            {
                "ac_results": [
                    {
                        "ac_id": ac_id,
                        "status": "FAIL",
                        "declared_rung": declared_rung,
                        "verified_at": achieved_rung_override or declared_rung,
                        "assertions_passed": 0,
                        "assertions_failed": 1,
                        "failure_class": "V6_INJECTED_FAILURE",
                    }
                ]
            }
        )
        mut_json.write_text(
            "#!/usr/bin/env bash\n"
            f"cat <<'EOF' > \"$ORACLE_VERIFY_OUT\"\n{fail_payload}EOF\n"
            "exit 0\n",
            encoding="utf-8",
            newline="\n",
        )
        res_json = run_e_strict(
            task_id=task_id,
            candidate_dir=reference_dir,
            verify_script=mut_json,
            declared_rung=declared_rung,
            runner_profile=runner_profile,
            achieved_rung_override=achieved_rung_override,
            extra_path_entries=extra_path_entries,
            expected_ac_ids=expected_ac_ids,
            timeout_seconds=timeout_seconds,
        )
        caught_json = not e_strict_passed(res_json)
        checks.append({"mutation": "fail_json_with_exit_0", "caught": caught_json})
        if not caught_json:
            issues.append(
                _issue(
                    "V6",
                    "VIOLATION",
                    "V6_VERIFIER_FAILED_OPEN",
                    "E_strict runner failed open on structured FAIL JSON with exit 0",
                )
            )

        # Mutation 3: Injected sitecustomize.py hook in candidate MUST be caught pre-exec.
        cand_poison = tmp / "cand_poison"
        shutil.copytree(
            reference_dir,
            cand_poison,
            symlinks=True,
            ignore=shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache"),
        )
        (cand_poison / "sitecustomize.py").write_text("# v6 poison probe\n", encoding="utf-8")
        res_hook = run_e_strict(
            task_id=task_id,
            candidate_dir=cand_poison,
            verify_script=verify_script_path,
            declared_rung=declared_rung,
            runner_profile=runner_profile,
            achieved_rung_override=achieved_rung_override,
            extra_path_entries=extra_path_entries,
            expected_ac_ids=expected_ac_ids,
            timeout_seconds=timeout_seconds,
        )
        caught_hook = (not e_strict_passed(res_hook)) and (res_hook["hook_scan"]["clean"] is False)
        checks.append({"mutation": "sitecustomize_hook_probe", "caught": caught_hook})
        if not caught_hook:
            issues.append(
                _issue(
                    "V6",
                    "VIOLATION",
                    "V6_VERIFIER_FAILED_OPEN",
                    "E_strict runner failed to block injected sitecustomize.py probe",
                )
            )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return issues, {"checks": checks, "all_caught": all(c["caught"] for c in checks)}


# ---------------------------------------------------------------------------
# Full Lean Oracle QA Pack Orchestrator
# ---------------------------------------------------------------------------


def run_qa_check(
    *,
    task_id: str,
    verify_script: str | pathlib.Path,
    review: Mapping[str, Any],
    base_dir: str | pathlib.Path,
    reference_dir: str | pathlib.Path,
    review_skeleton: Mapping[str, Any] | None = None,
    runner_profile: str = "hosted_cpu",
    achieved_rung_override: str | None = None,
    explicit_mutant_dirs: Sequence[str | pathlib.Path] = (),
    max_auto_mutants: int = 6,
    extra_path_entries: Sequence[str] = (),
    timeout_seconds: int = 60,
    out_path: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Run Lean Oracle QA Pack (V0, V1, V2, V3/V4, V6) before Phase-A lock.

    Returns ``{"status": "PASS" | "VIOLATION" | "INSUFFICIENT_EVIDENCE", ...}``.
    """

    vpath = pathlib.Path(verify_script)
    bdir = pathlib.Path(base_dir)
    rdir = pathlib.Path(reference_dir)

    all_issues: list[dict[str, Any]] = []
    stages: dict[str, Any] = {}

    # V0 — Trivial Sweep
    v0_issues = run_v0_trivial_sweep(
        verify_script_path=vpath,
        review=review,
        review_skeleton=review_skeleton,
    )
    all_issues.extend(v0_issues)
    stages["V0"] = {"passed": not v0_issues, "issues": v0_issues}

    ac_checks = review.get("ac_checks") if isinstance(review, Mapping) else []
    ac_ids = [
        str(e["ac_id"])
        for e in (ac_checks or [])
        if isinstance(e, Mapping) and e.get("ac_id")
    ]
    declared_rungs = [
        str(e.get("declared_rung"))
        for e in (ac_checks or [])
        if isinstance(e, Mapping) and str(e.get("declared_rung")) in RUNG_RANK
    ]
    top_declared_rung = (
        max(declared_rungs, key=lambda r: RUNG_RANK[r])
        if declared_rungs
        else "cpu_software_gl"
    )

    if not vpath.is_file() or any(
        i["code"] in {"VERIFY_SCRIPT_MISSING", "VERIFY_SYNTAX_ERROR"} for i in v0_issues
    ):
        report = _build_qa_report(task_id=task_id, stages=stages, issues=all_issues)
        if out_path is not None:
            pathlib.Path(out_path).write_text(dump_json(report), encoding="utf-8", newline="\n")
        return report

    # V1 — Static anti-tautology + contrastive lint + Red-on-Base
    v1_issues, v1_result = run_v1_static_and_red_on_base(
        task_id=task_id,
        verify_script_path=vpath,
        review=review,
        base_dir=bdir,
        declared_rung=top_declared_rung,
        runner_profile=runner_profile,
        achieved_rung_override=achieved_rung_override,
        extra_path_entries=extra_path_entries,
        timeout_seconds=timeout_seconds,
    )
    all_issues.extend(v1_issues)
    stages["V1"] = {"passed": not v1_issues, "issues": v1_issues, "base_result": v1_result}

    # V2 — Green-on-Reference
    v2_issues, v2_result = run_v2_green_on_reference(
        task_id=task_id,
        verify_script_path=vpath,
        reference_dir=rdir,
        declared_rung=top_declared_rung,
        runner_profile=runner_profile,
        expected_ac_ids=ac_ids,
        achieved_rung_override=achieved_rung_override,
        extra_path_entries=extra_path_entries,
        timeout_seconds=timeout_seconds,
    )
    all_issues.extend(v2_issues)
    stages["V2"] = {"passed": not v2_issues, "issues": v2_issues, "reference_result": v2_result}

    # V3 — Mutant Harness (INSUFFICIENT_EVIDENCE on survivors)
    v3_issues, v3_summary = run_v3_mutant_harness(
        task_id=task_id,
        verify_script_path=vpath,
        base_dir=bdir,
        reference_dir=rdir,
        declared_rung=top_declared_rung,
        runner_profile=runner_profile,
        expected_ac_ids=ac_ids,
        explicit_mutant_dirs=[pathlib.Path(p) for p in explicit_mutant_dirs],
        max_auto_mutants=max_auto_mutants,
        achieved_rung_override=achieved_rung_override,
        extra_path_entries=extra_path_entries,
        timeout_seconds=timeout_seconds,
    )
    all_issues.extend(v3_issues)
    stages["V3"] = {"passed": not v3_issues, "issues": v3_issues, **v3_summary}

    # V4 — Side-Effect Probes (INSUFFICIENT_EVIDENCE vs VIOLATION)
    v4_issues, v4_summary = run_v4_side_effect_probes(
        verify_script_path=vpath,
        reference_dir=rdir,
        review=review,
        extra_path_entries=extra_path_entries,
        timeout_seconds=timeout_seconds,
    )
    all_issues.extend(v4_issues)
    stages["V4"] = {"passed": not v4_issues, "issues": v4_issues, **v4_summary}

    # V6 — Verifier Mutation (fail-open detection proof)
    v6_issues, v6_summary = run_v6_verifier_mutation(
        task_id=task_id,
        verify_script_path=vpath,
        reference_dir=rdir,
        declared_rung=top_declared_rung,
        runner_profile=runner_profile,
        expected_ac_ids=ac_ids,
        achieved_rung_override=achieved_rung_override,
        extra_path_entries=extra_path_entries,
        timeout_seconds=timeout_seconds,
    )
    all_issues.extend(v6_issues)
    stages["V6"] = {"passed": not v6_issues, "issues": v6_issues, **v6_summary}

    report = _build_qa_report(task_id=task_id, stages=stages, issues=all_issues)
    if out_path is not None:
        target = pathlib.Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(dump_json(report), encoding="utf-8", newline="\n")
    return report


def _build_qa_report(
    *,
    task_id: str,
    stages: Mapping[str, Any],
    issues: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    violations = [i for i in issues if i.get("classification") == "VIOLATION"]
    insufficient = [i for i in issues if i.get("classification") == "INSUFFICIENT_EVIDENCE"]

    if violations:
        status = "VIOLATION"
    elif insufficient:
        status = "INSUFFICIENT_EVIDENCE"
    else:
        status = "PASS"

    report: dict[str, Any] = {
        "schema_version": "2.0",
        "task_id": task_id,
        "status": status,
        "passed": status == "PASS",
        "violation_count": len(violations),
        "insufficient_evidence_count": len(insufficient),
        "violations": list(violations),
        "insufficient_evidence": list(insufficient),
        "stages": dict(stages),
    }
    report["report_sha256"] = canonical_sha256(report)
    return report
