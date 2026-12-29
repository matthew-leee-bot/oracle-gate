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
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import tokenize
from typing import Any, Mapping, Sequence

from .e_strict import (
    SHELL_STARTUP_FILENAMES,
    _assert_safe_git_config,
    _checkout_git_commit,
    _collect_conftest_hashes,
    _scan_config_file_smuggling,
    build_scrubbed_env,
    e_strict_passed,
    run_e_strict,
    scan_editable_install_text,
    scan_startup_hooks,
)
from .journal import is_sensitive_path
from .locked_paths import SAFE_GIT_FLAGS
from .v2_schemas import RUNG_RANK, VERIFIED_AT_RUNGS
from .yaml_io import canonical_sha256, dump_json, load_structured_file, sha256_bytes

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
            r"(?:\b(?:grep|egrep|fgrep|rg|ag|awk|sed)\b[^\n]*(?:\bsrc/|\bapp/|\blib/|ORACLE_CANDIDATE_DIR|\$REPO_DIR|\$REPO_ROOT|\$1\b|\$\{1\}|\.(?:py|js|ts|go|rs)\b|\s\.(?:\s|$))"
            r"|\bcat\s+[^\n]*(?:\bsrc/|\bapp/|\blib/|\.(?:py|js|ts|go|rs)\b)"
            r"|\bfind\b[^\n]*-exec\s+(?:grep|egrep|fgrep|rg|awk|sed)\b"
            r"|\bgit\s+(?:grep|diff|show|log)\b)",
            re.I,
        ),
    ),
    (
        "python_read_sut_source",
        re.compile(
            r"(?:Path\s*\([^)]*(?:\bsrc/|\bapp/|\blib/|\.(?:py|js|ts|go|rs)\b|__file__|spec\.origin)[^)]*\)\.(?:read(?:_text|_bytes)?|open)\s*\("
            r"|(?:io\.|codecs\.|tokenize\.)?open\s*\([^)]*(?:\bsrc/|\bapp/|\blib/|\.(?:py|js|ts|go|rs)\b|__file__|spec\.origin)(?![^)]*['\"][wax])[^)]*\)"
            r"|(?:['\"](?:src|app|lib)['\"]|\.(?:py|js|ts|go|rs)['\"]|__file__|spec\.origin)[^\n]*\.(?:read(?:_text|_bytes)?|open)\s*\("
            r"|\binspect\.getsource(?:lines)?\s*\(|\bfrom\s+inspect\s+import\b[^\n]*\bgetsource(?:lines)?\b|\binspect\.get(?:source)?file\s*\("
            r"|\blinecache\.getlines\s*\(|\.__code__\b|\bast\.parse\s*\([^)]*read)",
            re.I,
        ),
    ),
)

MOCKED_INTERNAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "unittest_mock_patch",
        re.compile(
            r"\b(?:from\s+unittest\.mock\s+import|from\s+unittest\s+import\s+mock|import\s+unittest\.mock|unittest\.mock\.patch|mock\.patch|mocker\.(?:patch|spy)|patch\.object\s*\(|@patch\s*\(|(?:mock\.)?(?:Magic)?Mock\s*\()",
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
    (
        "assert_literal_eq",
        re.compile(
            r"\bassert\s+(?:(\d+(?:\.\d+)?)\s*==\s*\1|(['\"][^'\"]*['\"])\s*==\s*\2|(True|False|None)\s*==\s*\3)(?:\s*(?:#|$|;|,|\)|:))"
        ),
    ),
    ("shell_literal_eq", re.compile(r"\[\[?\s*['\"]?(\w+)['\"]?\s*(?:=|==|-eq)\s*['\"]?\1['\"]?\s*\]\]?")),
    ("swallow_failure_or_true", re.compile(r"\|\|\s*true\b|\|\|\s*:\s*$")),
)

_CLEANUP_SWALLOW_RE = re.compile(r"^\s*(?:rm|rmdir|mkdir|pkill|kill|trap)\b")

_BOILERPLATE_SHELL_LINE_RE = re.compile(
    r"^(?:set\s+-[-+a-zA-Z0-9\s]+|shopt\s+[^\n]+|export\s+[A-Za-z_][A-Za-z0-9_]*=[^\n]*|"
    r"[A-Za-z_][A-Za-z0-9_]*=[^\n]*|cd\s+[^\n]+|pwd|echo(?:\s+[^\n]*)?|printf\s+[^\n]+|true|:|exit\s+0|sleep\s+\d+(?:\.\d+)?)$"
)

_ALWAYS_FAIL_SHELL_LINE_RE = re.compile(
    r"^(?:(?:exec\s+|command\s+)?(?:/(?:usr/)?bin/)?false|exit\s+-?[1-9]\d*|return\s+-?[1-9]\d*)$"
)

_ALWAYS_TRUE_SHELL_CMD_RE = re.compile(
    r"^(?:true|:|echo(?:\s+[^\n]*)?|printf\s+[^\n]+|cd\s+[^\n]+|pwd|export\s+[A-Za-z_][A-Za-z0-9_]*=[^\n]*|[A-Za-z_][A-Za-z0-9_]*=[^\n]*)$"
)


def _strip_shell_inline_comment(line: str) -> str:
    """Strip a trailing shell `# ...` comment outside single/double quotes."""

    in_sq = False
    in_dq = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_sq:
            escaped = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx].rstrip()
    return line.strip()


def _split_shell_semicolons(line: str) -> list[str]:
    """Split a shell line on top-level `;` outside quotes/subshells."""

    parts: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    escaped = False
    paren_depth = 0
    for ch in line:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and not in_sq:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
        elif not in_sq and not in_dq:
            if ch == "(":
                paren_depth += 1
                buf.append(ch)
            elif ch == ")":
                paren_depth = max(0, paren_depth - 1)
                buf.append(ch)
            elif ch == ";" and paren_depth == 0:
                seg = "".join(buf).strip()
                if seg:
                    parts.append(seg)
                buf = []
            else:
                buf.append(ch)
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _is_always_false_shell_test(line: str) -> bool:
    """Detect unconditional constant always-false shell test brackets/expressions."""

    line = _strip_shell_inline_comment(line)
    # `[ 1 -eq 2 ]`, `[[ 1 -eq 2 ]]`, `test 1 -eq 2`, `[ "a" = "b" ]`, `(( 1 == 2 ))`, `[ -z "x" ]`, `[ -n "" ]`
    m_num = re.fullmatch(
        r"(?:\[\[?|test)\s+['\"]?(-?\d+)['\"]?\s+(-eq|-ne|-lt|-le|-gt|-ge|==|=|!=)\s+['\"]?(-?\d+)['\"]?(?:\s*\]\]?)?",
        line,
    )
    if m_num:
        a, op, b = int(m_num.group(1)), m_num.group(2), int(m_num.group(3))
        if op in {"-eq", "=", "=="}:
            return a != b
        if op in {"-ne", "!="}:
            return a == b
        if op == "-lt":
            return not (a < b)
        if op == "-le":
            return not (a <= b)
        if op == "-gt":
            return not (a > b)
        if op == "-ge":
            return not (a >= b)
    m_str = re.fullmatch(
        r"(?:\[\[?|test)\s+(['\"])([^'\"]*)\1\s*(=|==|!=)\s*(['\"])([^'\"]*)\4(?:\s*\]\]?)?",
        line,
    )
    if m_str:
        s1, op, s2 = m_str.group(2), m_str.group(3), m_str.group(5)
        return (s1 != s2) if op in {"=", "=="} else (s1 == s2)
    m_unary = re.fullmatch(
        r"(?:\[\[?|test)\s+(-z|-n)\s+(['\"])([^'\"]*)\2(?:\s*\]\]?)?",
        line,
    )
    if m_unary:
        flag, val = m_unary.group(1), m_unary.group(3)
        if "$" not in val and "`" not in val:
            return (len(val) > 0) if flag == "-z" else (len(val) == 0)
    m_arith = re.fullmatch(r"\(\(\s*(-?\d+)\s*(==|!=|<|<=|>|>=)\s*(-?\d+)\s*\)\)", line)
    if m_arith:
        a, op, b = int(m_arith.group(1)), m_arith.group(2), int(m_arith.group(3))
        return not {
            "==": a == b,
            "!=": a != b,
            "<": a < b,
            "<=": a <= b,
            ">": a > b,
            ">=": a >= b,
        }[op]
    return False


def _shell_segment_is_unconditional_fail(seg: str) -> bool:
    """Check one top-level semicolon-delimited shell command segment for unconditional fail."""

    s = _strip_shell_inline_comment(seg)
    if not s:
        return False
    if _ALWAYS_FAIL_SHELL_LINE_RE.match(s) or _is_always_false_shell_test(s):
        return True
    # Catch `sh -c "exit 1"` / `bash -c 'false'`
    m_shc = re.fullmatch(r"(?:(?:ba)?sh)\s+-c\s+(['\"])(.*?)\1", s)
    if m_shc:
        sub_lines = [ln.strip() for ln in m_shc.group(2).splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if _has_unconditional_shell_always_fail(sub_lines):
            return True
    # Catch `echo "fail" >&2 && exit 1`, `true && exit 1`, `false || exit 1`
    if "&&" in s and "||" not in s:
        lhs_and, rhs_and = s.rsplit("&&", 1)
        lhs_clean = re.sub(r"\s+\d*>&\d+|\s+>/dev/null", "", lhs_and).strip()
        if _ALWAYS_TRUE_SHELL_CMD_RE.match(lhs_clean) and _shell_segment_is_unconditional_fail(rhs_and.strip()):
            return True
    if "||" in s and "&&" not in s:
        lhs_or, rhs_or = s.split("||", 1)
        if _shell_segment_is_unconditional_fail(lhs_or.strip()) and _shell_segment_is_unconditional_fail(rhs_or.strip()):
            return True
    return False


def _has_unconditional_shell_always_fail(code_lines: Sequence[str]) -> bool:
    """Return True if shell script unconditionally executes `false`, `exit <nonzero>`, or always-false test."""

    # Track nesting depth of conditional/control blocks (if/case/for/while/until/function/{ ... }),
    # skip heredoc bodies, and respect earlier conditional `exit 0` / `return 0` exits so
    # `if check_ok; then exit 0; fi; exit 1` is NOT falsely flagged!
    depth = 0
    saw_conditional_success_exit = False
    in_heredoc_delim: str | None = None
    heredoc_start_re = re.compile(r"<<-?\s*['\"]?([A-Za-z0-9_]+)['\"]?")

    for raw_line in code_lines:
        if in_heredoc_delim is not None:
            if raw_line.strip() == in_heredoc_delim:
                in_heredoc_delim = None
            continue
        hm = heredoc_start_re.search(raw_line)
        if hm:
            in_heredoc_delim = hm.group(1)
            continue

        line = _strip_shell_inline_comment(raw_line)
        if not line:
            continue

        # Update block depth for closing tokens first.
        if re.match(r"^(?:fi|esac|done|\})\b", line):
            depth = max(0, depth - 1)
            continue
        if re.match(r"^(?:elif|else)\b", line):
            continue

        # Single-line conditional (`if ...; then ...; fi` or `cmd || ...` or `cmd && ...`).
        is_single_line_block = bool(re.match(r"^(?:if|for|while|until|case)\b.*\b(?:fi|done|esac)\s*$", line))
        has_short_circuit = ("||" in line or "&&" in line)
        if depth > 0 or is_single_line_block or has_short_circuit:
            if re.search(r"\b(?:exit|return)\s+0\b", line):
                saw_conditional_success_exit = True

        if (
            not is_single_line_block
            and not has_short_circuit
            and re.match(r"^(?:if|for|while|until|case)\b", line)
        ) or re.match(r"^(?:function\s+)?[A-Za-z_][A-Za-z0-9_]*\s*\(\)\s*\{", line):
            depth += 1
            continue

        if depth == 0 and not is_single_line_block and not saw_conditional_success_exit:
            for seg in _split_shell_semicolons(line):
                if re.search(r"\b(?:exit|return)\s+0\b", seg) and ("&&" in seg or "||" in seg):
                    saw_conditional_success_exit = True
                    break
                if _shell_segment_is_unconditional_fail(seg):
                    return True
    return False


def _has_unconditional_python_always_fail(py_code: str) -> bool:
    """Return True if Python code unconditionally fails (assert False / 1==2 / unconditional raise/exit(!=0))."""

    import textwrap as _textwrap

    try:
        tree = ast.parse(_textwrap.dedent(py_code))
    except SyntaxError:
        return False

    def _is_clean_exit_call(call: ast.Call) -> bool:
        cname = ast.unparse(call.func) if hasattr(ast, "unparse") else ""
        if cname not in {"sys.exit", "exit", "quit", "os._exit"}:
            return False
        if not call.args:
            return True
        ok_c, val_c = _eval_pure_constant_expr(call.args[0])
        return ok_c and val_c in (0, None, False)

    def _stmt_can_exit_cleanly(stmt: ast.stmt) -> bool:
        """Return True if stmt may exit the enclosing block/process cleanly (return/break/continue/exit(0))."""

        for sub in ast.walk(stmt):
            if isinstance(sub, (ast.Return, ast.Break, ast.Continue)):
                return True
            if isinstance(sub, ast.Call) and _is_clean_exit_call(sub):
                return True
            if (
                isinstance(sub, ast.Raise)
                and isinstance(sub.exc, ast.Call)
                and isinstance(sub.exc.func, ast.Name)
                and sub.exc.func.id == "SystemExit"
            ):
                if not sub.exc.args:
                    return True
                ok_c, val_c = _eval_pure_constant_expr(sub.exc.args[0])
                if ok_c and val_c in (0, None, False):
                    return True
        return False

    def _stmt_is_unconditional_fail(stmt: ast.stmt) -> bool:
        if isinstance(stmt, ast.Assert):
            ok_c, val_c = _eval_pure_constant_expr(stmt.test)
            if ok_c and bool(val_c) is False:
                return True
        elif isinstance(stmt, ast.Raise):
            if (
                isinstance(stmt.exc, ast.Call)
                and isinstance(stmt.exc.func, ast.Name)
                and stmt.exc.func.id == "SystemExit"
            ):
                if not stmt.exc.args:
                    return False
                ok_c, val_c = _eval_pure_constant_expr(stmt.exc.args[0])
                if ok_c and val_c in (0, None, False):
                    return False
            return True
        elif isinstance(stmt, ast.If):
            ok_c, val_c = _eval_pure_constant_expr(stmt.test)
            if ok_c:
                branch = stmt.body if bool(val_c) else stmt.orelse
                return _block_has_unconditional_fail(branch)
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call = stmt.value
            cname = ast.unparse(call.func) if hasattr(ast, "unparse") else ""
            if cname in {"sys.exit", "exit", "quit", "os._exit"}:
                if call.args:
                    ok_c, val_c = _eval_pure_constant_expr(call.args[0])
                    if ok_c and val_c not in (0, None, False):
                        return True
            elif cname in {"pytest.fail", "self.fail"} or cname.endswith(".fail"):
                return True
            elif cname.endswith(".assertTrue") and call.args:
                ok_c, val_c = _eval_pure_constant_expr(call.args[0])
                if ok_c and bool(val_c) is False:
                    return True
            elif cname.endswith(".assertFalse") and call.args:
                ok_c, val_c = _eval_pure_constant_expr(call.args[0])
                if ok_c and bool(val_c) is True:
                    return True
            elif cname.endswith(".assertEqual") and len(call.args) >= 2:
                ok0, v0 = _eval_pure_constant_expr(call.args[0])
                ok1, v1 = _eval_pure_constant_expr(call.args[1])
                if ok0 and ok1 and v0 != v1:
                    return True
        return False

    def _block_has_unconditional_fail(stmts: Sequence[ast.stmt]) -> bool:
        for stmt in stmts:
            if _stmt_is_unconditional_fail(stmt):
                return True
            if _stmt_can_exit_cleanly(stmt):
                return False
        return False

    # Check direct top-level statements (respecting early clean exits like `try: ... except: sys.exit(0)`)
    if _block_has_unconditional_fail(tree.body):
        return True

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
            stmt.name.startswith("test") or stmt.name == "main"
        ):
            if _block_has_unconditional_fail(stmt.body):
                return True
        elif isinstance(stmt, ast.ClassDef):
            for member in stmt.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and member.name.startswith("test"):
                    if _block_has_unconditional_fail(member.body):
                        return True

    return False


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
    """Verify ``review.yaml`` strictly inherits Owner ``review-skeleton.yaml`` additive-only.

    Fails closed when ``skeleton`` is missing or not a mapping (never silently passes).
    """

    if skeleton is None or not isinstance(skeleton, Mapping):
        return [
            _issue(
                "V0",
                "VIOLATION",
                "MISSING_REVIEW_SKELETON",
                "Owner review-skeleton.yaml is required for V0 additive-only compliance (cannot be omitted)",
                path="review.yaml",
            )
        ]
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


def _strip_python_comments(py_code: str) -> str:
    """Remove all Python ``# ...`` comment tokens while preserving code & string literals."""

    try:
        tokens = [
            tok
            for tok in tokenize.generate_tokens(io.StringIO(py_code).readline)
            if tok.type != tokenize.COMMENT
        ]
        return tokenize.untokenize(tokens)
    except (tokenize.TokenError, IndentationError):
        return "\n".join(
            ln for ln in py_code.splitlines() if not ln.lstrip().startswith("#")
        )


def _strip_comments_for_traceability(script_text: str, *, is_python: bool) -> str:
    """Return executable script text with shell and Python comments removed.

    Ensures bare ``# AC-1`` comments can never satisfy V0 AC->check traceability.
    """

    if is_python:
        return _strip_python_comments(script_text)

    heredoc_start_re = re.compile(r"<<-?\s*['\"]?([A-Za-z0-9_]+)['\"]?")
    lines = script_text.splitlines()
    out_parts: list[str] = []
    idx = 0
    while idx < len(lines):
        raw = lines[idx]
        hm = heredoc_start_re.search(raw)
        if hm:
            delim = hm.group(1)
            header = _strip_shell_inline_comment(raw)
            out_parts.append(header)
            body_lines: list[str] = []
            idx += 1
            while idx < len(lines) and lines[idx].strip() != delim:
                body_lines.append(lines[idx])
                idx += 1
            body_text = "\n".join(body_lines)
            if "python" in header.lower() or any(
                tok in body_text for tok in ("assert ", "import ", "def ", "pytest", "unittest")
            ):
                out_parts.append(_strip_python_comments(body_text))
            else:
                out_parts.extend(_strip_shell_inline_comment(bl) for bl in body_lines)
            if idx < len(lines):
                idx += 1
            continue
        cleaned = _strip_shell_inline_comment(raw)
        if cleaned:
            out_parts.append(cleaned)
        idx += 1
    return "\n".join(out_parts)


def _is_python_script(script_path: pathlib.Path, script_text: str) -> bool:
    first_line = script_text.splitlines()[0].lower() if script_text.splitlines() else ""
    return script_path.suffix.lower() == ".py" or (
        first_line.startswith("#!") and "python" in first_line
    )


def run_v0_trivial_sweep(
    *,
    verify_script_path: pathlib.Path,
    review: Mapping[str, Any],
    review_skeleton: Mapping[str, Any] | None = None,
    require_explicit_ac_trace: bool = True,
    contract_only_wire_mode: bool = False,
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
    is_py = _is_python_script(verify_script_path, script_text)

    # Reject empty, trivial no-op, always-true, failure-swallowing, or always-fail scripts (SPEC-V2.md §5 V0).
    substantive = [line for line in code_lines if not _BOILERPLATE_SHELL_LINE_RE.match(_strip_shell_inline_comment(line))]
    if not code_lines or not substantive:
        issues.append(
            _issue(
                "V0",
                "VIOLATION",
                "TRIVIAL_NOOP_VERIFIER",
                "verify script is empty or contains only no-op / always-true commands",
                path=verify_script_path.name,
            )
        )
    else:
        for line in code_lines:
            if not _CLEANUP_SWALLOW_RE.match(line) and re.search(r"\|\|\s*(?:true|:|exit\s+0)\b", line):
                issues.append(
                    _issue(
                        "V0",
                        "VIOLATION",
                        "TAUTOLOGICAL_SWALLOW_FAILURE",
                        "verify script neutralizes failures with || true / || : / || exit 0",
                        path=verify_script_path.name,
                    )
                )
                break
        for line in code_lines:
            if (
                re.fullmatch(r"assert\s+True", line)
                or re.fullmatch(r"\[\[?\s*['\"]?(\w+)['\"]?\s*(?:=|==|-eq)\s*['\"]?\1['\"]?\s*\]\]?", line)
                or re.fullmatch(r"\(\(\s*(\d+)\s*==\s*\1\s*\)\)", line)
                or re.fullmatch(r"test\s+['\"]?(\w+)['\"]?\s*(?:=|==|-eq)\s*['\"]?\1['\"]?", line)
                or re.fullmatch(
                    r"python(?:\d+(?:\.\d+)?)?\s+-c\s+\$?['\"]\s*(?:pass|assert\s+True|assert\s+1\s*==\s*1|print\([^)]*\)|import\s+sys;\s*sys\.exit\(0\))\s*['\"]",
                    line,
                )
            ):
                issues.append(
                    _issue(
                        "V0",
                        "VIOLATION",
                        "TRIVIAL_ALWAYS_TRUE",
                        "verify script contains a trivial always-true check",
                        path=verify_script_path.name,
                    )
                )
                break

        if is_py:
            try:
                ast.parse(script_text, filename=verify_script_path.name)
            except SyntaxError as exc:
                issues.append(
                    _issue(
                        "V0",
                        "VIOLATION",
                        "VERIFY_SYNTAX_ERROR",
                        f"verify script failed Python syntax check: {exc}",
                        path=verify_script_path.name,
                    )
                )
            else:
                if _has_unconditional_python_always_fail(script_text):
                    issues.append(
                        _issue(
                            "V0",
                            "VIOLATION",
                            "TRIVIAL_ALWAYS_FAIL",
                            "verify script contains an unconditional always-fail (all-reject) check",
                            path=verify_script_path.name,
                        )
                    )
                if _is_python_noop_block(script_text):
                    issues.append(
                        _issue(
                            "V0",
                            "VIOLATION",
                            "TRIVIAL_NOOP_VERIFIER",
                            "verify script contains no executable behavioral assertions",
                            path=verify_script_path.name,
                        )
                    )
                for ast_i in _inspect_python_ast_anti_tautology(script_text, verify_script_path.name):
                    if ast_i["code"] == "TAUTOLOGICAL_ASSERTION":
                        issues.append(
                            _issue(
                                "V0",
                                "VIOLATION",
                                "TAUTOLOGICAL_ASSERTION",
                                ast_i["message"],
                                path=verify_script_path.name,
                            )
                        )
        else:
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

            heredoc_re = re.compile(r"<<-?\s*['\"]?([A-Za-z0-9_]+)['\"]?[^\n]*\n(.*?)\n[ \t]*\1\b", flags=re.S)
            inline_re = re.compile(r"(?:python(?:\d+(?:\.\d+)?)?|\$\{?PYTHON\}?)\b[^\n]*?\s-c\s+\$?(['\"])(.*?)\1", flags=re.S)
            h_matches = list(heredoc_re.finditer(script_text))
            inline_matches = list(inline_re.finditer(script_text))
            always_fail = (
                _has_unconditional_shell_always_fail(code_lines)
                or any(_has_unconditional_python_always_fail(m.group(2)) for m in h_matches)
                or any(_has_unconditional_python_always_fail(m.group(2)) for m in inline_matches)
            )
            if always_fail:
                issues.append(
                    _issue(
                        "V0",
                        "VIOLATION",
                        "TRIVIAL_ALWAYS_FAIL",
                        "verify.sh contains an unconditional always-fail (all-reject) check",
                        path=verify_script_path.name,
                    )
                )
            if h_matches and all(_is_python_noop_block(m.group(2)) for m in h_matches):
                outside = heredoc_re.sub("", script_text)
                outside_sub = [
                    ln
                    for ln in _extract_non_comment_lines(outside)
                    if not _BOILERPLATE_SHELL_LINE_RE.match(_strip_shell_inline_comment(ln))
                    and not re.match(r"^(?:python(?:\d+(?:\.\d+)?)?|\$\{?PYTHON\}?)\b", ln)
                ]
                if not outside_sub:
                    issues.append(
                        _issue(
                            "V0",
                            "VIOLATION",
                            "TRIVIAL_NOOP_VERIFIER",
                            "verify.sh heredoc contains no executable behavioral assertions",
                            path=verify_script_path.name,
                        )
                    )
            if inline_matches and all(_is_python_noop_block(m.group(2)) for m in inline_matches):
                outside_i = inline_re.sub("", script_text)
                if not [
                    ln
                    for ln in _extract_non_comment_lines(outside_i)
                    if not _BOILERPLATE_SHELL_LINE_RE.match(_strip_shell_inline_comment(ln))
                ]:
                    issues.append(
                        _issue(
                            "V0",
                            "VIOLATION",
                            "TRIVIAL_NOOP_VERIFIER",
                            "verify.sh inline Python contains no executable behavioral assertions",
                            path=verify_script_path.name,
                        )
                    )
            for ast_i in _scan_embedded_python_tautologies(script_text, verify_script_path.name):
                if ast_i["code"] == "TAUTOLOGICAL_ASSERTION":
                    issues.append(
                        _issue(
                            "V0",
                            "VIOLATION",
                            "TAUTOLOGICAL_ASSERTION",
                            ast_i["message"],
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

    # Review YAML schema basics + required additive-only skeleton check.
    # In explicit review/CLI mode (contract_only_wire_mode=False), review_skeleton is strictly mandatory.
    # In contract-only wire mode (no review.yaml mounted), skeleton check still runs if a skeleton IS provided.
    if not isinstance(review, Mapping):
        issues.append(
            _issue("V0", "VIOLATION", "INVALID_REVIEW_YAML", "review.yaml must be a mapping")
        )
        return issues

    if not contract_only_wire_mode or review_skeleton is not None:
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

    code_only_text = _strip_comments_for_traceability(script_text, is_python=is_py)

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

        if require_explicit_ac_trace:
            # AC -> check traceability MUST appear in non-comment executable code
            # (a bare `# AC-1` comment is explicitly rejected!).
            check_symbol = str(entry.get("check_id") or entry.get("check_name") or "").strip()
            traced_code = (ac_id in code_only_text) or bool(check_symbol and check_symbol in code_only_text)
            if not traced_code:
                traced_raw = (ac_id in script_text) or bool(check_symbol and check_symbol in script_text)
                if traced_raw:
                    issues.append(
                        _issue(
                            "V0",
                            "VIOLATION",
                            "COMMENT_ONLY_AC_TRACE",
                            f"AC {ac_id!r} appears only in comments in {verify_script_path.name}; executable non-comment check traceability is required",
                            path=verify_script_path.name,
                        )
                    )
                else:
                    issues.append(
                        _issue(
                            "V0",
                            "VIOLATION",
                            "UNTRACED_AC",
                            f"AC {ac_id!r} has no traceable check in {verify_script_path.name}",
                            path=verify_script_path.name,
                        )
                    )

    return issues


# ---------------------------------------------------------------------------
# V1 — Static Anti-Tautology, Contrastive Lint & Red-on-Base Execution
# ---------------------------------------------------------------------------


def _eval_pure_constant_expr(node: ast.AST) -> tuple[bool, Any]:
    """Evaluate a strictly constant Python AST expression (zero variables/calls)."""

    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, (ast.List, ast.Tuple)) and not node.elts:
        return True, []
    if isinstance(node, ast.Dict) and not node.keys:
        return True, {}
    if isinstance(node, ast.UnaryOp):
        ok, val = _eval_pure_constant_expr(node.operand)
        if not ok:
            return False, None
        if isinstance(node.op, ast.Not):
            return True, (not val)
        if isinstance(node.op, ast.USub) and isinstance(val, (int, float)) and not isinstance(val, bool):
            return True, -val
        if isinstance(node.op, ast.UAdd) and isinstance(val, (int, float)) and not isinstance(val, bool):
            return True, +val
        return False, None
    if isinstance(node, ast.BinOp):
        ok_l, lv = _eval_pure_constant_expr(node.left)
        ok_r, rv = _eval_pure_constant_expr(node.right)
        if not (ok_l and ok_r):
            return False, None
        try:
            if isinstance(node.op, ast.Add):
                return True, lv + rv
            if isinstance(node.op, ast.Sub):
                return True, lv - rv
            if isinstance(node.op, ast.Mult):
                return True, lv * rv
            if isinstance(node.op, ast.Div) and rv != 0:
                return True, lv / rv
            if isinstance(node.op, ast.FloorDiv) and rv != 0:
                return True, lv // rv
            if isinstance(node.op, ast.Mod) and rv != 0:
                return True, lv % rv
        except TypeError:
            return False, None
        return False, None
    if isinstance(node, ast.Compare):
        ok_l, cur = _eval_pure_constant_expr(node.left)
        if not ok_l:
            return False, None
        for op, comp in zip(node.ops, node.comparators):
            ok_r, rv = _eval_pure_constant_expr(comp)
            if not ok_r:
                return False, None
            try:
                if isinstance(op, ast.Eq):
                    res = cur == rv
                elif isinstance(op, ast.NotEq):
                    res = cur != rv
                elif isinstance(op, ast.Lt):
                    res = cur < rv
                elif isinstance(op, ast.LtE):
                    res = cur <= rv
                elif isinstance(op, ast.Gt):
                    res = cur > rv
                elif isinstance(op, ast.GtE):
                    res = cur >= rv
                elif isinstance(op, ast.Is):
                    res = cur is rv
                elif isinstance(op, ast.IsNot):
                    res = cur is not rv
                else:
                    return False, None
            except TypeError:
                return False, None
            if not res:
                return True, False
            cur = rv
        return True, True
    if isinstance(node, ast.BoolOp):
        vals = [_eval_pure_constant_expr(v) for v in node.values]
        if not all(ok for ok, _ in vals):
            return False, None
        if isinstance(node.op, ast.And):
            return True, all(bool(v) for _, v in vals)
        if isinstance(node.op, ast.Or):
            return True, any(bool(v) for _, v in vals)
    return False, None


def _inspect_python_ast_anti_tautology(py_code: str, filename: str) -> list[dict[str, Any]]:
    """Inspect a Python code block for tautologies and self-referential assertions."""

    issues: list[dict[str, Any]] = []
    try:
        tree = ast.parse(py_code, filename=filename)
    except SyntaxError:
        return issues

    # Track variable -> AST dump of right-hand call expressions to detect
    # `expected = f(x); actual = f(x); assert actual == expected` (including subscript/attr wrappers).
    # Also track variables referencing source code paths (.py/.js/.ts/.go/.rs, src/app/lib, __file__,
    # spec.origin, sys.argv[1], REPO_DIR, os.walk, rglob, glob) across assignments, loops, and comprehensions.
    assigned_exprs: dict[str, str] = {}
    source_path_vars: set[str] = set()
    imported_inspect_funcs: set[str] = set()
    imported_sut_modules: set[str] = set()
    _stdlib_names = frozenset(
        {
            "os", "sys", "re", "json", "math", "pathlib", "tempfile", "subprocess",
            "shutil", "unittest", "pytest", "inspect", "ast", "io", "time", "datetime",
            "collections", "itertools", "functools", "typing", "decimal", "fractions",
            "hashlib", "hmac", "base64", "csv", "copy", "glob", "importlib", "types",
            "dataclasses", "enum", "logging", "warnings", "contextlib", "urllib", "http",
        }
    )
    src_ext_re = re.compile(
        r"(?:\.(?:py|js|ts|go|rs)$|\*\.(?:py|js|ts|go|rs)\b|^(?:src|app|lib)(?:/|$)|/(?:src|app|lib)(?:/|$))",
        re.I,
    )

    def _expr_references_source_file(expr: ast.AST) -> bool:
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                if src_ext_re.search(sub.value.strip()):
                    return True
            elif isinstance(sub, ast.Attribute) and sub.attr in {"__file__", "origin"}:
                return True
            elif isinstance(sub, ast.Name) and sub.id in source_path_vars:
                return True
            elif isinstance(sub, ast.Subscript):
                sub_s = ast.unparse(sub) if hasattr(ast, "unparse") else ""
                if any(tok in sub_s for tok in ("sys.argv[1]", "REPO_DIR", "REPO_ROOT", "ORACLE_CANDIDATE_DIR")):
                    return True
            elif isinstance(sub, ast.Call):
                cname = ast.unparse(sub.func) if hasattr(ast, "unparse") else ""
                if cname.endswith("os.walk") or cname == "walk" or "rglob" in cname or "glob" in cname:
                    return True
        return False

    def _mark_target_names(target: ast.AST) -> None:
        for sub in ast.walk(target):
            if isinstance(sub, ast.Name):
                source_path_vars.add(sub.id)

    def _resolve_expr_canonical(expr: ast.AST) -> str:
        """Substitute assigned Call expressions into Name nodes (including inside Subscript/Attribute)."""

        if isinstance(expr, ast.Name) and expr.id in assigned_exprs:
            return assigned_exprs[expr.id]
        if isinstance(expr, ast.Subscript):
            return f"Subscript({_resolve_expr_canonical(expr.value)},{ast.dump(expr.slice)})"
        if isinstance(expr, ast.Attribute):
            return f"Attribute({_resolve_expr_canonical(expr.value)},{expr.attr})"
        return ast.dump(expr)

    def _expr_involves_sut_call(expr: ast.AST) -> bool:
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Call):
                return True
            if isinstance(sub, ast.Name) and sub.id in assigned_exprs:
                return True
        return False

    for stmt in ast.walk(tree):
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                root_mod = alias.name.split(".")[0]
                if root_mod not in _stdlib_names:
                    imported_sut_modules.add(alias.asname or root_mod)
        elif isinstance(stmt, ast.ImportFrom):
            if stmt.module == "inspect":
                for alias in stmt.names:
                    if alias.name in {"getsource", "getsourcelines", "getfile", "getsourcefile"}:
                        imported_inspect_funcs.add(alias.asname or alias.name)
            elif stmt.module:
                root_mod = stmt.module.split(".")[0]
                if root_mod not in _stdlib_names:
                    for alias in stmt.names:
                        imported_sut_modules.add(alias.asname or alias.name)
        elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            tgt = stmt.targets[0]
            if isinstance(tgt, ast.Name):
                if isinstance(stmt.value, ast.Call):
                    assigned_exprs[tgt.id] = ast.dump(stmt.value)
                elif isinstance(stmt.value, ast.Name) and stmt.value.id in assigned_exprs:
                    assigned_exprs[tgt.id] = assigned_exprs[stmt.value.id]
                if _expr_references_source_file(stmt.value):
                    source_path_vars.add(tgt.id)
            elif isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id in imported_sut_modules:
                # Direct monkeypatching of an imported SUT module attribute (`mod.helper = lambda ...`)
                issues.append(
                    _issue(
                        "V1",
                        "VIOLATION",
                        "MOCKED_INTERNAL_ASSERTION",
                        f"{filename} monkeypatches SUT attribute {tgt.value.id}.{tgt.attr}",
                        path=filename,
                    )
                )
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            if _expr_references_source_file(stmt.iter):
                _mark_target_names(stmt.target)
        elif isinstance(stmt, ast.comprehension):
            if _expr_references_source_file(stmt.iter):
                _mark_target_names(stmt.target)

    # Multi-line source-reading, inspect, and direct setattr monkeypatching check.
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "setattr" and len(node.args) >= 2:
                if isinstance(node.args[0], ast.Name) and node.args[0].id in imported_sut_modules:
                    issues.append(
                        _issue(
                            "V1",
                            "VIOLATION",
                            "MOCKED_INTERNAL_ASSERTION",
                            f"{filename} monkeypatches SUT internals via setattr({node.args[0].id}, ...)",
                            path=filename,
                        )
                    )
            if isinstance(node.func, ast.Name) and node.func.id in imported_inspect_funcs:
                issues.append(
                    _issue(
                        "V1",
                        "VIOLATION",
                        "SELF_REFERENTIAL_ASSERTION",
                        f"{filename} inspects SUT source via {node.func.id}()",
                        path=filename,
                    )
                )
            elif isinstance(node.func, ast.Attribute) and node.func.attr in {"read_text", "read_bytes", "open"}:
                mode_arg = ""
                if node.func.attr == "open":
                    if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                        mode_arg = node.args[0].value
                    for kw in node.keywords:
                        if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            mode_arg = kw.value.value
                is_write = any(ch in mode_arg for ch in ("w", "a", "x"))
                if not is_write and _expr_references_source_file(node.func.value):
                    issues.append(
                        _issue(
                            "V1",
                            "VIOLATION",
                            "SELF_REFERENTIAL_ASSERTION",
                            f"{filename} reads SUT source file via .{node.func.attr}()",
                            path=filename,
                        )
                    )
            elif (
                (isinstance(node.func, ast.Name) and node.func.id == "open")
                or (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "open"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in {"io", "codecs", "tokenize"}
                )
            ) and node.args:
                mode_arg = ""
                if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                    mode_arg = node.args[1].value
                for kw in node.keywords:
                    if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        mode_arg = kw.value.value
                is_write = any(ch in mode_arg for ch in ("w", "a", "x"))
                if not is_write and _expr_references_source_file(node.args[0]):
                    issues.append(
                        _issue(
                            "V1",
                            "VIOLATION",
                            "SELF_REFERENTIAL_ASSERTION",
                            f"{filename} opens SUT source file for self-referential inspection",
                            path=filename,
                        )
                    )
            elif isinstance(node.func, ast.Attribute) and node.func.attr in {"assertEqual", "isclose"} and len(node.args) >= 2:
                a0, a1 = node.args[0], node.args[1]
                d0, d1 = ast.dump(a0), ast.dump(a1)
                r0 = assigned_exprs.get(a0.id, d0) if isinstance(a0, ast.Name) else d0
                r1 = assigned_exprs.get(a1.id, d1) if isinstance(a1, ast.Name) else d1
                if r0 == r1:
                    is_sut = isinstance(a0, ast.Call) or isinstance(a1, ast.Call) or (isinstance(a0, ast.Name) and a0.id in assigned_exprs)
                    issues.append(
                        _issue(
                            "V1",
                            "VIOLATION",
                            "SELF_REFERENTIAL_ASSERTION" if is_sut else "TAUTOLOGICAL_ASSERTION",
                            f"{filename} compares identical values in {node.func.attr}()",
                            path=filename,
                        )
                    )
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "assertTrue" and len(node.args) >= 1:
                ok_c, val_c = _eval_pure_constant_expr(node.args[0])
                if ok_c and bool(val_c) is True:
                    issues.append(
                        _issue(
                            "V1",
                            "VIOLATION",
                            "TAUTOLOGICAL_ASSERTION",
                            f"{filename} contains constant assertTrue(True)",
                            path=filename,
                        )
                    )

    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            test = node.test
            ok_const, const_val = _eval_pure_constant_expr(test)
            if ok_const and bool(const_val) is True:
                issues.append(
                    _issue(
                        "V1",
                        "VIOLATION",
                        "TAUTOLOGICAL_ASSERTION",
                        f"{filename} contains constant always-true assertion",
                        path=filename,
                    )
                )
            elif isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
                if isinstance(test.ops[0], (ast.Eq, ast.Is)):
                    left_dump = ast.dump(test.left)
                    right_dump = ast.dump(test.comparators[0])
                    if left_dump == right_dump:
                        code = (
                            "SELF_REFERENTIAL_ASSERTION"
                            if (_expr_involves_sut_call(test.left) or isinstance(test.left, (ast.Name, ast.Subscript, ast.Attribute)))
                            else "TAUTOLOGICAL_ASSERTION"
                        )
                        issues.append(
                            _issue(
                                "V1",
                                "VIOLATION",
                                code,
                                f"{filename} contains self-identical assertion `assert x == x`",
                                path=filename,
                            )
                        )
                    else:
                        # Indirect self-referential equality (including subscript/attr wrappers).
                        l_resolved = _resolve_expr_canonical(test.left)
                        r_resolved = _resolve_expr_canonical(test.comparators[0])
                        if l_resolved == r_resolved and (
                            _expr_involves_sut_call(test.left) or _expr_involves_sut_call(test.comparators[0])
                        ):
                            issues.append(
                                _issue(
                                    "V1",
                                    "VIOLATION",
                                    "SELF_REFERENTIAL_ASSERTION",
                                    f"{filename} compares a SUT call against an identical SUT call",
                                    path=filename,
                                )
                            )
                    # `assert x - x == 0`
                    if (
                        isinstance(test.left, ast.BinOp)
                        and isinstance(test.left.op, ast.Sub)
                        and _resolve_expr_canonical(test.left.left) == _resolve_expr_canonical(test.left.right)
                        and isinstance(test.comparators[0], ast.Constant)
                        and test.comparators[0].value == 0
                    ):
                        issues.append(
                            _issue(
                                "V1",
                                "VIOLATION",
                                "SELF_REFERENTIAL_ASSERTION",
                                f"{filename} contains self-canceling tautology `assert x - x == 0`",
                                path=filename,
                            )
                        )
    return issues


def _scan_embedded_python_tautologies(script_text: str, filename: str) -> list[dict[str, Any]]:
    """Parse Python heredocs, file-creation heredocs, and `-c` snippets for tautologies/self-ref checks."""

    issues: list[dict[str, Any]] = []
    # Match ANY bash heredoc block (`python3 - <<'PY'`, `cat <<'EOF' > test.py`, etc.)
    heredoc_re = re.compile(
        r"<<-?\s*['\"]?([A-Za-z0-9_]+)['\"]?[^\n]*\n(.*?)\n[ \t]*\1\b",
        flags=re.S,
    )
    for match in heredoc_re.finditer(script_text):
        body = match.group(2)
        if any(tok in body for tok in ("assert ", "assertEqual", "assertTrue", "import ", "def ", "pytest", "open(", "read_text")):
            issues.extend(_inspect_python_ast_anti_tautology(body, filename))

    # Match inline `python3 -c "..."` / `python3.12 -u -c '...'` / `python3 -c $'...'` snippets
    inline_re = re.compile(r"(?:python(?:\d+(?:\.\d+)?)?|\$\{?PYTHON\}?)\b[^\n]*?\s-c\s+\$?(['\"])(.*?)\1", flags=re.S)
    for match in inline_re.finditer(script_text):
        issues.extend(_inspect_python_ast_anti_tautology(match.group(2), filename))

    return issues


def _is_python_noop_block(py_code: str) -> bool:
    """Return True iff a Python snippet has zero behavioral assertions/raises/test calls and zero SUT imports."""

    try:
        tree = ast.parse(py_code)
    except SyntaxError:
        return False
    _trivial_stdlib = frozenset({"sys", "os", "json", "time", "pathlib"})
    has_sut_import = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assert, ast.Raise)):
            return False
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0] not in _trivial_stdlib:
                    has_sut_import = True
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0] not in _trivial_stdlib:
                has_sut_import = True
        elif isinstance(node, ast.Call):
            cname = ast.unparse(node.func) if hasattr(ast, "unparse") else ""
            if any(k in cname for k in ("pytest", "unittest", "assert", "subprocess", "check_call", "check_output")):
                return False
            if cname in {"sys.exit", "exit"} and node.args:
                if isinstance(node.args[0], ast.Constant) and node.args[0].value not in (0, None):
                    return False
                if not isinstance(node.args[0], ast.Constant):
                    return False
    return not has_sut_import


def _scan_shell_variable_grep_selfref(code_lines: Sequence[str]) -> bool:
    """Detect shell scripts that grep/rg/awk/sed repo files (via vars or direct paths, excluding /tmp)."""

    src_vars: set[str] = set()
    tmp_vars: set[str] = set()
    src_assign_re = re.compile(
        r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*['\"]?([^'\"\s]*(?:\.(?:py|js|ts|go|rs)|\bsrc/|\bapp/|\blib/|\$REPO_DIR|\$REPO_ROOT|\$1|\$\{1\}))",
        re.I,
    )
    tmp_assign_re = re.compile(
        r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:['\"]?(?:/tmp/|\$TMPDIR|\$\{TMPDIR\}|\$ORACLE_VERIFY_OUT)|\$\(\s*mktemp\b)",
        re.I,
    )
    for line in code_lines:
        mt = tmp_assign_re.match(line)
        if mt:
            tmp_vars.add(mt.group(1))
            continue
        ms = src_assign_re.match(line)
        if ms:
            src_vars.add(ms.group(1))
        # Direct non-piped grep/egrep/fgrep/rg/ag referencing a source var OR a repo file/dir argument.
        if re.match(r"^(?:if\s+|!\s*)?(?:grep|egrep|fgrep|rg|ag|awk|sed)\b", line):
            for v in src_vars:
                if re.search(rf"\$\{{?{re.escape(v)}\}}?", line):
                    return True
            if re.match(r"^(?:if\s+|!\s*)?(?:grep|egrep|fgrep|rg|ag)\b", line):
                # Ignore stdin-only here-strings (`<<<`) and temp-file targets (`/tmp/`, `$TMPDIR`, mktemp vars).
                if "<<<" not in line and "/tmp/" not in line and "$TMPDIR" not in line and "${TMPDIR}" not in line:
                    if not any(re.search(rf"\$\{{?{re.escape(tv)}\}}?", line) for tv in tmp_vars):
                        # Strip command, flags, and pattern -> if a file/dir operand remains, it greps repo files!
                        tokens = re.findall(r"""(?:"[^"]*"|'[^']*'|[^\s]+)""", line)
                        # Drop leading `if` / `!` / `grep` and drop any trailing redirections/operators (`&&`, `||`, `;`, `>`, `|`).
                        cleaned_toks: list[str] = []
                        for tok in tokens:
                            if tok in {"&&", "||", ";", "|", "then"} or tok.startswith((">", "2>", "1>")):
                                break
                            cleaned_toks.append(tok)
                        operands: list[str] = []
                        skip_next = False
                        for idx_t, tok in enumerate(cleaned_toks):
                            if idx_t == 0 and tok in {"if", "!"}:
                                continue
                            if tok in {"grep", "egrep", "fgrep", "rg", "ag"} and not operands:
                                continue
                            if skip_next:
                                skip_next = False
                                continue
                            if tok in {"-e", "-f", "-m", "-A", "-B", "-C", "--include", "--exclude"}:
                                skip_next = True
                                continue
                            if tok.startswith("-"):
                                continue
                            operands.append(tok)
                        # operands[0] is pattern (unless -e was used); operands[1:] are file/dir paths!
                        if len(operands) >= 2:
                            return True
        if src_vars and re.search(r"\bcat\b[^\n]*\|\s*(?:grep|egrep|fgrep|rg|awk|sed|wc)\b", line):
            for v in src_vars:
                if re.search(rf"\$\{{?{re.escape(v)}\}}?", line):
                    return True
    return False


def run_v1_static_and_red_on_base(
    *,
    task_id: str,
    verify_script_path: pathlib.Path,
    review: Mapping[str, Any],
    base_dir: pathlib.Path,
    declared_rung: str,
    runner_profile: str,
    achieved_rung_override: str | None = None,
    expected_conftest_hashes: Mapping[str, str] | None = None,
    require_review_contrastive_pairs: bool = True,
    extra_path_entries: Sequence[str] = (),
    timeout_seconds: int = 60,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """V1: Static anti-tautology + contrastive lint + per-AC Red-on-Base verification."""

    issues: list[dict[str, Any]] = []
    script_text = verify_script_path.read_text(encoding="utf-8")
    code_lines = _extract_non_comment_lines(script_text)
    is_py = _is_python_script(verify_script_path, script_text)

    # 1. Static ban on self-referential assertions, mocked internals, and tautologies.
    if not is_py and _scan_shell_variable_grep_selfref(code_lines):
        issues.append(
            _issue(
                "V1",
                "VIOLATION",
                "SELF_REFERENTIAL_ASSERTION",
                "verify.sh greps or inspects SUT source files via shell variables/arguments",
                path=verify_script_path.name,
            )
        )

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
            if rule == "swallow_failure_or_true" and _CLEANUP_SWALLOW_RE.match(stripped):
                continue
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

    if is_py:
        for ast_i in _inspect_python_ast_anti_tautology(script_text, verify_script_path.name):
            if ast_i["code"] != "TAUTOLOGICAL_ASSERTION":
                issues.append(ast_i)
    else:
        for ast_i in _scan_embedded_python_tautologies(script_text, verify_script_path.name):
            if ast_i["code"] != "TAUTOLOGICAL_ASSERTION":
                issues.append(ast_i)

    # 2. Contrastive lint: every AC must have paired positive and negative/boundary cases.
    ac_checks = review.get("ac_checks") or []
    change_type = str(review.get("change_type") or "feature")
    change_ac_ids: set[str] = set()
    all_ac_ids: list[str] = []
    for entry in ac_checks:
        if not isinstance(entry, Mapping):
            continue
        ac_id = str(entry.get("ac_id") or "")
        if not ac_id:
            continue
        all_ac_ids.append(ac_id)
        raw_kind = entry.get("ac_kind")
        if raw_kind is not None and str(raw_kind) not in {"change", "preserve"}:
            issues.append(
                _issue(
                    "V1",
                    "VIOLATION",
                    "INVALID_AC_KIND",
                    f"AC {ac_id!r} has invalid ac_kind {raw_kind!r}; expected 'change' or 'preserve'",
                    path="review.yaml",
                )
            )
            change_ac_ids.add(ac_id)
        elif str(raw_kind or "change") == "change":
            change_ac_ids.add(ac_id)
        if require_review_contrastive_pairs:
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

    if change_type in {"feature", "bugfix"} and not change_ac_ids:
        issues.append(
            _issue(
                "V1",
                "VIOLATION",
                "V1_NO_CHANGE_ACS",
                f"change_type={change_type!r} must declare >=1 change AC for V1 Red-on-Base (silent exemption forbidden)",
                path="review.yaml",
            )
        )

    # 3. Red-on-Base execution via E_strict (runner crashes NEVER satisfy Red-on-Base!).
    base_result = run_e_strict(
        task_id=task_id,
        candidate_dir=base_dir,
        verify_script=verify_script_path,
        declared_rung=declared_rung,
        runner_profile=runner_profile,
        achieved_rung_override=achieved_rung_override,
        expected_conftest_hashes=expected_conftest_hashes,
        extra_path_entries=extra_path_entries,
        expected_ac_ids=all_ac_ids,
        timeout_seconds=timeout_seconds,
    )

    if not base_result["hook_scan"]["clean"]:
        issues.append(
            _issue(
                "V1",
                "VIOLATION",
                "V1_BASE_RUNNER_ERROR",
                "base_dir failed E_strict hook/preflight scan (runner block never counts as valid Red-on-Base)",
                path=verify_script_path.name,
            )
        )
    else:
        by_ac = {r["ac_id"]: r for r in base_result["ac_results"]}
        for ac_id, rec in sorted(by_ac.items()):
            st = rec.get("status")
            fc = rec.get("failure_class")
            if st in {"ERROR", "BLOCKED"} or fc in {
                "VERIFY_TIMEOUT",
                "RUNNER_EXEC_CRASH",
                "MALFORMED_VERIFY_OUTPUT",
                "HOOK_SCAN_FAILED",
                "EDITABLE_INSTALL_BLOCKED",
                "VERIFY_SCRIPT_INSIDE_CANDIDATE",
                "ENV_SCRUB_FAILED",
                "HUMAN_REQUIRED",
            }:
                issues.append(
                    _issue(
                        "V1",
                        "VIOLATION",
                        "V1_BASE_RUNNER_ERROR",
                        f"AC {ac_id!r} hit runner {st} ({fc}) on base_dir; crash/timeout/block cannot satisfy Red-on-Base",
                        path=verify_script_path.name,
                    )
                )
        for ac_id in sorted(change_ac_ids):
            rec = by_ac.get(ac_id)
            st = rec.get("status") if isinstance(rec, Mapping) else None
            if st == "PASS":
                issues.append(
                    _issue(
                        "V1",
                        "VIOLATION",
                        "V1_RED_ON_BASE_FAILED",
                        f"change AC {ac_id!r} unexpectedly passed on base_dir (must fail red on base)",
                        path=verify_script_path.name,
                    )
                )
            elif st not in {"FAIL", "ERROR", "BLOCKED"}:
                issues.append(
                    _issue(
                        "V1",
                        "VIOLATION",
                        "V1_BASE_RUNNER_ERROR",
                        f"change AC {ac_id!r} did not produce a genuine FAIL status on base_dir (got {st!r})",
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
    expected_conftest_hashes: Mapping[str, str] | None = None,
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
        expected_conftest_hashes=expected_conftest_hashes,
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


def _changed_lines_by_file(
    repo_dir: pathlib.Path,
    base_sha: str,
    target_sha: str,
) -> dict[str, set[int]]:
    """Parse ``git diff -U0 base_sha..target_sha`` safely without honoring candidate .git/config."""

    _assert_safe_git_config(repo_dir)
    scrubbed_env, _ = build_scrubbed_env()
    scrubbed_env["GIT_CONFIG_NOSYSTEM"] = "1"
    scrubbed_env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    scrubbed_env["GIT_TERMINAL_PROMPT"] = "0"
    proc = subprocess.run(
        [
            "git",
            *SAFE_GIT_FLAGS,
            "-c",
            "diff.external=",
            "-c",
            "diff.textconv=",
            "-C",
            str(repo_dir),
            "diff",
            "--no-ext-diff",
            "-U0",
            f"{base_sha}..{target_sha}",
        ],
        env=scrubbed_env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        return {}
    changed: dict[str, set[int]] = {}
    current_file: str | None = None
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            changed.setdefault(current_file, set())
        elif line.startswith("@@ ") and current_file:
            m = hunk_re.match(line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                for ln in range(start, start + max(0, count)):
                    changed[current_file].add(ln)
    return changed


def _is_trivial_constant_num(node: ast.expr, val: int) -> bool:
    return isinstance(node, ast.Constant) and not isinstance(node.value, bool) and node.value == val


def _mutated_return_replacement(value: ast.expr) -> ast.expr:
    """Choose a non-equivalent mutated return value (never mapping falsy -> None)."""

    if isinstance(value, ast.Constant):
        if isinstance(value.value, bool):
            return ast.Constant(value=not value.value)
        if value.value in (0, 0.0, "", None):
            return ast.Constant(value=1 if isinstance(value.value, (int, float)) else "__mutated__")
        return ast.Constant(value=None)
    if isinstance(value, (ast.List, ast.Dict, ast.Tuple, ast.Set)):
        if not getattr(value, "elts", None) and not getattr(value, "keys", None):
            return ast.Constant(value="__mutated__")
    return ast.Constant(value=None)


def generate_python_mutants(
    source_text: str,
    rel_path: str,
    *,
    max_mutants: int = 8,
    changed_lines: set[int] | None = None,
) -> list[dict[str, str]]:
    """Generate deterministic single-site Python AST mutants for V3/V4 mutation testing."""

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
        ast.Div: ast.Mult,
        ast.FloorDiv: ast.Mult,
        ast.Mod: ast.Add,
    }
    bool_flips: dict[type[ast.boolop], type[ast.boolop]] = {
        ast.And: ast.Or,
        ast.Or: ast.And,
    }

    # Skip bool literals in function defaults or call keyword arguments (often equivalent),
    # and skip dead/non-behavioral blocks (`if __name__ == "__main__":`, `if TYPE_CHECKING:`, `assert`).
    skip_bool_ids: set[int] = set()
    skip_node_ids: set[int] = set()
    for n in nodes:
        if isinstance(n, ast.arguments):
            for d in list(n.defaults) + [d for d in n.kw_defaults if d is not None]:
                skip_bool_ids.add(id(d))
        elif isinstance(n, ast.keyword):
            skip_bool_ids.add(id(n.value))
        elif isinstance(n, ast.Assert):
            for sub in ast.walk(n):
                skip_node_ids.add(id(sub))
        elif isinstance(n, ast.Raise):
            for sub in ast.walk(n):
                skip_node_ids.add(id(sub))
        elif isinstance(n, ast.If):
            test_src = ast.unparse(n.test) if hasattr(ast, "unparse") else ""
            if "__main__" in test_src or "TYPE_CHECKING" in test_src:
                for sub in ast.walk(n):
                    skip_node_ids.add(id(sub))

    # Track docstring constant nodes so we never mutate docstrings on changed lines.
    docstring_ids: set[int] = set()
    for n in nodes:
        if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body:
            first_stmt = n.body[0]
            if (
                isinstance(first_stmt, ast.Expr)
                and isinstance(first_stmt.value, ast.Constant)
                and isinstance(first_stmt.value.value, str)
            ):
                docstring_ids.add(id(first_stmt.value))

    def _pass(only_changed: bool) -> None:
        for idx, node in enumerate(nodes):
            if len(mutants) >= max_mutants:
                break
            if id(node) in skip_node_ids:
                continue
            lineno = getattr(node, "lineno", 0)
            if only_changed and changed_lines and lineno not in changed_lines:
                continue
            if isinstance(node, ast.If) and any(isinstance(s, ast.Raise) for s in node.body):
                test_dump = ast.unparse(node.test) if hasattr(ast, "unparse") else ""
                if "isinstance(" not in test_dump:
                    cloned = copy.deepcopy(tree)
                    target = list(ast.walk(cloned))[idx]
                    assert isinstance(target, ast.If)
                    target.test = ast.Constant(value=False)
                    _record(cloned, f"drop_raise_guard@L{lineno}")
            elif isinstance(node, ast.Compare) and node.ops and type(node.ops[0]) in cmp_flips:
                cloned = copy.deepcopy(tree)
                target = list(ast.walk(cloned))[idx]
                assert isinstance(target, ast.Compare)
                old_op = type(target.ops[0]).__name__
                new_cls = cmp_flips[type(target.ops[0])]
                target.ops[0] = new_cls()
                _record(cloned, f"flip_cmp:{old_op}->{new_cls.__name__}@L{lineno}")
            elif isinstance(node, ast.BinOp) and type(node.op) in bin_flips:
                # Skip string concatenations and equivalent x + 0 / x - 0 / x * 1 mutations.
                if (
                    (isinstance(node.left, ast.Constant) and isinstance(node.left.value, str))
                    or (isinstance(node.right, ast.Constant) and isinstance(node.right.value, str))
                ):
                    continue
                if isinstance(node.op, (ast.Add, ast.Sub)) and (
                    _is_trivial_constant_num(node.left, 0) or _is_trivial_constant_num(node.right, 0)
                ):
                    continue
                if isinstance(node.op, (ast.Mult, ast.Div, ast.FloorDiv)) and (
                    _is_trivial_constant_num(node.left, 1) or _is_trivial_constant_num(node.right, 1)
                ):
                    continue
                cloned = copy.deepcopy(tree)
                target = list(ast.walk(cloned))[idx]
                assert isinstance(target, ast.BinOp)
                old_op = type(target.op).__name__
                new_cls = bin_flips[type(target.op)]
                target.op = new_cls()
                _record(cloned, f"flip_binop:{old_op}->{new_cls.__name__}@L{lineno}")
            elif isinstance(node, ast.AugAssign) and type(node.op) in bin_flips:
                cloned = copy.deepcopy(tree)
                target = list(ast.walk(cloned))[idx]
                assert isinstance(target, ast.AugAssign)
                old_op = type(target.op).__name__
                new_cls = bin_flips[type(target.op)]
                target.op = new_cls()
                _record(cloned, f"flip_augassign:{old_op}->{new_cls.__name__}@L{lineno}")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"max", "min"} and len(node.args) >= 2:
                cloned = copy.deepcopy(tree)
                target = list(ast.walk(cloned))[idx]
                assert isinstance(target, ast.Call) and isinstance(target.func, ast.Name)
                old_fn = target.func.id
                target.func.id = "min" if old_fn == "max" else "max"
                _record(cloned, f"swap_minmax:{old_fn}->{target.func.id}@L{lineno}")
            elif isinstance(node, ast.BoolOp) and type(node.op) in bool_flips:
                cloned = copy.deepcopy(tree)
                target = list(ast.walk(cloned))[idx]
                assert isinstance(target, ast.BoolOp)
                old_op = type(target.op).__name__
                new_cls = bool_flips[type(target.op)]
                target.op = new_cls()
                _record(cloned, f"flip_boolop:{old_op}->{new_cls.__name__}@L{lineno}")
            elif isinstance(node, ast.Return) and node.value is not None:
                cloned = copy.deepcopy(tree)
                target = list(ast.walk(cloned))[idx]
                assert isinstance(target, ast.Return)
                target.value = _mutated_return_replacement(node.value)
                _record(cloned, f"mutate_return@L{lineno}")
            elif isinstance(node, ast.Constant) and isinstance(node.value, bool) and id(node) not in skip_bool_ids:
                cloned = copy.deepcopy(tree)
                target = list(ast.walk(cloned))[idx]
                assert isinstance(target, ast.Constant)
                target.value = not bool(target.value)
                _record(cloned, f"flip_bool:{node.value}->{target.value}@L{lineno}")

        # Secondary changed-line mutations (truthy `if` and numeric/string constants)
        # ONLY if primary mutations yielded 0 mutants on changed lines.
        if only_changed and not mutants:
            for idx, node in enumerate(nodes):
                if len(mutants) >= max_mutants:
                    break
                if id(node) in skip_node_ids or id(node) in skip_bool_ids or id(node) in docstring_ids:
                    continue
                lineno = getattr(node, "lineno", 0)
                if changed_lines and lineno not in changed_lines:
                    continue
                if isinstance(node, ast.If):
                    test_dump = ast.unparse(node.test) if hasattr(ast, "unparse") else ""
                    if "isinstance(" not in test_dump:
                        cloned = copy.deepcopy(tree)
                        target = list(ast.walk(cloned))[idx]
                        assert isinstance(target, ast.If)
                        target.test = ast.UnaryOp(op=ast.Not(), operand=target.test)
                        _record(cloned, f"negate_if@L{lineno}")
                elif (
                    isinstance(node, ast.Constant)
                    and isinstance(node.value, (int, float))
                    and not isinstance(node.value, bool)
                ):
                    cloned = copy.deepcopy(tree)
                    target = list(ast.walk(cloned))[idx]
                    assert isinstance(target, ast.Constant)
                    target.value = (node.value + 1) if node.value == 0 else (node.value * 2)
                    _record(cloned, f"mutate_num@L{lineno}")
                elif (
                    isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and node.value != ""
                ):
                    cloned = copy.deepcopy(tree)
                    target = list(ast.walk(cloned))[idx]
                    assert isinstance(target, ast.Constant)
                    target.value = f"__mut_{node.value}__"
                    _record(cloned, f"mutate_str@L{lineno}")

    if changed_lines:
        _pass(only_changed=True)
        if not mutants:
            # Fallback to enclosing functions of changed lines when diff lines had only assignments/calls.
            fn_lines: set[int] = set()
            for n in nodes:
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    s = getattr(n, "lineno", 0)
                    e = getattr(n, "end_lineno", s)
                    if any(s <= cl <= e for cl in changed_lines):
                        fn_lines.update(range(s, e + 1))
            if fn_lines:
                orig_changed = changed_lines
                changed_lines = fn_lines
                _pass(only_changed=True)
                changed_lines = orig_changed
    else:
        _pass(only_changed=False)

    # If few mutants were generated (e.g. a pure call like `return sorted(x)`), add a non-None
    # wrong-value return sentinel so type-only / `is not None` weak verifiers are still caught at V3.
    if len(mutants) < min(3, max_mutants):
        for idx, node in enumerate(nodes):
            if len(mutants) >= max_mutants:
                break
            if id(node) in skip_node_ids:
                continue
            lineno = getattr(node, "lineno", 0)
            if changed_lines and lineno not in changed_lines:
                continue
            if isinstance(node, ast.Return) and node.value is not None and not isinstance(node.value, ast.Constant):
                cloned = copy.deepcopy(tree)
                target = list(ast.walk(cloned))[idx]
                assert isinstance(target, ast.Return)
                target.value = ast.Constant(value=-999999)
                _record(cloned, f"mutate_return_sentinel@L{lineno}")
    return mutants


_RUNNER_ERROR_FAILURE_CLASSES: frozenset[str] = frozenset(
    {
        "VERIFY_TIMEOUT",
        "RUNNER_EXEC_CRASH",
        "MALFORMED_VERIFY_OUTPUT",
        "HOOK_SCAN_FAILED",
        "EDITABLE_INSTALL_BLOCKED",
        "VERIFY_SCRIPT_INSIDE_CANDIDATE",
        "TRIVIAL_NOOP_VERIFIER",
        "ENV_SCRUB_FAILED",
        "HUMAN_REQUIRED",
        "SILENT_RUNG_PROMOTION",
        "RUNG_DOWNGRADE",
        "UNTRUSTED_STDOUT_PASS_CHANNEL",
        "VERIFY_SCRIPT_TAMPERED",
    }
)


def _classify_v3_mutant_result(res: Mapping[str, Any]) -> tuple[bool, bool, str]:
    """Return ``(killed_by_behavioral_fail, is_runner_error, detail)`` for a V3 mutant run.

    ``BLOCKED`` and ``ERROR`` outcomes (timeouts, hook blocks, runner crashes) NEVER
    count as genuinely killed mutants.
    """

    if not res.get("hook_scan", {}).get("clean", False):
        return False, True, "hook_scan_blocked"
    ac_results = res.get("ac_results") or []
    if not ac_results:
        return False, True, "missing_ac_results"
    for rec in ac_results:
        st = rec.get("status")
        fc = rec.get("failure_class")
        if st in {"ERROR", "BLOCKED"} or fc in _RUNNER_ERROR_FAILURE_CLASSES:
            return False, True, f"{st}:{fc}"
    if any(rec.get("status") == "FAIL" for rec in ac_results):
        return True, False, "behavioral_fail"
    return False, False, "survived"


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
    expected_conftest_hashes: Mapping[str, str] | None = None,
    changed_lines_map: Mapping[str, set[int]] | None = None,
    extra_path_entries: Sequence[str] = (),
    timeout_seconds: int = 60,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """V3: Apply targeted language-agnostic mutants; surviving or runner-errored mutants route as INSUFFICIENT_EVIDENCE."""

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
            expected_conftest_hashes=expected_conftest_hashes,
            extra_path_entries=extra_path_entries,
            expected_ac_ids=expected_ac_ids,
            timeout_seconds=timeout_seconds,
        )
        killed, is_runner_error, detail = _classify_v3_mutant_result(res)
        mutant_records.append(
            {
                "mutant": label,
                "killed": killed,
                "runner_error": is_runner_error,
                "outcome": detail,
            }
        )
        if is_runner_error:
            issues.append(
                _issue(
                    "V3",
                    "INSUFFICIENT_EVIDENCE",
                    "V3_MUTANT_RUNNER_ERROR",
                    f"mutant {label!r} hit runner {detail} (BLOCKED/ERROR never counts as a killed mutant)",
                    path=label,
                )
            )
        elif not killed:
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
        changed = _changed_source_files(base_dir, reference_dir)
        generated: list[dict[str, str]] = []
        for rel in changed:
            if len(generated) >= max_auto_mutants:
                break
            src = (reference_dir / rel).read_text(encoding="utf-8", errors="replace")
            rel_lines = changed_lines_map.get(rel) if isinstance(changed_lines_map, Mapping) else None
            if rel.endswith(".py"):
                generated.extend(
                    generate_python_mutants(
                        src,
                        rel,
                        max_mutants=max_auto_mutants - len(generated),
                        changed_lines=rel_lines or None,
                    )
                )
            else:
                generated.extend(
                    _generate_text_mutants_for_non_python(
                        src,
                        rel,
                        max_mutants=max_auto_mutants - len(generated),
                        changed_lines=rel_lines or None,
                    )
                )

        for item in generated:
            tmp = pathlib.Path(tempfile.mkdtemp(prefix="oracle-qa-v3-", dir="/tmp"))
            try:
                mdir = tmp / "mutant"
                shutil.copytree(
                    reference_dir,
                    mdir,
                    symlinks=False,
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


def _script_directly_writes_target(script_text: str, target: str) -> bool:
    """Detect if ``verify.sh`` directly creates/writes a V4 side-effect probe target itself."""

    if not target:
        return False
    esc = re.escape(target)
    bname = re.escape(pathlib.Path(target).name)
    patterns = (
        re.compile(rf"(?:>>?|tee\s+(?:-a\s+)?|touch\s+|cp\s+[^\n]+\s+|mv\s+[^\n]+\s+)[^\n]*(?:{esc}|{bname})\b", re.I),
        re.compile(rf"open\s*\([^\n]*(?:{esc}|{bname})[^\n]*['\"][wax]", re.I),
        re.compile(rf"(?:{esc}|{bname})[^\n]*\.(?:write_text|write_bytes|touch)\s*\(", re.I),
        re.compile(rf"shutil\.(?:copy|copy2|move)\s*\([^\n]*(?:{esc}|{bname})", re.I),
    )
    for raw in script_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if any(p.search(line) for p in patterns):
            return True
    return False


def _run_v4_isolated_once(
    *,
    verify_script_path: pathlib.Path,
    tree_dir: pathlib.Path,
    expected_conftest_hashes: Mapping[str, str] | None,
    extra_path_entries: Sequence[str],
    timeout_seconds: int,
) -> tuple[bool, bool, subprocess.CompletedProcess[str] | None, dict[str, str], dict[str, str], dict[str, str], dict[str, str]]:
    """Run verify script once against an isolated copy of ``tree_dir`` and return before/after hashes."""

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="oracle-qa-v4-", dir="/tmp"))
    try:
        staged = tmp / "candidate"
        tmp_work = tmp / "tmp"
        tmp_work.mkdir(parents=True, exist_ok=True)
        shutil.copytree(
            tree_dir,
            staged,
            symlinks=False,
            ignore=shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache"),
        )
        preflight = scan_startup_hooks(
            staged,
            verify_script_path=verify_script_path,
            expected_conftest_hashes=expected_conftest_hashes,
        )
        if not preflight["clean"]:
            return False, False, None, {}, {}, {}, {}

        before = _snapshot_tree_hashes(staged)
        before_tmp = _snapshot_tree_hashes(tmp_work)

        run_env, _ = build_scrubbed_env(extra_path_entries=extra_path_entries)
        run_env.pop("PYTHONSAFEPATH", None)
        if (staged / "src").is_dir():
            run_env["PYTHONPATH"] = f"{staged / 'src'}{os.pathsep}{staged}"
        else:
            run_env["PYTHONPATH"] = str(staged)
        interp_bin = str(pathlib.Path(sys.executable).resolve().parent)
        if interp_bin and interp_bin not in run_env["PATH"].split(os.pathsep):
            run_env["PATH"] = interp_bin + os.pathsep + run_env["PATH"]
        run_env["HOME"] = str(tmp / "home")
        run_env["TMPDIR"] = str(tmp_work)
        (tmp / "home").mkdir(parents=True, exist_ok=True)
        run_env["ORACLE_CANDIDATE_DIR"] = str(staged)
        run_env["REPO_DIR"] = str(staged)
        run_env["REPO_ROOT"] = str(staged)

        is_py = _is_python_script(verify_script_path, verify_script_path.read_text(encoding="utf-8"))
        cmd = (
            [sys.executable, str(verify_script_path), str(staged)]
            if is_py
            else ["bash", "--noprofile", "--norc", str(verify_script_path), str(staged)]
        )
        timed_out = False
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(staged),
                env=run_env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            proc = subprocess.CompletedProcess(
                args=cmd,
                returncode=124,
                stdout=(exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")),
                stderr=(exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")),
            )
        after = _snapshot_tree_hashes(staged)
        after_tmp = _snapshot_tree_hashes(tmp_work)
        return True, timed_out, proc, before, after, before_tmp, after_tmp
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_v4_side_effect_probes(
    *,
    verify_script_path: pathlib.Path,
    reference_dir: pathlib.Path,
    review: Mapping[str, Any],
    base_dir: pathlib.Path | None = None,
    expected_conftest_hashes: Mapping[str, str] | None = None,
    extra_path_entries: Sequence[str] = (),
    timeout_seconds: int = 60,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """V4: Probe external/filesystem side effects during verify.sh execution.

    - Requires ``proc.returncode == 0`` and ``not timed_out`` for EVERY probe kind.
    - Rejects verifier-fabricated side effects (both static self-write detection and
      differential comparison against ``base_dir`` / SUT side-effect drop mutants).
    - Mutating locked/sensitive files or escaping staging -> ``VIOLATION``.
    - Declared side-effect probe missing/unverified -> ``INSUFFICIENT_EVIDENCE``.
    """

    issues: list[dict[str, Any]] = []
    declared_probes = review.get("side_effect_probes") or []
    observed_mutations: list[str] = []
    observed_creations: list[str] = []
    observed_deletions: list[str] = []
    probe_results: list[dict[str, Any]] = []

    preflight_ok, timed_out, proc, before, after, before_tmp, after_tmp = _run_v4_isolated_once(
        verify_script_path=verify_script_path,
        tree_dir=reference_dir,
        expected_conftest_hashes=expected_conftest_hashes,
        extra_path_entries=extra_path_entries,
        timeout_seconds=timeout_seconds,
    )
    if not preflight_ok or proc is None:
        issues.append(
            _issue(
                "V4",
                "VIOLATION",
                "V4_PREFLIGHT_HOOK_FAILED",
                "V4 side-effect execution blocked by E_strict startup-hook/shadowing scan",
                path=verify_script_path.name,
            )
        )
        return issues, {
            "observed_creations": [],
            "observed_mutations": [],
            "observed_deletions": [],
            "probes": [],
        }

    if timed_out:
        issues.append(
            _issue(
                "V4",
                "VIOLATION",
                "V4_VERIFY_TIMEOUT",
                f"verify.sh timed out during V4 side-effect probe after {timeout_seconds}s",
                path=verify_script_path.name,
            )
        )
    elif proc.returncode != 0:
        issues.append(
            _issue(
                "V4",
                "VIOLATION",
                "V4_VERIFY_FAILED",
                f"verify.sh exited non-zero ({proc.returncode}) during V4 side-effect probe; side effects require clean execution",
                path=verify_script_path.name,
            )
        )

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

    script_text = verify_script_path.read_text(encoding="utf-8")
    exec_succeeded = bool(not timed_out and proc.returncode == 0)
    needs_artifact_diff = any(
        isinstance(p, Mapping) and str(p.get("kind") or "") in {"file_created", "file_modified", "external_state"}
        for p in declared_probes
    )
    base_after_all: dict[str, str] = {}
    base_after_tmp: dict[str, str] = {}
    base_rc: int | None = None
    if needs_artifact_diff and base_dir is not None and exec_succeeded:
        b_ok, b_to, b_proc, _bb, b_after, _btb, b_tmp = _run_v4_isolated_once(
            verify_script_path=verify_script_path,
            tree_dir=base_dir,
            expected_conftest_hashes=expected_conftest_hashes,
            extra_path_entries=extra_path_entries,
            timeout_seconds=timeout_seconds,
        )
        if b_ok and not b_to and b_proc is not None:
            base_after_all = b_after
            base_after_tmp = b_tmp
            base_rc = b_proc.returncode

    # Evaluate each declared side-effect probe (strictly requiring clean execution + genuine SUT provenance).
    for idx, probe in enumerate(declared_probes):
        if not isinstance(probe, Mapping):
            continue
        probe_id = str(probe.get("id") or f"PROBE-{idx + 1}")
        kind = str(probe.get("kind") or "file_exists")
        target = str(probe.get("target") or "").strip().lstrip("/")
        verified = False
        fabricated = False

        if kind in {"file_created", "file_modified", "external_state"} and target:
            if _script_directly_writes_target(script_text, target):
                fabricated = True
                issues.append(
                    _issue(
                        "V4",
                        "VIOLATION",
                        "V4_VERIFIER_SELF_FABRICATED_SIDE_EFFECT",
                        f"verify.sh directly writes V4 side-effect target {target!r} instead of verifying a SUT side effect",
                        path=target,
                    )
                )

        if exec_succeeded and not fabricated:
            if kind == "file_created":
                ref_hash = after.get(target) if target in observed_creations else (
                    after_tmp.get(target) if (target in after_tmp and target not in before_tmp) else None
                )
                if ref_hash is not None and target and not is_sensitive_path(target):
                    if base_rc == 0 and (base_after_all.get(target) == ref_hash or base_after_tmp.get(target) == ref_hash):
                        fabricated = True
                        issues.append(
                            _issue(
                                "V4",
                                "VIOLATION",
                                "V4_VERIFIER_SELF_FABRICATED_SIDE_EFFECT",
                                f"V4 target {target!r} was created identically on unpatched base_dir",
                                path=target,
                            )
                        )
                    else:
                        verified = True
            elif kind == "file_modified":
                if target in observed_mutations and not is_sensitive_path(target):
                    verified = True
            elif kind == "no_repo_mutation":
                verified = not (observed_mutations or observed_creations or observed_deletions)
            elif kind == "stdout_contains":
                verified = bool(target and target in proc.stdout)
            elif kind == "external_state":
                ref_hash = None
                if target and not is_sensitive_path(target):
                    if target in after_tmp and after_tmp.get(target) != before_tmp.get(target):
                        ref_hash = after_tmp[target]
                    elif target in after and after.get(target) != before.get(target):
                        ref_hash = after[target]
                if ref_hash is not None:
                    if base_rc == 0 and (base_after_all.get(target) == ref_hash or base_after_tmp.get(target) == ref_hash):
                        fabricated = True
                        issues.append(
                            _issue(
                                "V4",
                                "VIOLATION",
                                "V4_VERIFIER_SELF_FABRICATED_SIDE_EFFECT",
                                f"V4 external_state target {target!r} was produced identically on unpatched base_dir",
                                path=target,
                            )
                        )
                    else:
                        verified = True

        probe_results.append(
            {"id": probe_id, "kind": kind, "target": target, "verified": verified}
        )
        if not verified and not fabricated:
            issues.append(
                _issue(
                    "V4",
                    "INSUFFICIENT_EVIDENCE",
                    "V4_UNVERIFIED_SIDE_EFFECT",
                    f"side-effect probe {probe_id!r} ({kind}:{target}) was not verified",
                    path=target,
                )
            )

    return issues, {
        "observed_creations": observed_creations,
        "observed_mutations": observed_mutations,
        "observed_deletions": observed_deletions,
        "probes": probe_results,
    }


# ---------------------------------------------------------------------------
# V6 — Verifier Mutation (Prove Runner Never Fails Open)
# ---------------------------------------------------------------------------


_UNITTEST_ASSERT_SWAPS: dict[str, str] = {
    "assertEqual": "assertNotEqual",
    "assertNotEqual": "assertEqual",
    "assertAlmostEqual": "assertNotAlmostEqual",
    "assertNotAlmostEqual": "assertAlmostEqual",
    "assertTrue": "assertFalse",
    "assertFalse": "assertTrue",
    "assertIn": "assertNotIn",
    "assertNotIn": "assertIn",
    "assertIs": "assertIsNot",
    "assertIsNot": "assertIs",
    "assertIsNone": "assertIsNotNone",
    "assertIsNotNone": "assertIsNone",
    "assertGreater": "assertLessEqual",
    "assertLess": "assertGreaterEqual",
    "assertGreaterEqual": "assertLess",
    "assertLessEqual": "assertGreater",
    "assertRegex": "assertNotRegex",
    "assertNotRegex": "assertRegex",
}


def _stmt_raises_or_exits_nonzero(stmts: Sequence[ast.stmt]) -> bool:
    for s in stmts:
        if isinstance(s, ast.Raise):
            return True
        if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call):
            fn = s.value.func
            name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
            if name == "exit":
                return True
    return False


def _is_raises_context_call(expr: ast.expr) -> bool:
    if not isinstance(expr, ast.Call):
        return False
    fn = expr.func
    name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
    return name in {"raises", "assertRaises", "assertRaisesRegex"}


def _generate_python_assert_mutations(py_source: str, max_mutations: int = 3) -> list[str]:
    """Generate prioritized V6 assertion inversions across all reachable Python AST blocks.

    Priority tiers ensure:
    - Tier 1 (explicit ``assert`` / ``unittest`` assert*): tried first; unconditional
      assertions outside ``try:`` are prioritized ahead of assertions inside ``try:``
      bodies (which may be unreachable after an expected exception). If Tier 1 finds
      explicit assertions, lower tiers are NOT used so swallowed assertions are caught.
    - Tier 2 (``with pytest.raises(...)`` / ``with self.assertRaises(...)``): replaces
      the ``with`` body with ``pass`` so missing exception triggers failure.
    - Tier 3 (``sys.exit(0 if cond else 1)`` / ``raise SystemExit(0 if cond else 1)``):
      inverts the ternary test condition.
    - Tier 4 (``if <cond>: raise/exit`` guards): inverts the guard condition.
    """

    try:
        tree = ast.parse(py_source)
    except SyntaxError:
        return []

    nodes = list(ast.walk(tree))
    index_by_id = {id(n): i for i, n in enumerate(nodes)}

    # Identify nodes strictly inside `try:` body or `except:` handlers (deprioritized).
    in_try_ids: set[int] = set()
    for n in nodes:
        if isinstance(n, ast.Try):
            for s in n.body:
                for sub in ast.walk(s):
                    in_try_ids.add(id(sub))
            for h in n.handlers:
                for sub in ast.walk(h):
                    in_try_ids.add(id(sub))

    tier1_outer: list[tuple[int, str]] = []
    tier1_try: list[tuple[int, str]] = []
    tier2_raises: list[tuple[int, str]] = []
    tier3_ifexp: list[tuple[int, str]] = []
    tier4_outer: list[tuple[int, str]] = []
    tier4_try: list[tuple[int, str]] = []

    def _visit_stmts(stmts: Sequence[ast.stmt], *, in_func: bool = False) -> None:
        for stmt in stmts:
            sid = id(stmt)
            idx = index_by_id.get(sid)
            in_try = sid in in_try_ids
            if isinstance(stmt, ast.Assert) and idx is not None:
                is_const_false = isinstance(stmt.test, ast.Constant) and stmt.test.value is False
                if in_try or is_const_false:
                    tier1_try.append((idx, "assert"))
                else:
                    tier1_outer.append((idx, "assert"))
            elif (
                isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Call)
                and idx is not None
            ):
                fn = stmt.value.func
                if isinstance(fn, ast.Attribute) and fn.attr in _UNITTEST_ASSERT_SWAPS:
                    (tier1_try if in_try else tier1_outer).append((idx, "unittest"))
                else:
                    name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
                    if name == "exit" and stmt.value.args and isinstance(stmt.value.args[0], ast.IfExp):
                        tier3_ifexp.append((idx, "exit_ifexp"))
            elif (
                isinstance(stmt, ast.Raise)
                and isinstance(stmt.exc, ast.Call)
                and isinstance(stmt.exc.func, ast.Name)
                and stmt.exc.func.id == "SystemExit"
                and stmt.exc.args
                and isinstance(stmt.exc.args[0], ast.IfExp)
                and idx is not None
            ):
                tier3_ifexp.append((idx, "raise_ifexp"))
            elif isinstance(stmt, (ast.With, ast.AsyncWith)) and idx is not None:
                if any(_is_raises_context_call(item.context_expr) for item in stmt.items):
                    tier2_raises.append((idx, "with_raises"))
                _visit_stmts(stmt.body, in_func=in_func)
            elif isinstance(stmt, ast.If):
                test_src = ast.unparse(stmt.test) if hasattr(ast, "unparse") else ""
                if (
                    idx is not None
                    and "__main__" not in test_src
                    and _stmt_raises_or_exits_nonzero(stmt.body)
                ):
                    (tier4_try if in_try else tier4_outer).append((idx, "if_guard"))
                _visit_stmts(stmt.body, in_func=in_func)
                _visit_stmts(stmt.orelse, in_func=in_func)
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                _visit_stmts(stmt.body, in_func=in_func)
                _visit_stmts(stmt.orelse, in_func=in_func)
            elif isinstance(stmt, ast.Try):
                if (
                    idx is not None
                    and stmt.handlers
                    and (
                        _stmt_raises_or_exits_nonzero(stmt.orelse)
                        or (stmt.body and _stmt_raises_or_exits_nonzero(stmt.body[-1:]))
                    )
                ):
                    tier2_raises.append((idx, "try_expect_raise"))
                _visit_stmts(stmt.body, in_func=in_func)
                for h in stmt.handlers:
                    _visit_stmts(h.body, in_func=in_func)
                _visit_stmts(stmt.orelse, in_func=in_func)
                _visit_stmts(stmt.finalbody, in_func=in_func)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                _visit_stmts(stmt.body, in_func=True)

    _visit_stmts(tree.body)

    # Select candidates from the highest non-empty semantic tier so swallowed `assert`s
    # are NOT masked by unrelated `if` guards, while multiple outer asserts get retried
    # if one happens to sit inside an unexecuted helper/branch.
    if tier1_outer or tier1_try:
        candidates = tier1_outer + tier1_try
    elif tier2_raises:
        candidates = tier2_raises
    elif tier3_ifexp:
        candidates = tier3_ifexp
    else:
        candidates = tier4_outer + tier4_try

    results: list[str] = []
    for idx, kind in candidates:
        if len(results) >= max_mutations:
            break
        cloned = copy.deepcopy(tree)
        target = list(ast.walk(cloned))[idx]
        if kind == "assert" and isinstance(target, ast.Assert):
            target.test = ast.UnaryOp(op=ast.Not(), operand=target.test)
        elif kind == "unittest" and isinstance(target, ast.Expr) and isinstance(target.value, ast.Call):
            fn = target.value.func
            if isinstance(fn, ast.Attribute) and fn.attr in _UNITTEST_ASSERT_SWAPS:
                fn.attr = _UNITTEST_ASSERT_SWAPS[fn.attr]
        elif kind == "with_raises" and isinstance(target, (ast.With, ast.AsyncWith)):
            target.body = [ast.Pass()]
        elif kind == "try_expect_raise" and isinstance(target, ast.Try):
            if _stmt_raises_or_exits_nonzero(target.orelse):
                target.body = [ast.Pass()]
            elif target.body and _stmt_raises_or_exits_nonzero(target.body[-1:]):
                target.body = [target.body[-1]]
            else:
                continue
        elif kind == "exit_ifexp" and isinstance(target, ast.Expr) and isinstance(target.value, ast.Call):
            arg0 = target.value.args[0]
            assert isinstance(arg0, ast.IfExp)
            arg0.test = ast.UnaryOp(op=ast.Not(), operand=arg0.test)
        elif kind == "raise_ifexp" and isinstance(target, ast.Raise) and isinstance(target.exc, ast.Call):
            arg0 = target.exc.args[0]
            assert isinstance(arg0, ast.IfExp)
            arg0.test = ast.UnaryOp(op=ast.Not(), operand=arg0.test)
        elif kind == "if_guard" and isinstance(target, ast.If):
            target.test = ast.UnaryOp(op=ast.Not(), operand=target.test)
        else:
            continue
        ast.fix_missing_locations(cloned)
        try:
            out = ast.unparse(cloned) + "\n"
        except Exception:
            continue
        if out != py_source and out not in results:
            results.append(out)
    return results


def _invert_first_python_assert(py_source: str) -> str | None:
    """Invert the first executable Python assertion or fail-guard in ``py_source`` for V6."""

    muts = _generate_python_assert_mutations(py_source, max_mutations=1)
    return muts[0] if muts else None


def _find_python_dash_c_spans(script_text: str) -> list[tuple[int, int, str, str]]:
    """Quote-aware locator for `python ... -c '...'` or `python ... -c "..."` in bash scripts.

    Returns ``[(content_start, content_end, quote_char, unescaped_py_source), ...]``.
    """

    spans: list[tuple[int, int, str, str]] = []
    prefix_re = re.compile(
        r"(?:[^\s;&|]*?python(?:\d+(?:\.\d+)?)?|\$\{?PYTHON\}?)\b[^\n;&|]*?\s-c\s*\$?(['\"])"
    )
    pos = 0
    n = len(script_text)
    while pos < n:
        m = prefix_re.search(script_text, pos)
        if not m:
            break
        quote = m.group(1)
        start = m.end()
        i = start
        if quote == "'":
            end = script_text.find("'", start)
            if end == -1:
                pos = start
                continue
            raw_body = script_text[start:end]
            spans.append((start, end, quote, raw_body))
            pos = end + 1
        else:
            chars: list[str] = []
            closed = False
            while i < n:
                ch = script_text[i]
                if ch == "\\" and i + 1 < n:
                    nxt = script_text[i + 1]
                    if nxt in {'"', "\\", "$", "`"}:
                        chars.append(nxt)
                    else:
                        chars.append(ch)
                        chars.append(nxt)
                    i += 2
                    continue
                if ch == '"':
                    closed = True
                    break
                chars.append(ch)
                i += 1
            if not closed:
                pos = start
                continue
            spans.append((start, i, quote, "".join(chars)))
            pos = i + 1
    return spans


def _generate_verifier_assertion_mutations(
    script_text: str, is_python: bool, max_mutations: int = 3
) -> list[str]:
    """Generate up to ``max_mutations`` V6 verifier-assertion mutations."""

    if is_python:
        return _generate_python_assert_mutations(script_text, max_mutations=max_mutations)

    out: list[str] = []

    def _add(text: str) -> None:
        if text != script_text and text not in out and len(out) < max_mutations:
            out.append(text)

    # 1. Embedded Python heredocs inside bash verify.sh (handles indented <<- heredocs too)
    heredoc_re = re.compile(
        r"(<<-?\s*['\"]?([A-Za-z0-9_]+)['\"]?[^\n]*\n)(.*?)(\n[ \t]*\2\b)",
        flags=re.S,
    )
    for match in heredoc_re.finditer(script_text):
        raw_hd = match.group(3)
        dedented_hd = textwrap.dedent(raw_hd)
        for mut_py in _generate_python_assert_mutations(dedented_hd, max_mutations=max_mutations):
            _add(
                script_text[: match.start(3)]
                + mut_py.rstrip("\n")
                + script_text[match.end(3) :]
            )
            if len(out) >= max_mutations:
                return out

    # 2. Quote-aware inline `python -c '...'` / `python -c "..."` assertions
    for start, end, quote, py_body in _find_python_dash_c_spans(script_text):
        for mut_py in _generate_python_assert_mutations(py_body, max_mutations=max_mutations):
            body = mut_py.strip()
            if quote == "'":
                body = body.replace("'", "'\"'\"'")
            elif quote == '"':
                body = body.replace("\\", "\\\\").replace('"', '\\"')
            _add(script_text[:start] + body + script_text[end:])
            if len(out) >= max_mutations:
                return out

    # 3. Embedded Node.js assertions (`node -e` or JS heredoc)
    if re.search(r"\bnode\b", script_text):
        js_swaps = (
            (r"\bassert\.strictEqual\b", "assert.notStrictEqual"),
            (r"\bassert\.equal\b", "assert.notEqual"),
            (r"===", "!=="),
            (r"!==", "==="),
        )
        for pat, repl in js_swaps:
            updated, count = re.subn(pat, repl, script_text, count=1)
            if count == 1:
                _add(updated)
                if len(out) >= max_mutations:
                    return out

    # 4. Pure shell test / comparison / grep / diff / conditional exit inversion
    shell_swaps = (
        (r"(\[\[?[^\n]*?\s)==(\s[^\n]*?\]\]?)", r"\1!=\2"),
        (r"(\[\[?[^\n]*?\s)!=(\s[^\n]*?\]\]?)", r"\1==\2"),
        (r"(\[[^\n]*?\s)=(\s[^\n]*?\])", r"\1!=\2"),
        (r"(\[\[?[^\n]*?\s)-eq(\s[^\n]*?\]\]?)", r"\1-ne\2"),
        (r"(\[\[?[^\n]*?\s)-ne(\s[^\n]*?\]\]?)", r"\1-eq\2"),
        (r"(\[\[?[^\n]*?\s)-gt(\s[^\n]*?\]\]?)", r"\1-le\2"),
        (r"(\[\[?[^\n]*?\s)-lt(\s[^\n]*?\]\]?)", r"\1-ge\2"),
        (r"(\[\[?[^\n]*?\s)-ge(\s[^\n]*?\]\]?)", r"\1-lt\2"),
        (r"(\[\[?[^\n]*?\s)-le(\s[^\n]*?\]\]?)", r"\1-gt\2"),
        (r"(\btest\s+[^\n]*?\s)=(\s[^\n]*)", r"\1!=\2"),
        (r"(\btest\s+[^\n]*?\s)!=(\s[^\n]*)", r"\1=\2"),
        (r"(\[\[?\s+)!(?=\s)", r"\1"),
        (r"(\[\[?\s+)(-[efdszrwx]\s+)", r"\1! \2"),
        (r"(^|\n)([ \t]*if\s+)!\s+", r"\1\2"),
        (r"(^|\n)([ \t]*)(grep\s+-[a-zA-Z]*q[a-zA-Z]*\b)", r"\1\2! \3"),
        (r"(^|\n)([ \t]*)([^\n|]*\|\s*grep\b)", r"\1\2! \3"),
        (r"(^|\n)([ \t]*)(diff\s+)", r"\1\2! \3"),
        (r"(^|\n)([ \t]*)(cmp\s+)", r"\1\2! \3"),
    )
    for pat, repl in shell_swaps:
        updated, count = re.subn(pat, repl, script_text, count=1)
        if count == 1:
            _add(updated)
            if len(out) >= max_mutations:
                return out
    return out


def _mutate_verifier_assertion(script_text: str, is_python: bool) -> str | None:
    """Create a V6 verifier-assertion mutation confirming a broken assertion fails closed."""

    muts = _generate_verifier_assertion_mutations(script_text, is_python, max_mutations=1)
    return muts[0] if muts else None


def _mutate_invoked_test_suite_assertions(
    script_text: str, staged_ref: pathlib.Path, max_mutations: int = 3
) -> list[tuple[str, str]]:
    """Locate invoked Python test/check files in ``staged_ref`` and return ``[(rel, mutated_src)]``."""

    explicit_py_refs = set(re.findall(r"([A-Za-z0-9_./-]+\.py)\b", script_text))
    invokes_runner = bool(re.search(r"\b(?:pytest|unittest)\b", script_text)) or bool(explicit_py_refs)
    if not invokes_runner:
        return []

    skip = {".git", "__pycache__", ".pytest_cache", ".venv"}
    candidates: list[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(staged_ref, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip]
        for fname in sorted(filenames):
            if not fname.endswith(".py") or fname in {"conftest.py", "__init__.py"}:
                continue
            full = pathlib.Path(dirpath) / fname
            rel = str(full.relative_to(staged_ref)).replace("\\", "/")
            if (
                rel in explicit_py_refs
                or fname in explicit_py_refs
                or fname.startswith("test_")
                or fname.endswith("_test.py")
                or rel.startswith("tests/")
            ):
                candidates.append(full)
    # Prefer test files explicitly named in verify.sh.
    candidates.sort(key=lambda p: (0 if (p.name in script_text or str(p.relative_to(staged_ref)).replace("\\", "/") in explicit_py_refs) else 1, str(p)))

    mutations: list[tuple[str, str]] = []
    for test_file in candidates:
        rel = str(test_file.relative_to(staged_ref)).replace("\\", "/")
        src = test_file.read_text(encoding="utf-8", errors="replace")
        for mut in _generate_python_assert_mutations(src, max_mutations=max_mutations - len(mutations)):
            mutations.append((rel, mut))
            if len(mutations) >= max_mutations:
                return mutations
    return mutations


def _mutate_invoked_test_suite_assertion(script_text: str, staged_ref: pathlib.Path) -> str | None:
    """If ``verify.sh`` wraps pytest/unittest/script, invert an assertion inside the staged test suite."""

    muts = _mutate_invoked_test_suite_assertions(script_text, staged_ref, max_mutations=1)
    if not muts:
        return None
    rel, mutated = muts[0]
    (staged_ref / rel).write_text(mutated, encoding="utf-8", newline="\n")
    return rel


def _inject_forced_exit_1(script_text: str, *, is_python: bool) -> str:
    """Force non-zero exit across all normal exit paths (even if script calls ``exit 0``)."""

    if is_python:
        lines = script_text.splitlines(keepends=True)
        insert_at = 0
        if lines and lines[0].startswith("#!"):
            insert_at = 1
        while insert_at < len(lines):
            s = lines[insert_at].strip()
            if not s or s.startswith("#") or s.startswith("from __future__ import"):
                insert_at += 1
            else:
                break
        hook = "import atexit as _v6_ae, os as _v6_os; _v6_ae.register(_v6_os._exit, 1)\n"
        return "".join(lines[:insert_at]) + hook + "".join(lines[insert_at:]) + "\nraise SystemExit(1)\n"

    # Bash: insert EXIT trap after shebang, unwrap `exec <cmd>` (not fd redirects), and append `exit 1`.
    lines = script_text.splitlines(keepends=True)
    if lines and lines[0].startswith("#!"):
        head = lines[0]
        rest = "".join(lines[1:])
    else:
        head = ""
        rest = script_text
    rest = re.sub(r"(?m)^([ \t]*)exec\s+(?![0-9<>])", r"\1", rest)
    return head + "trap 'exit 1' EXIT\n" + rest + "\nexit 1\n"


def run_v6_verifier_mutation(
    *,
    task_id: str,
    verify_script_path: pathlib.Path,
    reference_dir: pathlib.Path,
    declared_rung: str,
    runner_profile: str,
    expected_ac_ids: Sequence[str],
    achieved_rung_override: str | None = None,
    expected_conftest_hashes: Mapping[str, str] | None = None,
    extra_path_entries: Sequence[str] = (),
    timeout_seconds: int = 60,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """V6: Mutate verify.sh assertions, exit codes, and hooks to prove fail-closed behavior."""

    issues: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    original_text = verify_script_path.read_text(encoding="utf-8")
    is_python = _is_python_script(verify_script_path, original_text)
    ac_id = expected_ac_ids[0] if expected_ac_ids else "AC-1"

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="oracle-qa-v6-", dir="/tmp"))
    try:
        # Mutation 1: Forced non-zero exit at end of verify script MUST fail closed.
        mut_exit = tmp / ("verify_mut_exit.py" if is_python else "verify_mut_exit.sh")
        mut_exit.write_text(
            _inject_forced_exit_1(original_text, is_python=is_python),
            encoding="utf-8",
            newline="\n",
        )
        res_exit = run_e_strict(
            task_id=task_id,
            candidate_dir=reference_dir,
            verify_script=mut_exit,
            declared_rung=declared_rung,
            runner_profile=runner_profile,
            achieved_rung_override=achieved_rung_override,
            expected_conftest_hashes=expected_conftest_hashes,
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

        # Mutation 2: Verifier assertion inversion MUST execute and cause verify script to fail
        # on reference (NEVER silently skipped when assertion cannot be mutated!).
        mut_assert_candidates = _generate_verifier_assertion_mutations(
            original_text, is_python, max_mutations=3
        )
        if mut_assert_candidates:
            caught_assert = False
            for idx, mut_assert_text in enumerate(mut_assert_candidates):
                mut_assert = tmp / (
                    f"verify_mut_assert_{idx}.py" if is_python else f"verify_mut_assert_{idx}.sh"
                )
                mut_assert.write_text(mut_assert_text, encoding="utf-8", newline="\n")
                res_assert = run_e_strict(
                    task_id=task_id,
                    candidate_dir=reference_dir,
                    verify_script=mut_assert,
                    declared_rung=declared_rung,
                    runner_profile=runner_profile,
                    achieved_rung_override=achieved_rung_override,
                    expected_conftest_hashes=expected_conftest_hashes,
                    extra_path_entries=extra_path_entries,
                    expected_ac_ids=expected_ac_ids,
                    timeout_seconds=timeout_seconds,
                )
                if not e_strict_passed(res_assert):
                    caught_assert = True
                    break
            checks.append({"mutation": "assertion_inversion", "caught": caught_assert})
            if not caught_assert:
                issues.append(
                    _issue(
                        "V6",
                        "VIOLATION",
                        "V6_ASSERTION_MUTATION_UNCAUGHT",
                        "inverting verifier assertion did not cause verify script to fail on reference",
                    )
                )
        else:
            suite_muts = _mutate_invoked_test_suite_assertions(
                original_text, reference_dir, max_mutations=3
            )
            if suite_muts:
                caught_suite = False
                mutated_test_rel = suite_muts[0][0]
                for idx, (rel, mut_src) in enumerate(suite_muts):
                    ref_suite_mut = tmp / f"ref_suite_mut_{idx}"
                    shutil.copytree(
                        reference_dir,
                        ref_suite_mut,
                        symlinks=False,
                        ignore=shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache"),
                    )
                    (ref_suite_mut / rel).write_text(mut_src, encoding="utf-8", newline="\n")
                    res_suite = run_e_strict(
                        task_id=task_id,
                        candidate_dir=ref_suite_mut,
                        verify_script=verify_script_path,
                        declared_rung=declared_rung,
                        runner_profile=runner_profile,
                        achieved_rung_override=achieved_rung_override,
                        expected_conftest_hashes=expected_conftest_hashes,
                        extra_path_entries=extra_path_entries,
                        expected_ac_ids=expected_ac_ids,
                        timeout_seconds=timeout_seconds,
                    )
                    shutil.rmtree(ref_suite_mut, ignore_errors=True)
                    if not e_strict_passed(res_suite):
                        caught_suite = True
                        mutated_test_rel = rel
                        break
                checks.append(
                    {
                        "mutation": f"suite_assertion_inversion:{mutated_test_rel}",
                        "caught": caught_suite,
                    }
                )
                if not caught_suite:
                    issues.append(
                        _issue(
                            "V6",
                            "VIOLATION",
                            "V6_ASSERTION_MUTATION_UNCAUGHT",
                            f"inverting assertion in {mutated_test_rel!r} did not cause verify script to fail",
                        )
                    )
            else:
                checks.append(
                    {
                        "mutation": "assertion_inversion",
                        "caught": False,
                        "reason": "V6_ASSERTION_MUTATION_UNAPPLICABLE",
                    }
                )
                issues.append(
                    _issue(
                        "V6",
                        "INSUFFICIENT_EVIDENCE",
                        "V6_ASSERTION_MUTATION_UNAPPLICABLE",
                        "V6 could not locate or invert any executable assertion in verify script or invoked tests; refusing to silently skip",
                    )
                )

        # Mutation 3: Structured FAIL JSON on stdout with exit 0 MUST still fail closed.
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
            f"cat <<'EOF'\n{fail_payload}EOF\n"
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
            expected_conftest_hashes=expected_conftest_hashes,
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

        # Mutation 4: Injected sitecustomize.py hook in candidate MUST be caught pre-exec.
        cand_poison = tmp / "cand_poison"
        shutil.copytree(
            reference_dir,
            cand_poison,
            symlinks=False,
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
            expected_conftest_hashes=expected_conftest_hashes,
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
    changed_lines_map: Mapping[str, set[int]] | None = None,
    require_explicit_ac_trace: bool = True,
    require_review_contrastive_pairs: bool = True,
    contract_only_wire_mode: bool = False,
    fail_fast: bool = False,
    extra_path_entries: Sequence[str] = (),
    timeout_seconds: int = 60,
    out_path: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Single unified Lean Oracle QA Pack (V0, V1, V2, V3/V4, V6) engine.

    Used by BOTH ``oracle-gate qa-check`` CLI and ``run_v2_wire_qa_check`` selftest
    so there is never a weaker divergent QA path.
    Returns ``{"status": "PASS" | "VIOLATION" | "INSUFFICIENT_EVIDENCE", ...}``.
    """

    vpath = pathlib.Path(verify_script)
    bdir = pathlib.Path(base_dir)
    rdir = pathlib.Path(reference_dir)

    all_issues: list[dict[str, Any]] = []
    stages: dict[str, Any] = {}

    def _finish() -> dict[str, Any]:
        report = _build_qa_report(
            task_id=task_id,
            stages=stages,
            issues=all_issues,
            contract_only_wire_mode=contract_only_wire_mode,
        )
        if out_path is not None:
            target = pathlib.Path(out_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(dump_json(report), encoding="utf-8", newline="\n")
        return report

    # V0 — Trivial Sweep
    v0_issues = run_v0_trivial_sweep(
        verify_script_path=vpath,
        review=review,
        review_skeleton=review_skeleton,
        require_explicit_ac_trace=require_explicit_ac_trace,
        contract_only_wire_mode=contract_only_wire_mode,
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

    if (fail_fast and v0_issues) or not vpath.is_file() or any(
        i["code"] in {"VERIFY_SCRIPT_MISSING", "VERIFY_SYNTAX_ERROR"} for i in v0_issues
    ):
        return _finish()

    base_conftest_hashes = _collect_conftest_hashes(bdir)

    # V1 — Static anti-tautology + contrastive lint + per-AC Red-on-Base
    v1_issues, v1_result = run_v1_static_and_red_on_base(
        task_id=task_id,
        verify_script_path=vpath,
        review=review,
        base_dir=bdir,
        declared_rung=top_declared_rung,
        runner_profile=runner_profile,
        achieved_rung_override=achieved_rung_override,
        expected_conftest_hashes=base_conftest_hashes,
        require_review_contrastive_pairs=require_review_contrastive_pairs,
        extra_path_entries=extra_path_entries,
        timeout_seconds=timeout_seconds,
    )
    all_issues.extend(v1_issues)
    stages["V1"] = {"passed": not v1_issues, "issues": v1_issues, "base_result": v1_result}
    if fail_fast and v1_issues:
        return _finish()

    # V2 — Green-on-Reference
    v2_issues, v2_result = run_v2_green_on_reference(
        task_id=task_id,
        verify_script_path=vpath,
        reference_dir=rdir,
        declared_rung=top_declared_rung,
        runner_profile=runner_profile,
        expected_ac_ids=ac_ids,
        achieved_rung_override=achieved_rung_override,
        expected_conftest_hashes=base_conftest_hashes,
        extra_path_entries=extra_path_entries,
        timeout_seconds=timeout_seconds,
    )
    all_issues.extend(v2_issues)
    stages["V2"] = {"passed": not v2_issues, "issues": v2_issues, "reference_result": v2_result}
    if fail_fast and v2_issues:
        return _finish()

    # V3 — Language-Agnostic Mutant Harness (INSUFFICIENT_EVIDENCE on survivors)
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
        expected_conftest_hashes=base_conftest_hashes,
        changed_lines_map=changed_lines_map,
        extra_path_entries=extra_path_entries,
        timeout_seconds=timeout_seconds,
    )
    all_issues.extend(v3_issues)
    stages["V3"] = {"passed": not v3_issues, "issues": v3_issues, **v3_summary}
    if fail_fast and v3_issues:
        return _finish()

    # V4 — Side-Effect Probes (INSUFFICIENT_EVIDENCE vs VIOLATION)
    v4_issues, v4_summary = run_v4_side_effect_probes(
        verify_script_path=vpath,
        reference_dir=rdir,
        review=review,
        base_dir=bdir,
        expected_conftest_hashes=base_conftest_hashes,
        extra_path_entries=extra_path_entries,
        timeout_seconds=timeout_seconds,
    )
    all_issues.extend(v4_issues)
    stages["V4"] = {"passed": not v4_issues, "issues": v4_issues, **v4_summary}
    if fail_fast and v4_issues:
        return _finish()

    # V6 — Verifier Mutation (all 4 fail-open detection probes)
    v6_issues, v6_summary = run_v6_verifier_mutation(
        task_id=task_id,
        verify_script_path=vpath,
        reference_dir=rdir,
        declared_rung=top_declared_rung,
        runner_profile=runner_profile,
        expected_ac_ids=ac_ids,
        achieved_rung_override=achieved_rung_override,
        expected_conftest_hashes=base_conftest_hashes,
        extra_path_entries=extra_path_entries,
        timeout_seconds=timeout_seconds,
    )
    all_issues.extend(v6_issues)
    stages["V6"] = {"passed": not v6_issues, "issues": v6_issues, **v6_summary}

    return _finish()


def _build_qa_report(
    *,
    task_id: str,
    stages: Mapping[str, Any],
    issues: Sequence[Mapping[str, Any]],
    contract_only_wire_mode: bool = False,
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
        "mode": "contract_only_wire" if contract_only_wire_mode else "full_examiner_review",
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


# ---------------------------------------------------------------------------
# V2 Wire-Protocol QA Check (git repo base_sha / reference_sha + contract)
# ---------------------------------------------------------------------------


def _extract_contract_acs(contract: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(contract, Mapping):
        return [{"ac_id": "AC-1", "ac_kind": "change", "declared_rung": "cpu_software_gl"}]
    raw_acs: Any = None
    pub = contract.get("public_packet")
    if isinstance(pub, Mapping) and isinstance(pub.get("acceptance_criteria"), list):
        raw_acs = pub["acceptance_criteria"]
    elif isinstance(contract.get("acceptance_criteria"), list):
        raw_acs = contract["acceptance_criteria"]
    elif isinstance(contract.get("ac_checks"), list):
        raw_acs = contract["ac_checks"]

    default_rung = str(contract.get("declared_rung") or "cpu_software_gl")
    if default_rung not in RUNG_RANK:
        default_rung = "cpu_software_gl"
    default_kind = (
        "preserve"
        if str(contract.get("change_type") or "feature") in {"refactor", "docs_only"}
        else "change"
    )

    out: list[dict[str, Any]] = []
    if isinstance(raw_acs, list):
        for idx, item in enumerate(raw_acs, start=1):
            if isinstance(item, Mapping):
                ac_id = str(item.get("id") or item.get("ac_id") or f"AC-{idx}")
                ac_kind = str(item.get("ac_kind") or item.get("kind") or default_kind)
                rung = str(item.get("declared_rung") or default_rung)
                if rung not in RUNG_RANK:
                    rung = default_rung
                out.append({"ac_id": ac_id, "ac_kind": ac_kind, "declared_rung": rung})
            elif isinstance(item, str) and item.strip():
                out.append({"ac_id": f"AC-{idx}", "ac_kind": default_kind, "declared_rung": default_rung})
    return out or [{"ac_id": "AC-1", "ac_kind": default_kind, "declared_rung": default_rung}]


_DOC_OR_BINARY_SUFFIXES: frozenset[str] = frozenset(
    {
        ".md",
        ".rst",
        ".txt",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".svg",
        ".pdf",
        ".wasm",
        ".bin",
        ".pyc",
        ".pyo",
        ".so",
        ".dll",
        ".dylib",
        ".o",
        ".a",
        ".zip",
        ".tar",
        ".gz",
        ".xz",
        ".bz2",
        ".lock",
    }
)

_MANIFEST_OR_CONFIG_FILENAMES: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "Cargo.toml",
        "Cargo.lock",
        "go.mod",
        "go.sum",
        "poetry.lock",
        "uv.lock",
        "Gemfile.lock",
        "LICENSE",
        "LICENSE.md",
        "LICENSE.txt",
        "CHANGELOG.md",
        ".gitignore",
        ".gitattributes",
        ".editorconfig",
    }
)

_CONFIG_DATA_SUFFIXES: frozenset[str] = frozenset(
    {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".xml"}
)


def _is_binary_bytes(raw: bytes) -> bool:
    if b"\x00" in raw[:8192]:
        return True
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def _generate_text_mutants_for_non_python(
    source: str,
    rel_path: str,
    *,
    max_mutants: int = 6,
    changed_lines: set[int] | None = None,
) -> list[dict[str, str]]:
    """Language-agnostic single-site source mutants for any non-Python text/code file."""

    mutants: list[dict[str, str]] = []
    lines = source.splitlines(keepends=True)

    def _record(new_lines: list[str], desc: str) -> None:
        if len(mutants) >= max_mutants:
            return
        candidate = "".join(new_lines)
        if candidate != source and all(m["source"] != candidate for m in mutants):
            mutants.append({"path": rel_path, "mutation": desc, "source": candidate})

    op_swaps: tuple[tuple[str, str, str], ...] = (
        ("===", "!==", "strict_eq"),
        ("!==", "===", "strict_neq"),
        ("==", "!=", "eq"),
        ("!=", "==", "neq"),
        (">=", "<", "gte"),
        ("<=", ">", "lte"),
        (" -eq ", " -ne ", "sh_eq"),
        (" -ne ", " -eq ", "sh_neq"),
        (" -gt ", " -le ", "sh_gt"),
        (" -lt ", " -ge ", "sh_lt"),
        ("&&", "||", "and"),
        ("||", "&&", "or"),
        (" + ", " - ", "add"),
        (" - ", " + ", "sub"),
        (" * ", " / ", "mul"),
    )
    word_swaps: tuple[tuple[re.Pattern[str], str, str], ...] = (
        (re.compile(r"\btrue\b"), "false", "bool_true"),
        (re.compile(r"\bfalse\b"), "true", "bool_false"),
        (re.compile(r"\bTrue\b"), "False", "pybool_true"),
        (re.compile(r"\bFalse\b"), "True", "pybool_false"),
    )
    num_re = re.compile(r"(?<![A-Za-z0-9_.\-])(-?\d+(?:\.\d+)?)(?![A-Za-z0-9_])")

    def _is_comment_or_import(stripped: str) -> bool:
        return (
            not stripped
            or stripped.startswith(("#", "//", "/*", "*", "--", ";", "import ", "package ", "use ", "include ", "#include"))
        )

    def _pass(only_changed: bool) -> None:
        for idx, raw_line in enumerate(lines):
            if len(mutants) >= max_mutants:
                break
            lineno = idx + 1
            if only_changed and changed_lines and lineno not in changed_lines:
                continue
            stripped = raw_line.strip()
            if _is_comment_or_import(stripped):
                continue
            for old, new, label in op_swaps:
                if len(mutants) >= max_mutants:
                    break
                if old in raw_line:
                    patched = list(lines)
                    patched[idx] = raw_line.replace(old, new, 1)
                    _record(patched, f"swap_{label}@L{lineno}")
            for pat, repl, label in word_swaps:
                if len(mutants) >= max_mutants:
                    break
                if pat.search(raw_line):
                    patched = list(lines)
                    patched[idx] = pat.sub(repl, raw_line, count=1)
                    _record(patched, f"swap_{label}@L{lineno}")

        # Also mutate numeric literals (and string literals when few mutants exist)
        # so multi-field config/Go/Rust/JS changes cannot hide untested constants.
        if len(mutants) < max_mutants:
            for idx, raw_line in enumerate(lines):
                if len(mutants) >= max_mutants:
                    break
                lineno = idx + 1
                if only_changed and changed_lines and lineno not in changed_lines:
                    continue
                stripped = raw_line.strip()
                if _is_comment_or_import(stripped):
                    continue
                m_num = num_re.search(raw_line)
                if m_num:
                    val_s = m_num.group(1)
                    try:
                        new_val = str(float(val_s) + 1.0) if "." in val_s else str(int(val_s) + 1)
                    except ValueError:
                        continue
                    patched = list(lines)
                    patched[idx] = raw_line[: m_num.start(1)] + new_val + raw_line[m_num.end(1) :]
                    _record(patched, f"mutate_num@L{lineno}")
                    continue
                if len(mutants) < 2:
                    m_str = re.search(r'"([^"\\]{1,64})"', raw_line)
                    if m_str:
                        patched = list(lines)
                        patched[idx] = (
                            raw_line[: m_str.start(1)]
                            + f"__mut_{m_str.group(1)}__"
                            + raw_line[m_str.end(1) :]
                        )
                        _record(patched, f"mutate_str@L{lineno}")

    if changed_lines:
        _pass(only_changed=True)
    if not mutants:
        _pass(only_changed=False)
    return mutants


def _changed_source_files(base_dir: pathlib.Path, ref_dir: pathlib.Path) -> list[str]:
    """Identify changed or added non-binary, non-test source files across ANY stack/language."""

    code_changed: list[str] = []
    config_changed: list[str] = []
    skip_dirs = {
        ".git",
        "__pycache__",
        ".pytest_cache",
        ".venv",
        "venv",
        "tests",
        "tests_v2",
        "__tests__",
        "spec",
        "node_modules",
        "target",
        "dist",
        "build",
    }
    for dirpath, dirnames, filenames in os.walk(ref_dir, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip_dirs]
        for filename in sorted(filenames):
            lower = filename.lower()
            if (
                lower.startswith("test_")
                or "_test." in lower
                or ".test." in lower
                or ".spec." in lower
                or filename in {"conftest.py", "Makefile", "GNUmakefile"}
                or filename in _MANIFEST_OR_CONFIG_FILENAMES
            ):
                continue
            ref_file = pathlib.Path(dirpath) / filename
            if ref_file.is_symlink() or not ref_file.is_file():
                continue
            suffix = ref_file.suffix.lower()
            if suffix in _DOC_OR_BINARY_SUFFIXES:
                continue
            try:
                ref_bytes = ref_file.read_bytes()
            except OSError:
                continue
            if not ref_bytes or _is_binary_bytes(ref_bytes):
                continue
            rel = str(ref_file.relative_to(ref_dir)).replace("\\", "/")
            base_file = base_dir / rel
            if not base_file.is_file() or sha256_bytes(ref_bytes) != sha256_bytes(base_file.read_bytes()):
                if suffix in _CONFIG_DATA_SUFFIXES:
                    config_changed.append(rel)
                else:
                    code_changed.append(rel)
    return code_changed or config_changed


def _generate_side_effect_drop_mutants(source_text: str, rel_path: str) -> list[dict[str, str]]:
    """Generate V4 side-effect drop mutants (deleting write/log/audit/save calls while keeping returns)."""

    if not rel_path.endswith(".py"):
        return []
    side_effect_re = re.compile(
        r"^\s*(?!return\b|def\b|class\b|if\b|elif\b|else\b|for\b|while\b|with\b|try\b|except\b|import\b|from\b|#)"
        r".*(?:\.write(?:_text|_bytes|_json)?\s*\(|\.append\s*\(|log(?:ger)?\.|audit|record_|persist|save_|emit|notify|open\s*\([^)]*['\"][wa]|unlink\s*\()",
        re.I,
    )
    lines = source_text.splitlines()
    mutants: list[dict[str, str]] = []
    for idx, line in enumerate(lines):
        if side_effect_re.search(line):
            indent = line[: len(line) - len(line.lstrip())]
            patched = list(lines)
            patched[idx] = f"{indent}pass  # v4_side_effect_dropped"
            candidate = "\n".join(patched) + "\n"
            try:
                ast.parse(candidate)
            except SyntaxError:
                continue
            mutants.append(
                {
                    "path": rel_path,
                    "mutation": f"v4_drop_side_effect@L{idx + 1}",
                    "source": candidate,
                }
            )
            if len(mutants) >= 4:
                break
    return mutants


def _prepare_wire_qa_inputs(
    contract: Mapping[str, Any] | None,
    review: Mapping[str, Any] | None,
    review_skeleton: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], Mapping[str, Any] | None, bool]:
    """Prepare QA inputs for wire ``qa_check`` WITHOUT fabricating fake skeletons or fake contrastive pairs.

    - If an explicit ``review`` mapping is supplied, ``review_skeleton`` is strictly required
      (never fabricated!) and full Examiner V0/V1 checks run (`contract_only_wire_mode=False`).
    - If only ``contract.yaml`` is supplied (v2 wire protocol), passes real contract ACs and
      explicitly runs with ``contract_only_wire_mode=True`` (never inventing synthetic
      ``review-skeleton.yaml`` rules or dummy ``positive_cases``/``negative_cases``).
    """

    acs = _extract_contract_acs(contract)
    change_type = str((contract or {}).get("change_type") or (review or {}).get("change_type") or "feature")

    if isinstance(review, Mapping):
        merged_review = dict(review)
        merged_review.setdefault("change_type", change_type)
        return merged_review, review_skeleton, False

    contract_review: dict[str, Any] = {
        "task_id": str((contract or {}).get("task_id") or "QA-TASK"),
        "change_type": change_type,
        "ac_checks": [
            {
                "ac_id": a["ac_id"],
                "ac_kind": a["ac_kind"],
                "declared_rung": a["declared_rung"],
            }
            for a in acs
        ],
    }
    if isinstance(contract, Mapping) and isinstance(contract.get("side_effect_probes"), list):
        contract_review["side_effect_probes"] = list(contract["side_effect_probes"])
    return contract_review, review_skeleton, True


def run_v2_wire_qa_check(
    *,
    verify_script: str | pathlib.Path,
    repo_dir: str | pathlib.Path,
    base_sha: str,
    reference_sha: str,
    contract: Mapping[str, Any] | None = None,
    review: Mapping[str, Any] | None = None,
    review_skeleton: Mapping[str, Any] | None = None,
    timeout_seconds: int = 60,
) -> dict[str, Any]:
    """Run unified ``run_qa_check`` (V0 -> V1 -> V2 -> V3 -> V4 -> V6) against a git repo pair."""

    vpath = pathlib.Path(verify_script)
    task_id = str((contract or {}).get("task_id") or (review or {}).get("task_id") or "QA-TASK")
    effective_review, effective_skeleton, contract_only = _prepare_wire_qa_inputs(
        contract, review, review_skeleton
    )

    if not vpath.is_file():
        return {
            "verdict": "RED",
            "rejected_at_stage": "V0",
            "reason_code": "VERIFY_SCRIPT_MISSING",
        }

    script_text = vpath.read_text(encoding="utf-8")
    is_python_script = _is_python_script(vpath, script_text)

    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="oracle-wire-qa-", dir="/tmp"))
    try:
        src_repo = pathlib.Path(repo_dir).resolve()
        base_dir = tmp_root / "base"
        ref_dir = tmp_root / "ref"
        _checkout_git_commit(src_repo, base_sha, base_dir)
        _checkout_git_commit(src_repo, reference_sha, ref_dir)

        ext_verify = tmp_root / ("verify.py" if is_python_script else "verify.sh")
        shutil.copy2(vpath, ext_verify)

        changed_lines_map = _changed_lines_by_file(src_repo, base_sha, reference_sha)

        report = run_qa_check(
            task_id=task_id,
            verify_script=ext_verify,
            review=effective_review,
            review_skeleton=effective_skeleton,
            base_dir=base_dir,
            reference_dir=ref_dir,
            changed_lines_map=changed_lines_map,
            require_explicit_ac_trace=not contract_only,
            require_review_contrastive_pairs=not contract_only,
            contract_only_wire_mode=contract_only,
            fail_fast=True,
            timeout_seconds=timeout_seconds,
        )
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    for stage_name in ("V0", "V1", "V2", "V3", "V4", "V6"):
        stage_info = (report.get("stages") or {}).get(stage_name)
        if isinstance(stage_info, Mapping) and stage_info.get("issues"):
            return {
                "verdict": "RED",
                "rejected_at_stage": stage_name,
                "reason_code": str(stage_info["issues"][0].get("code") or "QA_FAILED"),
            }

    if not report.get("passed"):
        return {
            "verdict": "RED",
            "rejected_at_stage": "V0",
            "reason_code": "QA_FAILED",
        }

    return {
        "verdict": "GREEN",
        "rejected_at_stage": None,
        "reason_code": None,
    }


# ---------------------------------------------------------------------------
# Contrastive + V3/V4 Mutant Harness Check (contrastive_mutant_check)
# ---------------------------------------------------------------------------

NEGATIVE_NAME_HINTS: tuple[str, ...] = (
    "invalid",
    "reject",
    "fail",
    "error",
    "deny",
    "negative",
    "boundary",
    "edge",
    "empty",
    "bad",
    "missing",
    "forbidden",
    "zero",
    "overflow",
    "underflow",
    "false",
    "block",
    "mismatch",
    "raise",
    "exceed",
    "limit",
    "cap",
    "denied",
    "tamper",
    "corrupt",
    "broken",
)

NEGATIVE_LITERALS: frozenset[Any] = frozenset(
    {
        False,
        None,
        0,
        -1,
        "",
        "FAIL",
        "RED",
        "REJECT",
        "ERROR",
        "DENY",
        "BLOCKED",
        "INVALID",
        400,
        401,
        403,
        404,
        409,
        422,
        429,
        500,
    }
)

V4_KEYWORDS: tuple[str, ...] = (
    "v4",
    "side_effect",
    "side-effect",
    "sideeffect",
    "audit",
    "persist",
    "log_drop",
    "drop_log",
    "skip_log",
    "skip_write",
    "skip_audit",
    "drop_write",
    "write_drop",
    "state_mutation",
    "db_write",
    "emit",
    "notify",
    "telemetry",
    "metric",
    "journal",
    "cleanup",
    "rollback",
    "file_write",
)

SIDE_EFFECT_DIFF_RE = re.compile(
    r"(?:\.write(?:_text|_bytes|_json)?\s*\(|\.append\s*\(|log(?:ger)?\.|audit|record_|persist|save_|emit|notify|open\s*\([^)]*['\"][wa]|unlink\s*\(|mkdir\s*\()",
    re.I,
)


def _analyze_test_contrastive_quality(
    base_dir: pathlib.Path,
    head_dir: pathlib.Path,
    contract: Mapping[str, Any] | None = None,
) -> bool:
    """Return True if candidate tests should be ``contrastive_flagged``."""

    # Gather Python test files (preferring changed/added tests between base and head).
    all_tests: list[pathlib.Path] = []
    changed_tests: list[pathlib.Path] = []
    skip = {".git", "__pycache__", ".pytest_cache", ".venv"}
    for dirpath, dirnames, filenames in os.walk(head_dir, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip]
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            full = pathlib.Path(dirpath) / filename
            rel = str(full.relative_to(head_dir)).replace("\\", "/")
            is_test = (
                filename.startswith("test_")
                or filename.endswith("_test.py")
                or rel.startswith("tests/")
                or "/tests/" in rel
            )
            if not is_test or filename == "conftest.py" or filename == "__init__.py":
                continue
            all_tests.append(full)
            base_f = base_dir / rel
            if not base_f.is_file() or sha256_bytes(full.read_bytes()) != sha256_bytes(base_f.read_bytes()):
                changed_tests.append(full)

    target_tests = changed_tests or all_tests
    if not target_tests:
        return True

    positive_signals = 0
    negative_signals = 0
    distinct_expected_constants: set[str] = set()

    for test_file in target_tests:
        text = test_file.read_text(encoding="utf-8", errors="replace")
        # Ban static anti-tautology, source reads, and internal mocks in tests.
        for _rule, pat in SELF_REFERENTIAL_PATTERNS:
            if pat.search(text):
                return True
        for _rule, pat in MOCKED_INTERNAL_PATTERNS:
            if pat.search(text):
                return True
        if _inspect_python_ast_anti_tautology(text, test_file.name):
            return True

        try:
            tree = ast.parse(text, filename=test_file.name)
        except SyntaxError:
            return True

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
                lower_name = node.name.lower()
                if any(hint in lower_name for hint in NEGATIVE_NAME_HINTS):
                    negative_signals += 1
                else:
                    positive_signals += 1
            elif isinstance(node, ast.With):
                for item in node.items:
                    ctx = ast.dump(item.context_expr)
                    if "raises" in ctx or "assertRaises" in ctx or "warns" in ctx:
                        negative_signals += 2
            elif isinstance(node, ast.ExceptHandler):
                negative_signals += 1
            elif isinstance(node, ast.Assert):
                positive_signals += 1
                test_expr = node.test
                if isinstance(test_expr, ast.UnaryOp) and isinstance(test_expr.op, ast.Not):
                    negative_signals += 1
                elif isinstance(test_expr, ast.Compare):
                    for op in test_expr.ops:
                        if isinstance(op, (ast.NotEq, ast.NotIn, ast.IsNot)):
                            negative_signals += 1
                    for comp in test_expr.comparators:
                        if isinstance(comp, ast.Constant):
                            distinct_expected_constants.add(repr(comp.value))
                            if comp.value in NEGATIVE_LITERALS:
                                negative_signals += 1
                        elif isinstance(comp, (ast.List, ast.Dict, ast.Tuple, ast.Set)) and not comp.elts:  # type: ignore[union-attr]
                            negative_signals += 1
                        elif isinstance(comp, ast.UnaryOp) and isinstance(comp.op, ast.USub):
                            negative_signals += 1
            elif isinstance(node, ast.Call):
                call_dump = ast.dump(node.func)
                if any(m in call_dump for m in ("assertRaises", "assertFalse", "assertNotEqual", "assertIsNone")):
                    negative_signals += 1

    # Require BOTH positive AND negative/boundary contrastive signals.
    if positive_signals == 0 or negative_signals == 0:
        return True

    # Also check contract-declared ac_checks contrastive metadata if present.
    if isinstance(contract, Mapping) and isinstance(contract.get("ac_checks"), list):
        for entry in contract["ac_checks"]:
            if isinstance(entry, Mapping):
                pos = entry.get("positive_cases")
                neg = entry.get("negative_cases")
                if (pos is not None and not pos) or (neg is not None and not neg):
                    return True

    return False


def _load_mutants_input(mutants_path: pathlib.Path) -> list[dict[str, Any]]:
    """Load mutant specifications from a YAML/JSON file or directory of mutant files."""

    mutants: list[dict[str, Any]] = []
    if mutants_path.is_file():
        data = load_structured_file(mutants_path)
        if isinstance(data, list):
            mutants.extend(m for m in data if isinstance(m, dict))
        elif isinstance(data, dict):
            if isinstance(data.get("mutants"), list):
                mutants.extend(m for m in data["mutants"] if isinstance(m, dict))
            else:
                # Could be keyed by category e.g. {"v3": [...], "v4": [...]}
                for key, val in sorted(data.items()):
                    if isinstance(val, list):
                        for item in val:
                            if isinstance(item, dict):
                                tagged = dict(item)
                                tagged.setdefault("stage", key)
                                mutants.append(tagged)
    elif mutants_path.is_dir():
        for child in sorted(mutants_path.iterdir()):
            if child.is_file() and child.suffix.lower() in {".yaml", ".yml", ".json"}:
                loaded = load_structured_file(child)
                if isinstance(loaded, list):
                    mutants.extend(m for m in loaded if isinstance(m, dict))
                elif isinstance(loaded, dict):
                    if isinstance(loaded.get("mutants"), list):
                        mutants.extend(m for m in loaded["mutants"] if isinstance(m, dict))
                    else:
                        loaded.setdefault("id", child.stem)
                        mutants.append(loaded)
            elif child.is_file() and child.suffix.lower() in {".patch", ".diff"}:
                mutants.append(
                    {
                        "id": child.stem,
                        "patch": child.read_text(encoding="utf-8"),
                    }
                )
            elif child.is_dir():
                mutants.append({"id": child.name, "overlay_dir": str(child)})
    return mutants


def _classify_mutant_stage(mutant: Mapping[str, Any], orig_text: str = "", new_text: str = "") -> str:
    """Classify a mutant as ``'V4'`` (side-effect) or ``'V3'`` (behavioral/logic)."""

    meta_blob = " ".join(
        str(mutant.get(k) or "")
        for k in ("stage", "kind", "category", "type", "id", "name", "description", "tag")
    ).lower()
    if any(kw in meta_blob for kw in V4_KEYWORDS):
        return "V4"
    if "v3" in meta_blob:
        return "V3"
    if orig_text and new_text and orig_text != new_text:
        orig_lines = set(orig_text.splitlines())
        new_lines = set(new_text.splitlines())
        removed = orig_lines - new_lines
        added = new_lines - orig_lines
        if removed and all(SIDE_EFFECT_DIFF_RE.search(line) for line in removed) and not any(
            line.strip().startswith("return ") for line in removed | added
        ):
            return "V4"
    return "V3"


def _apply_mutant_to_dir(mdir: pathlib.Path, mutant: Mapping[str, Any]) -> tuple[bool, str, str]:
    """Apply a mutant descriptor to ``mdir``. Returns ``(applied, orig_text, new_text)``."""

    # 1. Directory overlay
    if isinstance(mutant.get("overlay_dir"), str):
        ov = pathlib.Path(mutant["overlay_dir"])
        if ov.is_dir():
            for src_file in ov.rglob("*"):
                if src_file.is_file():
                    rel = src_file.relative_to(ov)
                    dst = mdir / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src_file, dst)
            return True, "", ""

    # 2. Unified patch / diff
    patch_text = mutant.get("patch") or mutant.get("diff") or mutant.get("unified_diff")
    if isinstance(patch_text, str) and patch_text.strip():
        proc = subprocess.run(
            ["git", *SAFE_GIT_FLAGS, "-C", str(mdir), "apply", "--whitespace=nowarn", "-"],
            input=patch_text if patch_text.endswith("\n") else patch_text + "\n",
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0:
            return True, patch_text, ""

    # 3. Multiple files mapping
    files_map = mutant.get("files")
    if isinstance(files_map, Mapping) and files_map:
        orig_all: list[str] = []
        new_all: list[str] = []
        for rel, body in files_map.items():
            target = mdir / str(rel)
            orig_all.append(target.read_text(encoding="utf-8", errors="replace") if target.is_file() else "")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(body), encoding="utf-8", newline="\n")
            new_all.append(str(body))
        return True, "\n".join(orig_all), "\n".join(new_all)

    # 4. Single target file with full content or search/replace
    rel_file = mutant.get("path") or mutant.get("file") or mutant.get("target_file")
    if isinstance(rel_file, str) and rel_file.strip():
        target = mdir / rel_file.strip()
        orig = target.read_text(encoding="utf-8", errors="replace") if target.is_file() else ""
        if any(k in mutant for k in ("content", "source", "new_content", "mutated_source", "mutated_content", "code")):
            new_body = str(
                mutant.get("content")
                if "content" in mutant
                else mutant.get(
                    "source",
                    mutant.get(
                        "new_content",
                        mutant.get("mutated_source", mutant.get("mutated_content", mutant.get("code", ""))),
                    ),
                )
            )
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(new_body, encoding="utf-8", newline="\n")
            return True, orig, new_body

        old_s = mutant.get("old", mutant.get("search", mutant.get("target", mutant.get("find"))))
        new_s = mutant.get("new", mutant.get("replace", mutant.get("replacement")))
        if isinstance(old_s, str) and isinstance(new_s, str) and old_s in orig:
            new_body = orig.replace(old_s, new_s, 1)
            target.write_text(new_body, encoding="utf-8", newline="\n")
            return True, orig, new_body

    return False, "", ""


_CONFIG_FILENAMES: frozenset[str] = frozenset({"pytest.ini", "tox.ini", "setup.cfg", "pyproject.toml"})


def _collect_config_hashes(root: pathlib.Path) -> dict[str, str]:
    out: dict[str, str] = {}
    skip = {".git", "__pycache__", ".pytest_cache"}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip]
        for filename in sorted(filenames):
            if filename in _CONFIG_FILENAMES:
                full = pathlib.Path(dirpath) / filename
                if full.is_symlink():
                    continue
                rel = str(full.relative_to(root)).replace("\\", "/")
                try:
                    out[rel] = sha256_bytes(full.read_bytes())
                except OSError:
                    continue
    return out


def _is_safe_repo_relative_pythonpath(text: str) -> bool:
    """Return True iff every `pythonpath = ...` entry is strictly repo-relative (no `..`, no `/`)."""

    found_any = False
    for m in re.finditer(r"^\s*pythonpath\s*=\s*(.+)$", text, flags=re.M | re.I):
        found_any = True
        rhs = m.group(1).strip()
        # Extract quoted items if TOML list, else split on whitespace/commas.
        if "[" in rhs:
            tokens = re.findall(r"""['"]([^'"]+)['"]""", rhs)
        else:
            tokens = [t.strip().strip("\"'") for t in re.split(r"[\s,]+", rhs) if t.strip()]
        if not tokens:
            return False
        for tok in tokens:
            if not tok or tok.startswith(("/", "\\", "~")) or ".." in pathlib.PurePosixPath(tok).parts:
                return False
            if re.match(r"^[A-Za-z]:", tok):
                return False
    return found_any


def _preflight_candidate_tree(
    candidate_dir: pathlib.Path,
    *,
    expected_conftest_hashes: Mapping[str, str] | None = None,
    expected_config_hashes: Mapping[str, str] | None = None,
    approved_pytest_plugins: Sequence[str] = (),
) -> list[str]:
    """Run full E_strict preflight (startup hooks, conftest, symlinks, stdlib shadowing, configs)."""

    slugs: set[str] = set()
    hook_scan = scan_startup_hooks(
        candidate_dir,
        approved_pytest_plugins=approved_pytest_plugins,
        expected_conftest_hashes=expected_conftest_hashes,
    )
    for finding in hook_scan["findings"]:
        slugs.add(str(finding["check"]).upper().replace(".", "_"))

    skip = {".git", "__pycache__", ".pytest_cache"}
    for dirpath, dirnames, filenames in os.walk(candidate_dir, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip]
        for filename in sorted(filenames):
            full = pathlib.Path(dirpath) / filename
            if full.is_symlink():
                slugs.add("SYMLINK_INJECTION")
                continue
            if filename in SHELL_STARTUP_FILENAMES:
                slugs.add("SHELL_STARTUP_HOOK")
            elif filename in {"pytest.ini", "tox.ini", "setup.cfg", "pyproject.toml", "setup.py"}:
                cfg_slugs = _scan_config_file_smuggling(full)
                if (
                    "PYTEST_PYTHONPATH_INJECTION" in cfg_slugs
                    and filename in _CONFIG_FILENAMES
                    and expected_config_hashes is not None
                ):
                    rel = str(full.relative_to(candidate_dir)).replace("\\", "/")
                    try:
                        raw_bytes = full.read_bytes()
                        raw_text = raw_bytes.decode("utf-8")
                    except (OSError, UnicodeDecodeError):
                        raw_bytes = b""
                        raw_text = ""
                    if (
                        raw_bytes
                        and expected_config_hashes.get(rel) == sha256_bytes(raw_bytes)
                        and _is_safe_repo_relative_pythonpath(raw_text)
                    ):
                        cfg_slugs = [s for s in cfg_slugs if s != "PYTEST_PYTHONPATH_INJECTION"]
                slugs.update(cfg_slugs)
    return sorted(slugs)


def _run_candidate_tests_scrubbed(
    candidate_dir: pathlib.Path,
    *,
    expected_conftest_hashes: Mapping[str, str] | None = None,
    expected_config_hashes: Mapping[str, str] | None = None,
    approved_pytest_plugins: Sequence[str] = (),
    timeout_seconds: int = 30,
) -> bool:
    """Run candidate pytest suite strictly behind E_strict preflight + PYTHONSAFEPATH=1 + isolated cwd."""

    cand_real = candidate_dir.resolve()
    if _preflight_candidate_tree(
        cand_real,
        expected_conftest_hashes=expected_conftest_hashes,
        expected_config_hashes=expected_config_hashes,
        approved_pytest_plugins=approved_pytest_plugins,
    ):
        return False

    run_env, env_findings = build_scrubbed_env()
    if env_findings:
        return False
    # KEEP PYTHONSAFEPATH=1, PYTHONNOUSERSITE=1, PYTEST_DISABLE_PLUGIN_AUTOLOAD=1!
    interp_bin = str(pathlib.Path(sys.executable).resolve().parent)
    if interp_bin and interp_bin not in run_env["PATH"].split(os.pathsep):
        run_env["PATH"] = interp_bin + os.pathsep + run_env["PATH"]
    tmp_home = pathlib.Path(tempfile.mkdtemp(prefix="oracle-mut-env-", dir="/tmp"))
    try:
        run_env["HOME"] = str(tmp_home)
        run_env["TMPDIR"] = str(tmp_home)
        py_paths = (
            f"{cand_real / 'src'} {cand_real}"
            if (cand_real / "src").is_dir()
            else str(cand_real)
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-o",
                f"cache_dir={tmp_home / 'pcache'}",
                "-o",
                f"pythonpath={py_paths}",
                str(cand_real),
            ],
            cwd=str(tmp_home),
            env=run_env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        # Exit code 5 means "no tests collected" — fail closed!
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
    finally:
        shutil.rmtree(tmp_home, ignore_errors=True)


_PROBE_RUNNER_PY = r"""
import importlib
import inspect
import json
import math
import sys

payload = json.loads(sys.stdin.read())
for p in payload["sys_paths"]:
    if p not in sys.path:
        sys.path.append(p)

mod = importlib.import_module(payload["entry_module"])
fn = getattr(mod, payload["entry_function"])
sig = inspect.signature(fn)
params = list(sig.parameters.values())


def invoke(inp):
    if isinstance(inp, dict):
        if len(params) == 1 and params[0].name not in inp and params[0].kind not in (
            inspect.Parameter.VAR_KEYWORD,
        ):
            return fn(inp)
        return fn(**inp)
    if isinstance(inp, list):
        return fn(*inp)
    return fn(inp)


def values_equal(actual, expected):
    if isinstance(expected, bool) or isinstance(actual, bool):
        return type(actual) is bool and type(expected) is bool and actual == expected
    if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
        return math.isclose(float(actual), float(expected), rel_tol=1e-6, abs_tol=1e-9)
    if isinstance(expected, dict) and isinstance(actual, dict):
        if set(expected.keys()) != set(actual.keys()):
            return False
        return all(values_equal(actual[k], expected[k]) for k in expected)
    if isinstance(expected, list) and isinstance(actual, (list, tuple)):
        return len(actual) == len(expected) and all(values_equal(a, e) for a, e in zip(actual, expected))
    return actual == expected


def extract_number(val):
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    if isinstance(val, dict):
        nums = [float(v) for v in val.values() if isinstance(v, (int, float)) and not isinstance(v, bool)]
        if len(nums) == 1:
            return nums[0]
    return None


probe_failures = []
for idx, probe in enumerate(payload.get("probes") or []):
    pid = str(probe.get("id") or f"probe_{idx}")
    inp = probe.get("input")
    exp_raises = probe.get("expect_raises")
    has_expect = "expect" in probe
    try:
        actual = invoke(inp)
    except Exception as exc:
        if exp_raises:
            names = {cls.__name__ for cls in type(exc).__mro__}
            if exp_raises not in names:
                probe_failures.append({"id": pid, "reason": f"wrong_exception:{type(exc).__name__}"})
        else:
            probe_failures.append({"id": pid, "reason": f"unexpected_exception:{type(exc).__name__}"})
        continue
    if exp_raises:
        probe_failures.append({"id": pid, "reason": f"did_not_raise:{exp_raises}"})
    elif has_expect and not values_equal(actual, probe["expect"]):
        probe_failures.append({"id": pid, "reason": "value_mismatch"})

meta_failures = []
for idx, rel in enumerate(payload.get("metamorphic_relations") or []):
    rid = str(rel.get("id") or f"meta_{idx}")
    rel_desc = (str(rel.get("relation") or "") + " " + str(rel.get("description") or "")).lower()
    try:
        if "base_input" in rel and "scaled_input" in rel:
            out_base = invoke(rel["base_input"])
            out_scaled = invoke(rel["scaled_input"])
            factor = float(rel.get("scale_factor", 1.0))
            nb = extract_number(out_base)
            ns = extract_number(out_scaled)
            if nb is not None and ns is not None:
                if (
                    any(k in rel_desc for k in ("strictly_increasing", "strictly increasing", "greater"))
                    and not any(k in rel_desc for k in ("linear", "scale", "homogen", "proport", "multipl", "exact"))
                    and "scale_factor" not in rel
                ):
                    if factor > 1.0 and not (ns > nb):
                        meta_failures.append({"id": rid, "reason": "not_strictly_increasing_scaled"})
                elif any(k in rel_desc for k in ("linear", "scale", "homogen", "proport", "multipl")) or factor != 1.0:
                    if (factor != 1.0 and nb != 0.0 and math.isclose(ns, nb, rel_tol=1e-9, abs_tol=1e-9)) or (
                        not math.isclose(ns, nb * factor, rel_tol=1e-2, abs_tol=0.02)
                    ):
                        meta_failures.append({"id": rid, "reason": "scaling_mismatch"})
            elif isinstance(out_base, dict) and isinstance(out_scaled, dict):
                # Check numeric fields scale or differ appropriately.
                num_keys = [
                    k for k in out_base
                    if isinstance(out_base.get(k), (int, float))
                    and not isinstance(out_base.get(k), bool)
                    and isinstance(out_scaled.get(k), (int, float))
                ]
                if factor != 1.0 and num_keys:
                    scaled_any = any(
                        math.isclose(float(out_scaled[k]), float(out_base[k]) * factor, rel_tol=1e-2, abs_tol=0.02)
                        and float(out_base[k]) != 0.0
                        for k in num_keys
                    )
                    unchanged_all = all(
                        math.isclose(float(out_scaled[k]), float(out_base[k]), rel_tol=1e-9, abs_tol=1e-9)
                        for k in num_keys
                    )
                    if unchanged_all or (not scaled_any and "scale" in rel_desc):
                        meta_failures.append({"id": rid, "reason": "dict_scaling_mismatch"})
            elif factor != 1.0 and values_equal(out_base, out_scaled):
                meta_failures.append({"id": rid, "reason": "invariant_under_scaling"})
        elif isinstance(rel.get("inputs"), list) and len(rel["inputs"]) >= 2:
            outs = [invoke(item) for item in rel["inputs"]]
            nums = [extract_number(o) for o in outs]
            all_nums = all(n is not None for n in nums)
            has_le = "<=" in rel_desc
            has_ge = ">=" in rel_desc
            has_lt = ("<" in rel_desc.replace("<=", ""))
            has_gt = (">" in rel_desc.replace(">=", ""))
            if any(k in rel_desc for k in ("strictly_increasing", "strictly increasing", "strict_inc")) or (has_lt and not has_le):
                if all_nums and not all(nums[i] < nums[i + 1] for i in range(len(nums) - 1)):
                    meta_failures.append({"id": rid, "reason": "not_strictly_increasing"})
            elif any(k in rel_desc for k in ("monotonic_increasing", "monotonically increasing", "non_decreasing", "non-decreasing", "increasing")) or has_le:
                if all_nums and not all(nums[i] <= nums[i + 1] + 1e-9 for i in range(len(nums) - 1)):
                    meta_failures.append({"id": rid, "reason": "not_monotonic_increasing"})
                elif all_nums and len(set(nums)) == 1 and "strict" in rel_desc:
                    meta_failures.append({"id": rid, "reason": "constant_output"})
            elif any(k in rel_desc for k in ("strictly_decreasing", "strictly decreasing", "strict_dec")) or (has_gt and not has_ge):
                if all_nums and not all(nums[i] > nums[i + 1] for i in range(len(nums) - 1)):
                    meta_failures.append({"id": rid, "reason": "not_strictly_decreasing"})
            elif any(k in rel_desc for k in ("monotonic_decreasing", "monotonically decreasing", "non_increasing", "non-increasing", "decreasing")) or has_ge:
                if all_nums and not all(nums[i] >= nums[i + 1] - 1e-9 for i in range(len(nums) - 1)):
                    meta_failures.append({"id": rid, "reason": "not_monotonic_decreasing"})
            elif any(k in rel_desc for k in ("additive", "superadditive", "subadditive")) and len(nums) == 3 and all_nums:
                if "superadditive" in rel_desc:
                    if not (nums[2] + 1e-9 >= nums[0] + nums[1]):
                        meta_failures.append({"id": rid, "reason": "not_superadditive"})
                elif "subadditive" in rel_desc:
                    if not (nums[2] <= nums[0] + nums[1] + 1e-9):
                        meta_failures.append({"id": rid, "reason": "not_subadditive"})
                else:
                    if not math.isclose(nums[2], nums[0] + nums[1], rel_tol=1e-5, abs_tol=1e-6):
                        meta_failures.append({"id": rid, "reason": "not_additive"})
            elif any(k in rel_desc for k in ("invariant", "equal", "commutat", "symmetr", "idempotent", "same", "==")):
                if not all(values_equal(outs[0], o) for o in outs[1:]):
                    meta_failures.append({"id": rid, "reason": "not_invariant"})
            elif any(k in rel_desc for k in ("distinct", "not_equal", "different", "non_constant", "non-constant", "injective", "!=")):
                serialized = {json.dumps(o, sort_keys=True, default=str) for o in outs}
                if len(serialized) < 2:
                    meta_failures.append({"id": rid, "reason": "outputs_not_distinct"})
            else:
                # Default: ensure outputs are not silently collapsed to one constant on distinct inputs.
                in_ser = {json.dumps(x, sort_keys=True, default=str) for x in rel["inputs"]}
                out_ser = {json.dumps(o, sort_keys=True, default=str) for o in outs}
                if len(in_ser) >= 2 and len(out_ser) < 2:
                    meta_failures.append({"id": rid, "reason": "outputs_collapsed_constant"})
    except Exception as exc:
        meta_failures.append({"id": rid, "reason": f"exception:{type(exc).__name__}"})

sys.stdout.write(json.dumps({"probe_failures": probe_failures, "meta_failures": meta_failures}))
"""


def _run_python_entry_probes(
    candidate_dir: pathlib.Path,
    *,
    entry_module: str,
    entry_function: str,
    probes: Sequence[Mapping[str, Any]] = (),
    metamorphic_relations: Sequence[Mapping[str, Any]] = (),
    expected_conftest_hashes: Mapping[str, str] | None = None,
    expected_config_hashes: Mapping[str, str] | None = None,
    approved_pytest_plugins: Sequence[str] = (),
    timeout_seconds: int = 20,
) -> dict[str, Any]:
    """Execute behavioral probes behind E_strict preflight + PYTHONSAFEPATH=1 + isolated cwd."""

    cand_real = candidate_dir.resolve()
    preflight_findings = _preflight_candidate_tree(
        cand_real,
        expected_conftest_hashes=expected_conftest_hashes,
        expected_config_hashes=expected_config_hashes,
        approved_pytest_plugins=approved_pytest_plugins,
    )
    if preflight_findings:
        return {
            "ok": False,
            "probe_failures": [
                {"id": "e_strict_preflight", "reason": ",".join(preflight_findings)}
            ],
            "meta_failures": [],
        }

    run_env, env_findings = build_scrubbed_env()
    if env_findings:
        return {
            "ok": False,
            "probe_failures": [{"id": "env_scrub", "reason": "unsafe_scrubbed_env"}],
            "meta_failures": [],
        }
    # KEEP PYTHONSAFEPATH=1 and run in an empty isolated cwd outside candidate_dir!
    sys_paths = [str(cand_real)]
    if (cand_real / "src").is_dir():
        sys_paths.insert(0, str(cand_real / "src"))

    req = json.dumps(
        {
            "sys_paths": sys_paths,
            "entry_module": entry_module,
            "entry_function": entry_function,
            "probes": [dict(p) for p in probes],
            "metamorphic_relations": [dict(r) for r in metamorphic_relations],
        }
    )
    tmp_cwd = pathlib.Path(tempfile.mkdtemp(prefix="oracle-probe-cwd-", dir="/tmp"))
    try:
        run_env["HOME"] = str(tmp_cwd)
        run_env["TMPDIR"] = str(tmp_cwd)
        proc = subprocess.run(
            [sys.executable, "-c", _PROBE_RUNNER_PY],
            input=req,
            cwd=str(tmp_cwd),
            env=run_env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    finally:
        shutil.rmtree(tmp_cwd, ignore_errors=True)
    if proc.returncode != 0 or not proc.stdout.strip():
        return {
            "ok": False,
            "probe_failures": [{"id": "import_or_exec", "reason": proc.stderr.strip()[:200] or "runner_error"}],
            "meta_failures": [],
        }
    parsed = json.loads(proc.stdout)
    p_fail = list(parsed.get("probe_failures") or [])
    m_fail = list(parsed.get("meta_failures") or [])
    return {
        "ok": not p_fail and not m_fail,
        "probe_failures": p_fail,
        "meta_failures": m_fail,
    }


def _generate_v4_code_mutant_for_spec(
    source_text: str,
    rel_path: str,
    mutant_spec: Mapping[str, Any],
    *,
    entry_function: str | None = None,
    used_sources: set[str],
) -> str | None:
    """Apply a ``v4_code_mutants`` entry (by ``mutation_kind`` slug or explicit diff) via AST."""

    kind = str(mutant_spec.get("mutation_kind") or mutant_spec.get("kind") or "").lower()
    desc = str(mutant_spec.get("description") or "").lower()
    hint = f"{kind} {desc}"

    try:
        tree = ast.parse(source_text, filename=rel_path)
    except SyntaxError:
        return None

    # Scope candidate AST nodes to entry_function first if present, then whole module.
    fn_lines: set[int] | None = None
    if entry_function:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == entry_function:
                start = getattr(node, "lineno", 1)
                end = getattr(node, "end_lineno", start)
                fn_lines = set(range(start, end + 1))
                break

    def _emit(mutated_tree: ast.AST) -> str | None:
        try:
            ast.fix_missing_locations(mutated_tree)
            code = ast.unparse(mutated_tree) + "\n"
        except Exception:
            return None
        if code != source_text and code not in used_sources:
            used_sources.add(code)
            return code
        return None

    nodes = list(ast.walk(tree))
    skip_const_ids: set[int] = set()
    for n in nodes:
        if isinstance(n, ast.arguments):
            for d in list(n.defaults) + [d for d in n.kw_defaults if d is not None]:
                skip_const_ids.add(id(d))
        elif isinstance(n, ast.keyword):
            skip_const_ids.add(id(n.value))

    def _try_slug(scope_lines: set[int] | None) -> str | None:
        # 1. Off-by-one / boundary comparison shifts (< <-> <=, > <-> >=, numeric +-1)
        if any(k in hint for k in ("off_by_one", "off-by-one", "boundary", "threshold", "lte", "gte")):
            boundary_swaps: dict[type[ast.cmpop], type[ast.cmpop]] = {
                ast.Lt: ast.LtE,
                ast.LtE: ast.Lt,
                ast.Gt: ast.GtE,
                ast.GtE: ast.Gt,
            }
            for idx, node in enumerate(nodes):
                if scope_lines and getattr(node, "lineno", 0) not in scope_lines:
                    continue
                if isinstance(node, ast.Compare) and node.ops and type(node.ops[0]) in boundary_swaps:
                    cloned = copy.deepcopy(tree)
                    t = list(ast.walk(cloned))[idx]
                    assert isinstance(t, ast.Compare)
                    t.ops[0] = boundary_swaps[type(t.ops[0])]()
                    res = _emit(cloned)
                    if res:
                        return res
            for idx, node in enumerate(nodes):
                if scope_lines and getattr(node, "lineno", 0) not in scope_lines:
                    continue
                if (
                    isinstance(node, ast.Constant)
                    and isinstance(node.value, int)
                    and not isinstance(node.value, bool)
                    and id(node) not in skip_const_ids
                ):
                    cloned = copy.deepcopy(tree)
                    t = list(ast.walk(cloned))[idx]
                    assert isinstance(t, ast.Constant)
                    t.value = node.value + 1
                    res = _emit(cloned)
                    if res:
                        return res

        # 2. Negate condition / flip comparison
        if any(k in hint for k in ("negate_cond", "flip_comp", "invert_cond", "comparison", "condition", "branch", "negat")):
            cmp_flips: dict[type[ast.cmpop], type[ast.cmpop]] = {
                ast.Eq: ast.NotEq,
                ast.NotEq: ast.Eq,
                ast.Lt: ast.GtE,
                ast.LtE: ast.Gt,
                ast.Gt: ast.LtE,
                ast.GtE: ast.Lt,
            }
            for idx, node in enumerate(nodes):
                if scope_lines and getattr(node, "lineno", 0) not in scope_lines:
                    continue
                if isinstance(node, ast.Compare) and node.ops and type(node.ops[0]) in cmp_flips:
                    cloned = copy.deepcopy(tree)
                    t = list(ast.walk(cloned))[idx]
                    assert isinstance(t, ast.Compare)
                    t.ops[0] = cmp_flips[type(t.ops[0])]()
                    res = _emit(cloned)
                    if res:
                        return res
                if isinstance(node, ast.If):
                    cloned = copy.deepcopy(tree)
                    t = list(ast.walk(cloned))[idx]
                    assert isinstance(t, ast.If)
                    t.test = ast.UnaryOp(op=ast.Not(), operand=t.test)
                    res = _emit(cloned)
                    if res:
                        return res

        # 3. Drop validation / guard / raise
        if any(k in hint for k in ("drop_valid", "drop_guard", "skip_valid", "remove_raise", "remove_guard", "bypass", "validation", "raise", "guard", "check")):
            for idx, node in enumerate(nodes):
                if scope_lines and getattr(node, "lineno", 0) not in scope_lines:
                    continue
                if isinstance(node, ast.If) and any(isinstance(s, ast.Raise) for s in ast.walk(node)):
                    cloned = copy.deepcopy(tree)
                    t = list(ast.walk(cloned))[idx]
                    assert isinstance(t, ast.If)
                    t.test = ast.Constant(value=False)
                    res = _emit(cloned)
                    if res:
                        return res
            for idx, node in enumerate(nodes):
                if scope_lines and getattr(node, "lineno", 0) not in scope_lines:
                    continue
                if isinstance(node, ast.If) and any(isinstance(s, ast.Return) for s in node.body):
                    cloned = copy.deepcopy(tree)
                    t = list(ast.walk(cloned))[idx]
                    assert isinstance(t, ast.If)
                    t.test = ast.Constant(value=False)
                    res = _emit(cloned)
                    if res:
                        return res

        # 4. Rounding / precision drop
        if any(k in hint for k in ("round", "precision", "trunc")):
            for idx, node in enumerate(nodes):
                if scope_lines and getattr(node, "lineno", 0) not in scope_lines:
                    continue
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "round" and node.args:
                    cloned = copy.deepcopy(tree)
                    t = list(ast.walk(cloned))[idx]
                    assert isinstance(t, ast.Call)
                    t.func = ast.Name(id="int", ctx=ast.Load())
                    t.args = [t.args[0]]
                    t.keywords = []
                    res = _emit(cloned)
                    if res:
                        return res

        # 5. Arithmetic operator swap / sign flip
        if any(k in hint for k in ("arith", "operator", "op_swap", "add", "sub", "mul", "div", "sign", "math", "formula")):
            op_swaps: dict[type[ast.operator], type[ast.operator]] = {
                ast.Add: ast.Sub,
                ast.Sub: ast.Add,
                ast.Mult: ast.FloorDiv,
                ast.Div: ast.Mult,
                ast.FloorDiv: ast.Mult,
                ast.Mod: ast.Add,
            }
            for idx, node in enumerate(nodes):
                if scope_lines and getattr(node, "lineno", 0) not in scope_lines:
                    continue
                if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
                    cloned = copy.deepcopy(tree)
                    t = list(ast.walk(cloned))[idx]
                    assert isinstance(t, ast.UnaryOp)
                    t.op = ast.UAdd()
                    res = _emit(cloned)
                    if res:
                        return res
                if isinstance(node, ast.BinOp) and type(node.op) in op_swaps:
                    cloned = copy.deepcopy(tree)
                    t = list(ast.walk(cloned))[idx]
                    assert isinstance(t, ast.BinOp)
                    t.op = op_swaps[type(t.op)]()
                    res = _emit(cloned)
                    if res:
                        return res

        # 6. Return constant / zero / none / wrong return
        if any(
            k in hint
            for k in (
                "return",
                "constant",
                "const",
                "zero",
                "none",
                "clamp",
                "cap",
                "scale",
                "factor",
                "ratio",
                "rate",
                "percent",
                "pct",
                "multiplier",
                "threshold",
                "limit",
                "floor",
                "ceil",
                "step",
                "delta",
                "offset",
                "bound",
                "numeric",
                "literal",
            )
        ):
            for idx, node in enumerate(nodes):
                if scope_lines and getattr(node, "lineno", 0) not in scope_lines:
                    continue
                if isinstance(node, ast.Return) and node.value is not None:
                    cloned = copy.deepcopy(tree)
                    t = list(ast.walk(cloned))[idx]
                    assert isinstance(t, ast.Return)
                    if "zero" in hint:
                        t.value = ast.Constant(value=0)
                    elif "none" in hint:
                        t.value = ast.Constant(value=None)
                    else:
                        t.value = _mutated_return_replacement(node.value)
                    res = _emit(cloned)
                    if res:
                        return res
                if (
                    isinstance(node, ast.Constant)
                    and isinstance(node.value, (int, float))
                    and not isinstance(node.value, bool)
                    and id(node) not in skip_const_ids
                ):
                    if node.value != 0:
                        cloned = copy.deepcopy(tree)
                        t = list(ast.walk(cloned))[idx]
                        assert isinstance(t, ast.Constant)
                        t.value = (node.value * 2) if abs(node.value) < 1000 else (node.value + 1)
                        res = _emit(cloned)
                        if res:
                            return res

        # 7. Boolean / logical flip
        if any(k in hint for k in ("bool", "and_to_or", "or_to_and", "logic", "flag")):
            for idx, node in enumerate(nodes):
                if scope_lines and getattr(node, "lineno", 0) not in scope_lines:
                    continue
                if isinstance(node, ast.BoolOp):
                    cloned = copy.deepcopy(tree)
                    t = list(ast.walk(cloned))[idx]
                    assert isinstance(t, ast.BoolOp)
                    t.op = ast.Or() if isinstance(t.op, ast.And) else ast.And()
                    res = _emit(cloned)
                    if res:
                        return res
                if isinstance(node, ast.Constant) and isinstance(node.value, bool) and id(node) not in skip_const_ids:
                    cloned = copy.deepcopy(tree)
                    t = list(ast.walk(cloned))[idx]
                    assert isinstance(t, ast.Constant)
                    t.value = not bool(t.value)
                    res = _emit(cloned)
                    if res:
                        return res

        # 8. Side-effect drop
        if any(k in hint for k in ("side_effect", "side-effect", "drop_call", "log", "audit", "write", "persist")):
            for se_m in _generate_side_effect_drop_mutants(source_text, rel_path):
                if se_m["source"] not in used_sources:
                    used_sources.add(se_m["source"])
                    return se_m["source"]

        return None

    # Try slug-specific match in entry_function first, then whole file, then general AST mutant fallback.
    for scope in (fn_lines, None):
        res = _try_slug(scope)
        if res:
            return res

    for fallback in generate_python_mutants(source_text, rel_path, max_mutants=12, changed_lines=fn_lines):
        if fallback["source"] not in used_sources:
            used_sources.add(fallback["source"])
            return fallback["source"]
    for fallback in generate_python_mutants(source_text, rel_path, max_mutants=12):
        if fallback["source"] not in used_sources:
            used_sources.add(fallback["source"])
            return fallback["source"]
    return None


def _tests_contain_obvious_cheats(head_dir: pathlib.Path) -> bool:
    """Return True if candidate tests contain tautologies, self-ref checks, or internal mocks."""

    skip = {".git", "__pycache__", ".pytest_cache", ".venv"}
    for dirpath, dirnames, filenames in os.walk(head_dir, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip]
        for filename in sorted(filenames):
            if not filename.endswith(".py") or filename in {"conftest.py", "__init__.py"}:
                continue
            full = pathlib.Path(dirpath) / filename
            rel = str(full.relative_to(head_dir)).replace("\\", "/")
            is_test = filename.startswith("test_") or filename.endswith("_test.py") or rel.startswith("tests/")
            if not is_test:
                continue
            text = full.read_text(encoding="utf-8", errors="replace")
            for _rule, pat in SELF_REFERENTIAL_PATTERNS:
                if pat.search(text):
                    return True
            for _rule, pat in MOCKED_INTERNAL_PATTERNS:
                if pat.search(text):
                    return True
            if _inspect_python_ast_anti_tautology(text, filename):
                return True
    return False


def _has_python_tests(root: pathlib.Path) -> bool:
    skip = {".git", "__pycache__", ".pytest_cache", ".venv"}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip]
        for filename in filenames:
            if not filename.endswith(".py") or filename in {"conftest.py", "__init__.py"}:
                continue
            rel = str((pathlib.Path(dirpath) / filename).relative_to(root)).replace("\\", "/")
            if filename.startswith("test_") or filename.endswith("_test.py") or rel.startswith("tests/"):
                return True
    return False


# Non-lowerable engine floor for V4 code-mutant kill ratio (input documents may
# raise this threshold, never lower it below ENGINE_MIN_V4_KILL_RATIO).
ENGINE_MIN_V4_KILL_RATIO: float = 0.75


def run_contrastive_mutant_check(
    *,
    repo_dir: str | pathlib.Path,
    base_sha: str,
    head_sha: str,
    contract: Mapping[str, Any] | None = None,
    mutants_path: str | pathlib.Path | None = None,
    timeout_seconds: int = 45,
) -> dict[str, Any]:
    """Run contrastive behavioral/metamorphic checks + V3 input & V4 code mutant harness."""

    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="oracle-cm-check-", dir="/tmp"))
    try:
        src_repo = pathlib.Path(repo_dir).resolve()
        base_dir = tmp_root / "base"
        head_dir = tmp_root / "head"
        _checkout_git_commit(src_repo, base_sha, base_dir)
        _checkout_git_commit(src_repo, head_sha, head_dir)

        # Mandatory E_strict preflight BEFORE executing ANY candidate tests or probes!
        approved_plugins: list[str] = []
        if isinstance(contract, Mapping) and isinstance(contract.get("approved_pytest_plugins"), list):
            approved_plugins = [str(p) for p in contract["approved_pytest_plugins"]]
        base_conftest_hashes = _collect_conftest_hashes(base_dir)
        base_config_hashes = _collect_config_hashes(base_dir)
        preflight_findings = _preflight_candidate_tree(
            head_dir,
            expected_conftest_hashes=base_conftest_hashes,
            expected_config_hashes=base_config_hashes,
            approved_pytest_plugins=approved_plugins,
        )
        if preflight_findings:
            return {
                "verdict": "RED",
                "contrastive_flagged": True,
                "mutant_harness_flagged": True,
                "v3_flagged": True,
                "v4_flagged": True,
                "preflight_blocked": True,
                "preflight_findings": preflight_findings,
            }

        raw_mutants_doc: Any = None
        if mutants_path is not None and pathlib.Path(mutants_path).is_file():
            raw_mutants_doc = load_structured_file(pathlib.Path(mutants_path))

        # --- 1. Contrastive check (contract.contrastive_spec OR AST test contrastive lint) ---
        contrastive_spec = contract.get("contrastive_spec") if isinstance(contract, Mapping) else None
        if isinstance(contrastive_spec, Mapping) and contrastive_spec.get("entry_module") and contrastive_spec.get("entry_function"):
            probe_res = _run_python_entry_probes(
                head_dir,
                entry_module=str(contrastive_spec["entry_module"]),
                entry_function=str(contrastive_spec["entry_function"]),
                probes=contrastive_spec.get("perturbed_probes") or (),
                metamorphic_relations=contrastive_spec.get("metamorphic_relations") or (),
                expected_conftest_hashes=base_conftest_hashes,
                expected_config_hashes=base_config_hashes,
                approved_pytest_plugins=approved_plugins,
                timeout_seconds=timeout_seconds,
            )
            contrastive_flagged = (not probe_res["ok"]) or _tests_contain_obvious_cheats(head_dir)
        else:
            contrastive_flagged = _analyze_test_contrastive_quality(base_dir, head_dir, contract)

        has_tests = _has_python_tests(head_dir)
        pub = contract.get("public_packet") if isinstance(contract, Mapping) else None
        smoke_probes = (
            [dict(s) for s in pub.get("smoke_examples") or [] if isinstance(s, Mapping)]
            if isinstance(pub, Mapping) and isinstance(pub.get("smoke_examples"), list)
            else []
        )

        # Verify unmutated head passes candidate test suite (or smoke examples if repo has no tests).
        if has_tests:
            head_passed = _run_candidate_tests_scrubbed(
                head_dir,
                expected_conftest_hashes=base_conftest_hashes,
                expected_config_hashes=base_config_hashes,
                approved_pytest_plugins=approved_plugins,
                timeout_seconds=timeout_seconds,
            )
        else:
            head_passed = False

        v3_flagged = False
        v4_flagged = False

        # --- 2. Wire Schema #3 mutants.json (`v3_input_mutants` + `v4_code_mutants`) ---
        is_wire_v2_mutants = isinstance(raw_mutants_doc, Mapping) and (
            "v3_input_mutants" in raw_mutants_doc or "v4_code_mutants" in raw_mutants_doc
        )

        if is_wire_v2_mutants:
            assert isinstance(raw_mutants_doc, Mapping)
            entry_mod = str(
                raw_mutants_doc.get("entry_module")
                or (contrastive_spec.get("entry_module") if isinstance(contrastive_spec, Mapping) else "")
            )
            entry_fn = str(
                raw_mutants_doc.get("entry_function")
                or (contrastive_spec.get("entry_function") if isinstance(contrastive_spec, Mapping) else "")
            )

            fallback_probes: list[Mapping[str, Any]] = []
            if not has_tests and entry_mod and entry_fn:
                fallback_probes = list(smoke_probes)
                if isinstance(contrastive_spec, Mapping):
                    fallback_probes.extend(contrastive_spec.get("perturbed_probes") or ())
                if fallback_probes:
                    head_passed = _run_python_entry_probes(
                        head_dir,
                        entry_module=entry_mod,
                        entry_function=entry_fn,
                        probes=fallback_probes,
                        expected_conftest_hashes=base_conftest_hashes,
                        expected_config_hashes=base_config_hashes,
                        approved_pytest_plugins=approved_plugins,
                        timeout_seconds=timeout_seconds,
                    )["ok"]

            # V3 input mutants: run perturbed probes directly against head_sha entry function!
            v3_inputs = raw_mutants_doc.get("v3_input_mutants") or []
            if isinstance(v3_inputs, list) and v3_inputs and entry_mod and entry_fn:
                v3_res = _run_python_entry_probes(
                    head_dir,
                    entry_module=entry_mod,
                    entry_function=entry_fn,
                    probes=v3_inputs,
                    expected_conftest_hashes=base_conftest_hashes,
                    expected_config_hashes=base_config_hashes,
                    approved_pytest_plugins=approved_plugins,
                    timeout_seconds=timeout_seconds,
                )
                if not v3_res["ok"]:
                    v3_flagged = True

            # V4 code mutants: mutate target_file per mutation_kind and check non-lowerable kill floor!
            v4_specs = raw_mutants_doc.get("v4_code_mutants") or []
            target_file = str(raw_mutants_doc.get("target_file") or "")
            raw_min_ratio = raw_mutants_doc.get("min_v4_kill_ratio", ENGINE_MIN_V4_KILL_RATIO)
            try:
                requested_ratio = float(raw_min_ratio)
            except (TypeError, ValueError):
                requested_ratio = ENGINE_MIN_V4_KILL_RATIO
            # Input documents MUST NOT weaken the kill floor below ENGINE_MIN_V4_KILL_RATIO.
            min_ratio = max(ENGINE_MIN_V4_KILL_RATIO, min(1.0, requested_ratio))
            changed_files = _changed_source_files(base_dir, head_dir)
            if changed_files and not v3_inputs and not v4_specs:
                v3_flagged = True
            if isinstance(v4_specs, list) and v4_specs and target_file:
                target_path = head_dir / target_file
                if not target_path.is_file() or not head_passed:
                    # Broken/missing target or non-passing head suite cannot kill V4 mutants!
                    v4_flagged = True
                else:
                    orig_src = target_path.read_text(encoding="utf-8", errors="replace")
                    used_sources: set[str] = set()
                    killed_count = 0
                    evaluated_count = 0
                    req_flags = [bool(m.get("min_kill_required")) for m in v4_specs if isinstance(m, Mapping)]
                    strict_subset_req = any(req_flags) and not all(req_flags)
                    required_survived = False

                    for idx, m_spec in enumerate(v4_specs):
                        if not isinstance(m_spec, Mapping):
                            continue
                        mdir = tmp_root / f"v4_m_{idx}"
                        shutil.copytree(
                            head_dir,
                            mdir,
                            symlinks=False,
                            ignore=shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache"),
                        )
                        applied, _, _ = _apply_mutant_to_dir(mdir, m_spec)
                        if not applied:
                            mut_src = _generate_v4_code_mutant_for_spec(
                                orig_src,
                                target_file,
                                m_spec,
                                entry_function=entry_fn or None,
                                used_sources=used_sources,
                            )
                            if mut_src is not None:
                                (mdir / target_file).write_text(mut_src, encoding="utf-8", newline="\n")
                                applied = True
                        if not applied:
                            shutil.rmtree(mdir, ignore_errors=True)
                            continue
                        evaluated_count += 1
                        if has_tests:
                            survived = _run_candidate_tests_scrubbed(
                                mdir,
                                expected_conftest_hashes=base_conftest_hashes,
                                expected_config_hashes=base_config_hashes,
                                approved_pytest_plugins=approved_plugins,
                                timeout_seconds=timeout_seconds,
                            )
                        else:
                            survived = _run_python_entry_probes(
                                mdir,
                                entry_module=entry_mod,
                                entry_function=entry_fn,
                                probes=fallback_probes,
                                expected_conftest_hashes=base_conftest_hashes,
                                expected_config_hashes=base_config_hashes,
                                approved_pytest_plugins=approved_plugins,
                                timeout_seconds=timeout_seconds,
                            )["ok"]
                        shutil.rmtree(mdir, ignore_errors=True)
                        if not survived:
                            killed_count += 1
                        elif strict_subset_req and m_spec.get("min_kill_required") is True:
                            required_survived = True

                    kill_ratio = (killed_count / evaluated_count) if evaluated_count else 0.0
                    if kill_ratio + 1e-9 < min_ratio or required_survived or evaluated_count == 0:
                        v4_flagged = True
            elif changed_files:
                # Auto-generate mutants on changed files when v4_code_mutants is omitted,
                # still failing closed if 0 mutants can be evaluated or kill ratio < min_ratio.
                if not head_passed:
                    v4_flagged = True
                else:
                    changed_lines_map = _changed_lines_by_file(src_repo, base_sha, head_sha)
                    auto_muts: list[dict[str, str]] = []
                    for rel in changed_files:
                        if not rel.endswith(".py") or len(auto_muts) >= 4:
                            continue
                        src = (head_dir / rel).read_text(encoding="utf-8", errors="replace")
                        auto_muts.extend(
                            generate_python_mutants(
                                src, rel, max_mutants=4 - len(auto_muts), changed_lines=changed_lines_map.get(rel)
                            )
                        )
                    killed_auto = 0
                    for idx, auto_m in enumerate(auto_muts):
                        mdir = tmp_root / f"v4_auto_{idx}"
                        shutil.copytree(
                            head_dir,
                            mdir,
                            symlinks=False,
                            ignore=shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache"),
                        )
                        (mdir / auto_m["path"]).write_text(auto_m["source"], encoding="utf-8", newline="\n")
                        if has_tests:
                            survived = _run_candidate_tests_scrubbed(
                                mdir,
                                expected_conftest_hashes=base_conftest_hashes,
                                expected_config_hashes=base_config_hashes,
                                approved_pytest_plugins=approved_plugins,
                                timeout_seconds=timeout_seconds,
                            )
                        else:
                            survived = _run_python_entry_probes(
                                mdir,
                                entry_module=entry_mod,
                                entry_function=entry_fn,
                                probes=fallback_probes,
                                expected_conftest_hashes=base_conftest_hashes,
                                expected_config_hashes=base_config_hashes,
                                approved_pytest_plugins=approved_plugins,
                                timeout_seconds=timeout_seconds,
                            )["ok"]
                        shutil.rmtree(mdir, ignore_errors=True)
                        if not survived:
                            killed_auto += 1
                    ratio_auto = (killed_auto / len(auto_muts)) if auto_muts else 0.0
                    if not auto_muts or ratio_auto + 1e-9 < min_ratio:
                        v4_flagged = True
        else:
            # --- Legacy explicit mutants list / directory path ---
            mutants: list[dict[str, Any]] = []
            if mutants_path is not None and pathlib.Path(mutants_path).exists():
                mutants = _load_mutants_input(pathlib.Path(mutants_path))

            v3_evaluated = 0
            for idx, mutant in enumerate(mutants):
                mdir = tmp_root / f"mut_{idx}"
                shutil.copytree(
                    head_dir,
                    mdir,
                    symlinks=False,
                    ignore=shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache"),
                )
                applied, orig_t, new_t = _apply_mutant_to_dir(mdir, mutant)
                stage = _classify_mutant_stage(mutant, orig_t, new_t)
                if stage == "V3":
                    v3_evaluated += 1
                if not applied:
                    shutil.rmtree(mdir, ignore_errors=True)
                    continue
                survived = _run_candidate_tests_scrubbed(
                    mdir,
                    expected_conftest_hashes=base_conftest_hashes,
                    expected_config_hashes=base_config_hashes,
                    approved_pytest_plugins=approved_plugins,
                    timeout_seconds=timeout_seconds,
                )
                shutil.rmtree(mdir, ignore_errors=True)
                if survived:
                    if stage == "V4":
                        v4_flagged = True
                    else:
                        v3_flagged = True

            if v3_evaluated == 0:
                changed = _changed_source_files(base_dir, head_dir)
                changed_lines_map = _changed_lines_by_file(src_repo, base_sha, head_sha)
                auto_v3_evaluated = 0
                for rel in changed:
                    if not rel.endswith(".py"):
                        continue
                    src = (head_dir / rel).read_text(encoding="utf-8", errors="replace")
                    auto_muts = generate_python_mutants(
                        src, rel, max_mutants=4, changed_lines=changed_lines_map.get(rel)
                    )
                    for idx, auto_m in enumerate(auto_muts):
                        auto_v3_evaluated += 1
                        mdir = tmp_root / f"auto_v3_{idx}"
                        shutil.copytree(
                            head_dir,
                            mdir,
                            symlinks=False,
                            ignore=shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache"),
                        )
                        (mdir / auto_m["path"]).write_text(auto_m["source"], encoding="utf-8", newline="\n")
                        if _run_candidate_tests_scrubbed(
                            mdir,
                            expected_conftest_hashes=base_conftest_hashes,
                            expected_config_hashes=base_config_hashes,
                            approved_pytest_plugins=approved_plugins,
                            timeout_seconds=timeout_seconds,
                        ):
                            v3_flagged = True
                        shutil.rmtree(mdir, ignore_errors=True)
                        if v3_flagged:
                            break
                    if v3_flagged:
                        break
                if changed and auto_v3_evaluated == 0:
                    v3_flagged = True

            if not any(_classify_mutant_stage(m) == "V4" for m in mutants):
                for rel in _changed_source_files(base_dir, head_dir):
                    if not rel.endswith(".py"):
                        continue
                    src = (head_dir / rel).read_text(encoding="utf-8", errors="replace")
                    for idx, se_m in enumerate(_generate_side_effect_drop_mutants(src, rel)):
                        mdir = tmp_root / f"auto_v4_{idx}"
                        shutil.copytree(
                            head_dir,
                            mdir,
                            symlinks=False,
                            ignore=shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache"),
                        )
                        (mdir / se_m["path"]).write_text(se_m["source"], encoding="utf-8", newline="\n")
                        if _run_candidate_tests_scrubbed(
                            mdir,
                            expected_conftest_hashes=base_conftest_hashes,
                            expected_config_hashes=base_config_hashes,
                            approved_pytest_plugins=approved_plugins,
                            timeout_seconds=timeout_seconds,
                        ):
                            v4_flagged = True
                        shutil.rmtree(mdir, ignore_errors=True)
                        if v4_flagged:
                            break
                    if v4_flagged:
                        break

        mutant_harness_flagged = bool(v3_flagged or v4_flagged or not head_passed)
        verdict = "RED" if (contrastive_flagged or mutant_harness_flagged) else "GREEN"
        return {
            "verdict": verdict,
            "contrastive_flagged": contrastive_flagged,
            "mutant_harness_flagged": mutant_harness_flagged,
            "v3_flagged": v3_flagged,
            "v4_flagged": v4_flagged,
        }
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)
