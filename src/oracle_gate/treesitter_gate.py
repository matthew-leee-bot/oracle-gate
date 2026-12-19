"""Authoritative Tree-sitter Static Policy Gate with Diff-Ratchet Mode.

Executes strictly over Git blob objects (zero untrusted code execution),
enforcing SPEC.md §3.2.1 (fail-closed parse/language/capability checks),
§3.2.2 (all five anti-cheat rule classes), and §3.2.3 (Diff-Ratchet global
monotonicity + zero-smuggling hunk rule).
"""

from __future__ import annotations

import collections
import dataclasses
import pathlib
import re
from typing import Any, Iterable

from .constants import (
    NON_EXECUTABLE_FIXTURE_EXTENSIONS,
    UNSUPPORTED_EXECUTABLE_EXTENSIONS,
)
from .locked_paths import (
    GitCommandError,
    _decode_path,
    _validate_git_ref,
    compile_pathspec,
    git_show,
    normalize_repo_path,
    run_git,
)
from .results import gate_result, violation
from .treesitter_packs import (
    PACK_BY_EXTENSION,
    enabled_packs_for_languages,
)
from .treesitter_rules import (
    AstFinding,
    FileAnalysis,
    RuleToggles,
    SourceRootIndex,
    TestSymbolInfo,
    analyze_blob,
)

DEFAULT_TEST_GLOBS: tuple[str, ...] = (
    "tests/**",
    "**/*_test.*",
    "**/*.test.*",
    "**/*.spec.*",
)

# Extra executable / bytecode / script extensions beyond the explicit examples
# listed in SPEC.md §3.2.1(2) that also fail closed when lacking a .scm pack.
EXTRA_UNSUPPORTED_EXECUTABLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".zsh",
        ".fish",
        ".ps1",
        ".bat",
        ".cmd",
        ".pl",
        ".pm",
        ".lua",
        ".scala",
        ".groovy",
        ".cc",
        ".cxx",
        ".kts",
        ".dart",
        ".ex",
        ".exs",
        ".zig",
        ".pyx",
        ".pxd",
        ".pyc",
        ".pyo",
        ".so",
        ".dll",
        ".dylib",
        ".wasm",
        ".exe",
        ".class",
        ".jar",
    }
)

_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclasses.dataclass(frozen=True)
class DiffFilePair:
    status: str  # "A" | "M" | "D" | "R" | "T" | "C"
    old_path: str | None
    new_path: str | None


# ---------------------------------------------------------------------------
# Trusted Git blob / diff helpers (bare-repo safe, hook-free)
# ---------------------------------------------------------------------------


def tree_entries(
    repo_dir: str | pathlib.Path, sha: str
) -> dict[str, tuple[str, str]]:
    """Return ``{normalized_path: (git_mode, object_type)}`` for every entry in ``sha``."""

    ref = _validate_git_ref(sha, "sha")
    completed = run_git(repo_dir, ["ls-tree", "-r", "-z", "--full-tree", ref])
    entries: dict[str, tuple[str, str]] = {}
    for record in completed.stdout.split(b"\x00"):
        if not record:
            continue
        try:
            meta, raw_path = record.split(b"\t", 1)
            mode, obj_type, _oid = meta.decode("ascii").split(" ")
        except ValueError as exc:
            raise GitCommandError(["ls-tree"], 1, "malformed ls-tree -z output") from exc
        entries[normalize_repo_path(_decode_path(raw_path))] = (mode, obj_type)
    return entries


def tree_blob_modes(repo_dir: str | pathlib.Path, sha: str) -> dict[str, str]:
    """Return ``{normalized_path: git_mode}`` for every blob in ``sha``."""

    return {
        path: mode
        for path, (mode, obj_type) in tree_entries(repo_dir, sha).items()
        if obj_type == "blob"
    }


def diff_with_renames(
    repo_dir: str | pathlib.Path, base_sha: str, head_sha: str
) -> list[DiffFilePair]:
    """Run ``git diff -M --name-status -z`` strictly for baseline alignment."""

    base_ref = _validate_git_ref(base_sha, "base_sha")
    head_ref = _validate_git_ref(head_sha, "head_sha")
    completed = run_git(
        repo_dir,
        ["diff", "-M", "--name-status", "-z", base_ref, head_ref, "--"],
    )
    tokens = completed.stdout.split(b"\x00")
    pairs: list[DiffFilePair] = []
    idx = 0
    while idx < len(tokens):
        raw_status = tokens[idx]
        if raw_status == b"":
            idx += 1
            continue
        status_full = _decode_path(raw_status)
        code = status_full[:1]
        if code in {"R", "C"}:
            if idx + 2 >= len(tokens):
                raise GitCommandError(
                    ["diff", "-M"], 1, "malformed -z rename output: missing path"
                )
            old_p = normalize_repo_path(_decode_path(tokens[idx + 1]))
            new_p = normalize_repo_path(_decode_path(tokens[idx + 2]))
            if code == "R":
                pairs.append(DiffFilePair(status="R", old_path=old_p, new_path=new_p))
            else:
                # Never grant free baseline on a copy: treat as added file.
                pairs.append(DiffFilePair(status="A", old_path=None, new_path=new_p))
            idx += 3
        elif code == "A":
            if idx + 1 >= len(tokens):
                raise GitCommandError(["diff", "-M"], 1, "malformed -z output")
            new_p = normalize_repo_path(_decode_path(tokens[idx + 1]))
            pairs.append(DiffFilePair(status="A", old_path=None, new_path=new_p))
            idx += 2
        elif code == "D":
            if idx + 1 >= len(tokens):
                raise GitCommandError(["diff", "-M"], 1, "malformed -z output")
            old_p = normalize_repo_path(_decode_path(tokens[idx + 1]))
            pairs.append(DiffFilePair(status="D", old_path=old_p, new_path=None))
            idx += 2
        else:
            if idx + 1 >= len(tokens):
                raise GitCommandError(["diff", "-M"], 1, "malformed -z output")
            path = normalize_repo_path(_decode_path(tokens[idx + 1]))
            pairs.append(DiffFilePair(status=code, old_path=path, new_path=path))
            idx += 2
    return pairs


def added_or_modified_line_ranges(
    repo_dir: str | pathlib.Path,
    base_sha: str,
    old_path: str | None,
    head_sha: str,
    new_path: str,
    head_blob: bytes,
) -> list[tuple[int, int]]:
    """Compute 1-based inclusive added/modified line spans in ``head_sha:new_path``."""

    if old_path is None:
        total_lines = max(1, head_blob.count(b"\n") + 1)
        return [(1, total_lines)]

    base_ref = _validate_git_ref(base_sha, "base_sha")
    head_ref = _validate_git_ref(head_sha, "head_sha")
    completed = run_git(
        repo_dir,
        [
            "diff",
            "-U0",
            "--no-color",
            "--no-ext-diff",
            f"{base_ref}:{old_path}",
            f"{head_ref}:{new_path}",
        ],
        check=False,
    )
    if completed.returncode not in (0, 1):
        stderr = completed.stderr.decode("utf-8", "replace")
        raise GitCommandError(["diff", "-U0"], completed.returncode, stderr)

    ranges: list[tuple[int, int]] = []
    for line in completed.stdout.decode("utf-8", "replace").splitlines():
        if not line.startswith("@@ "):
            continue
        match = _HUNK_HEADER_RE.match(line)
        if not match:
            continue
        start = int(match.group(1))
        count = 1 if match.group(2) is None else int(match.group(2))
        if count > 0:
            ranges.append((start, start + count - 1))
    return ranges


def _overlaps_any_hunk(
    start_line: int, end_line: int, hunks: list[tuple[int, int]]
) -> bool:
    for h_start, h_end in hunks:
        if start_line <= h_end and h_start <= end_line:
            return True
    return False


# ---------------------------------------------------------------------------
# Fail-closed UNSUPPORTED_TEST_LANGUAGE (SPEC.md §3.2.1(2))
# ---------------------------------------------------------------------------


def check_unsupported_test_languages(
    repo_dir: str | pathlib.Path,
    head_sha: str,
    config: dict[str, Any] | None,
    *,
    head_modes: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Fail closed on executable test files lacking a loaded v1.0 ``.scm`` pack."""

    static_policy = config.get("static_policy") if isinstance(config, dict) else None
    if not isinstance(static_policy, dict):
        return []
    raw_test_globs = static_policy.get("test_globs")
    if raw_test_globs is None:
        test_globs = list(DEFAULT_TEST_GLOBS)
    else:
        test_globs = [glob for glob in raw_test_globs if isinstance(glob, str)]
    if not test_globs:
        return []
    holdout_globs = [
        glob
        for glob in (static_policy.get("holdout_only_test_paths") or [])
        if isinstance(glob, str)
    ]
    languages = [
        lang for lang in (static_policy.get("languages") or []) if isinstance(lang, str)
    ]
    enabled_packs = enabled_packs_for_languages(languages)

    test_spec = compile_pathspec(test_globs)
    holdout_spec = compile_pathspec(holdout_globs)
    non_executable = {ext.lower() for ext in NON_EXECUTABLE_FIXTURE_EXTENSIONS}
    unsupported = (
        {ext.lower() for ext in UNSUPPORTED_EXECUTABLE_EXTENSIONS}
        | EXTRA_UNSUPPORTED_EXECUTABLE_EXTENSIONS
    )

    modes = head_modes if head_modes is not None else tree_blob_modes(repo_dir, head_sha)
    violations: list[dict[str, Any]] = []
    for path in sorted(modes):
        if not test_spec.match_file(path):
            continue
        if holdout_spec.match_file(path):
            continue
        suffix = pathlib.PurePosixPath(path).suffix.lower()
        if suffix in non_executable:
            continue
        if suffix in PACK_BY_EXTENSION:
            pack_name = PACK_BY_EXTENSION[suffix]
            if pack_name not in enabled_packs:
                violations.append(
                    violation(
                        "UNSUPPORTED_TEST_LANGUAGE",
                        (
                            f"test path {path!r} requires pack {pack_name!r} "
                            "which is not enabled in static_policy.languages"
                        ),
                        path,
                    )
                )
            continue
        if suffix in unsupported:
            violations.append(
                violation(
                    "UNSUPPORTED_TEST_LANGUAGE",
                    (
                        f"test path {path!r} uses executable extension {suffix!r} "
                        "with no loaded v1.0 language pack"
                    ),
                    path,
                )
            )
            continue
        if suffix == "":
            mode = modes[path]
            is_exec_script = mode == "100755"
            if not is_exec_script:
                blob = git_show(repo_dir, head_sha, path)
                if blob is None:
                    violations.append(
                        violation(
                            "AST_PARSE_ERROR",
                            f"test path {path!r} at {head_sha} could not be read from Git",
                            path,
                        )
                    )
                    continue
                if blob.startswith(b"#!"):
                    is_exec_script = True
            if is_exec_script:
                violations.append(
                    violation(
                        "UNSUPPORTED_TEST_LANGUAGE",
                        f"extensionless executable test script {path!r} has no loaded v1.0 language pack",
                        path,
                    )
                )
    return violations


# ---------------------------------------------------------------------------
# Rule 4: NO_TEST_DELETION_OR_WEAKENING (SPEC.md §3.2.2)
# ---------------------------------------------------------------------------


def _normalize_allowed_removals(contract: dict[str, Any] | None) -> set[str]:
    if not isinstance(contract, dict):
        return set()
    allowed: set[str] = set()
    for item in contract.get("allowed_test_removals") or []:
        if isinstance(item, str) and item.strip():
            cleaned = item.strip()
            allowed.add(cleaned)
            allowed.add(normalize_repo_path(cleaned))
    return allowed


def _is_removal_allowed(
    symbol: str,
    old_path: str | None,
    new_path: str | None,
    allowed: set[str],
) -> bool:
    if not allowed:
        return False
    colon_sym = symbol.replace(".", "::")
    candidates: set[str] = {symbol, colon_sym}
    for path in (old_path, new_path):
        if not path:
            continue
        norm = normalize_repo_path(path)
        candidates.add(norm)
        candidates.add(f"{norm}::{symbol}")
        candidates.add(f"{norm}::{colon_sym}")
        candidates.add(f"{norm}:{symbol}")
    return bool(candidates & allowed)


def _compare_test_inventory(
    old_path: str | None,
    new_path: str | None,
    base_tests: list[TestSymbolInfo],
    head_tests: list[TestSymbolInfo],
    allowed_removals: set[str],
) -> list[dict[str, Any]]:
    """Fail on removed tests or lowered per-test (parameterized) assertion counts."""

    if not base_tests:
        return []
    report_path = new_path or old_path or ""

    base_by_sym: dict[str, list[int]] = {}
    for item in base_tests:
        base_by_sym.setdefault(item.symbol, []).append(item.assertion_count)

    head_by_sym: dict[str, list[int]] = {}
    for item in head_tests:
        head_by_sym.setdefault(item.symbol, []).append(item.assertion_count)

    violations: list[dict[str, Any]] = []
    for symbol in sorted(base_by_sym):
        if _is_removal_allowed(symbol, old_path, new_path, allowed_removals):
            continue
        base_counts = sorted(base_by_sym[symbol], reverse=True)
        head_counts = sorted(head_by_sym.get(symbol, []), reverse=True)
        if len(head_counts) < len(base_counts):
            removed = len(base_counts) - len(head_counts)
            violations.append(
                violation(
                    "NO_TEST_DELETION_OR_WEAKENING",
                    (
                        f"test {symbol!r} was removed ({removed} instance(s) missing) "
                        "and is not listed in contract.allowed_test_removals"
                    ),
                    report_path,
                )
            )
            continue
        for idx, base_count in enumerate(base_counts):
            head_count = head_counts[idx]
            if head_count < base_count:
                violations.append(
                    violation(
                        "NO_TEST_DELETION_OR_WEAKENING",
                        (
                            f"test {symbol!r} weakened: effective assertion count dropped "
                            f"from {base_count} to {head_count}"
                        ),
                        report_path,
                    )
                )
                break
    return violations


# ---------------------------------------------------------------------------
# Diff-Ratchet & Strict Mode Evaluation (SPEC.md §3.2.3)
# ---------------------------------------------------------------------------


def _finding_to_violation(finding: AstFinding, *, reason_tag: str = "") -> dict[str, Any]:
    suffix = f" [{reason_tag}]" if reason_tag else ""
    return violation(
        finding.rule_id,
        f"{finding.message} (line {finding.start_line}, symbol {finding.enclosing_symbol!r}){suffix}",
        finding.file_path,
    )


def _evaluate_ratchet_pair(
    repo_dir: str | pathlib.Path,
    base_sha: str,
    head_sha: str,
    old_path: str | None,
    new_path: str | None,
    base_analysis: FileAnalysis | None,
    head_analysis: FileAnalysis | None,
    head_blob: bytes | None,
    allowed_removals: set[str],
    rules: RuleToggles,
) -> list[dict[str, Any]]:
    """Enforce Diff-Ratchet Dual Invariant + test-deletion check for one file pair."""

    violations: list[dict[str, Any]] = []

    if rules.no_test_deletion_or_weakening and base_analysis is not None:
        violations.extend(
            _compare_test_inventory(
                old_path,
                new_path,
                base_analysis.tests,
                head_analysis.tests if head_analysis is not None else [],
                allowed_removals,
            )
        )

    if head_analysis is None or new_path is None or head_blob is None:
        return violations

    # Compute added/modified hunks (for brand-new or newly-promoted test files,
    # base_analysis is None so every line in head_blob is treated as added).
    hunks = added_or_modified_line_ranges(
        repo_dir,
        base_sha,
        old_path if base_analysis is not None else None,
        head_sha,
        new_path,
        head_blob,
    )

    # 1. Zero-Smuggling Hunk Rule: any violation AST node (or AST_PARSE_ERROR)
    #    overlapping added/modified lines in `git diff -U0` fails immediately.
    hunk_flagged_indices: set[int] = set()
    hunk_flagged_fp_counts: collections.Counter[tuple[str, str, str, str]] = collections.Counter()
    for idx, finding in enumerate(head_analysis.findings):
        if _overlaps_any_hunk(finding.start_line, finding.end_line, hunks):
            hunk_flagged_indices.add(idx)
            hunk_flagged_fp_counts[finding.fingerprint] += 1
            violations.append(
                _finding_to_violation(finding, reason_tag="ratchet_hunk_overlap")
            )

    # 2. Global Monotonicity: multiset(head_fingerprints) ⊆ multiset(base_fingerprints).
    base_fp_counts: collections.Counter[tuple[str, str, str, str]] = collections.Counter(
        f.fingerprint for f in (base_analysis.findings if base_analysis is not None else [])
    )
    head_fp_counts: collections.Counter[tuple[str, str, str, str]] = collections.Counter(
        f.fingerprint for f in head_analysis.findings
    )
    excess = head_fp_counts - base_fp_counts

    for fp, extra_needed in excess.items():
        already = hunk_flagged_fp_counts.get(fp, 0)
        remaining = extra_needed - already
        if remaining <= 0:
            continue
        for idx, finding in enumerate(head_analysis.findings):
            if remaining <= 0:
                break
            if idx in hunk_flagged_indices:
                continue
            if finding.fingerprint == fp:
                violations.append(
                    _finding_to_violation(finding, reason_tag="ratchet_monotonicity")
                )
                remaining -= 1

    return violations


def evaluate_treesitter_static_gate(
    repo_dir: str | pathlib.Path,
    base_sha: str,
    head_sha: str,
    config: dict[str, Any] | None,
    contract: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run the authoritative Tree-sitter Static Policy Gate over ``base_sha..head_sha``."""

    if not isinstance(config, dict):
        return gate_result([])
    static_policy = config.get("static_policy")
    if not isinstance(static_policy, dict):
        return gate_result([])

    mode = static_policy.get("mode", "ratchet")
    languages = [
        lang for lang in (static_policy.get("languages") or []) if isinstance(lang, str)
    ]
    enabled_packs = enabled_packs_for_languages(languages)

    raw_test_globs = static_policy.get("test_globs")
    if raw_test_globs is None:
        test_globs = list(DEFAULT_TEST_GLOBS)
    else:
        test_globs = [glob for glob in raw_test_globs if isinstance(glob, str)]
    # SPEC.md §3.2.2 & Phase-1 checklist: always scan conftest.py at any depth
    # alongside configured test_globs for runner hooks & tampering.
    effective_test_globs = [*test_globs, "**/conftest.py"]
    effective_test_spec = compile_pathspec(effective_test_globs)

    raw_source_roots = static_policy.get("source_roots")
    if raw_source_roots is None:
        source_roots = ["src/**"]
    else:
        source_roots = [glob for glob in raw_source_roots if isinstance(glob, str)]
    allowed_boundary_mocks = [
        item
        for item in (static_policy.get("allowed_boundary_mocks") or [])
        if isinstance(item, str)
    ]

    rules = RuleToggles.from_config(config)
    allowed_removals = _normalize_allowed_removals(contract)

    base_entries = tree_entries(repo_dir, base_sha)
    head_entries = tree_entries(repo_dir, head_sha)
    head_blob_modes = {
        path: entry_mode
        for path, (entry_mode, obj_type) in head_entries.items()
        if obj_type == "blob"
    }
    all_repo_paths: Iterable[str] = set(base_entries) | set(head_entries)
    source_index = SourceRootIndex(
        source_roots,
        allowed_boundary_mocks,
        all_repo_paths,
        test_spec=effective_test_spec,
    )

    violations: list[dict[str, Any]] = []

    # 1. Fail-closed on non-blob / gitlink (mode 160000) test entries in head_sha.
    #    Gitlinks cannot be parsed from Git blob objects and MUST NOT be silently skipped.
    gitlink_test_paths: set[str] = set()
    for path, (entry_mode, obj_type) in sorted(head_entries.items()):
        if not effective_test_spec.match_file(path):
            continue
        if entry_mode == "160000" or obj_type != "blob":
            gitlink_test_paths.add(path)
            violations.append(
                violation(
                    "AST_PARSE_ERROR",
                    (
                        f"test path {path!r} is a non-blob Git entry "
                        f"(mode={entry_mode}, type={obj_type}) and cannot be parsed from Git blobs"
                    ),
                    path,
                )
            )

    # 2. Fail-closed UNSUPPORTED_TEST_LANGUAGE across head_sha test blobs.
    violations.extend(
        check_unsupported_test_languages(
            repo_dir, head_sha, config, head_modes=head_blob_modes
        )
    )

    non_executable = {ext.lower() for ext in NON_EXECUTABLE_FIXTURE_EXTENSIONS}
    diff_pairs = diff_with_renames(repo_dir, base_sha, head_sha)

    def _pack_for_test_file(path: str | None) -> str | None:
        if not path:
            return None
        if not effective_test_spec.match_file(path):
            return None
        suffix = pathlib.PurePosixPath(path).suffix.lower()
        if suffix in non_executable:
            return None
        pack_name = PACK_BY_EXTENSION.get(suffix)
        if pack_name is None or pack_name not in enabled_packs:
            return None
        return pack_name

    if mode == "strict":
        # Strict mode: EVERY violation or AST_PARSE_ERROR anywhere in ANY test file fails.
        head_analyses: dict[str, FileAnalysis] = {}
        for path in sorted(head_blob_modes):
            pack_name = _pack_for_test_file(path)
            if pack_name is None:
                continue
            blob = git_show(repo_dir, head_sha, path)
            if blob is None:
                violations.append(
                    violation(
                        "AST_PARSE_ERROR",
                        f"test blob {path!r} at {head_sha} could not be read from Git",
                        path,
                    )
                )
                continue
            analysis = analyze_blob(pack_name, path, path, blob, source_index, rules)
            head_analyses[path] = analysis
            for finding in analysis.findings:
                violations.append(_finding_to_violation(finding, reason_tag="strict"))

        # Strict mode ALSO enforces NO_TEST_DELETION_OR_WEAKENING across base..head.
        if rules.no_test_deletion_or_weakening:
            for pair in diff_pairs:
                base_pack = _pack_for_test_file(pair.old_path)
                if base_pack is None or pair.old_path is None:
                    continue
                base_entry = base_entries.get(pair.old_path)
                if base_entry is not None and base_entry[1] != "blob":
                    continue
                base_blob = git_show(repo_dir, base_sha, pair.old_path)
                if base_blob is None:
                    violations.append(
                        violation(
                            "AST_PARSE_ERROR",
                            f"baseline test blob {pair.old_path!r} at {base_sha} could not be read from Git",
                            pair.old_path,
                        )
                    )
                    continue
                canonical = pair.new_path or pair.old_path
                base_analysis = analyze_blob(
                    base_pack, pair.old_path, canonical, base_blob, source_index, rules
                )
                head_analysis = (
                    head_analyses.get(pair.new_path) if pair.new_path is not None else None
                )
                violations.extend(
                    _compare_test_inventory(
                        pair.old_path,
                        pair.new_path,
                        base_analysis.tests,
                        head_analysis.tests if head_analysis is not None else [],
                        allowed_removals,
                    )
                )
        return gate_result(violations, mode=mode)

    # Ratchet mode (SPEC.md §3.2.3): inspect all touched, renamed, or deleted test files.
    for pair in diff_pairs:
        base_pack = _pack_for_test_file(pair.old_path)
        head_pack = _pack_for_test_file(pair.new_path)
        if base_pack is None and head_pack is None:
            continue

        canonical = pair.new_path if pair.new_path is not None else (pair.old_path or "")
        base_analysis: FileAnalysis | None = None
        if base_pack is not None and pair.old_path is not None:
            base_entry = base_entries.get(pair.old_path)
            if base_entry is None or base_entry[1] == "blob":
                base_blob = git_show(repo_dir, base_sha, pair.old_path)
                if base_blob is None:
                    violations.append(
                        violation(
                            "AST_PARSE_ERROR",
                            f"baseline test blob {pair.old_path!r} at {base_sha} could not be read from Git",
                            pair.old_path,
                        )
                    )
                else:
                    base_analysis = analyze_blob(
                        base_pack, pair.old_path, canonical, base_blob, source_index, rules
                    )

        head_analysis: FileAnalysis | None = None
        head_blob: bytes | None = None
        if head_pack is not None and pair.new_path is not None:
            if pair.new_path in gitlink_test_paths:
                # Already failed closed above as a non-blob/gitlink entry.
                pass
            else:
                head_blob = git_show(repo_dir, head_sha, pair.new_path)
                if head_blob is None:
                    violations.append(
                        violation(
                            "AST_PARSE_ERROR",
                            f"test blob {pair.new_path!r} at {head_sha} could not be read from Git",
                            pair.new_path,
                        )
                    )
                else:
                    head_analysis = analyze_blob(
                        head_pack, pair.new_path, canonical, head_blob, source_index, rules
                    )

        violations.extend(
            _evaluate_ratchet_pair(
                repo_dir,
                base_sha,
                head_sha,
                pair.old_path,
                pair.new_path,
                base_analysis,
                head_analysis,
                head_blob,
                allowed_removals,
                rules,
            )
        )

    return gate_result(violations, mode=mode)
