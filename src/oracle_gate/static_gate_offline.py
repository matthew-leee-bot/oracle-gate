"""Production offline ``Job R`` static gate runner.

Every check is fail-closed and ordered exactly as SPEC.md §1.4.1 requires for
the offline-capable gates.  The Red-Team harness calls this same function; no
harness-specific shortcut exists.
"""

from __future__ import annotations

import pathlib
from typing import Any

from .capabilities import check_unsupported_capabilities
from .constants import (
    NON_EXECUTABLE_FIXTURE_EXTENSIONS,
    UNSUPPORTED_EXECUTABLE_EXTENSIONS,
)
from .contract_validator import validate_contract
from .locked_paths import (
    LockedPathError,
    GitCommandError,
    archive_tree_violations,
    check_locked_changes,
    compile_pathspec,
    contract_scope_violations,
    diff_tree,
    effective_locked_paths,
    fast_lane_violations,
    git_show,
    head_tree_files,
    is_ancestor,
)
from .results import gate_result, merge_results, violation
from .schemas import validate_schema
from .yaml_io import (
    StrictLoadError,
    decode_text,
    load_structured_file,
    load_yaml_text,
)


def _load_yaml_bytes(data: bytes, label: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    try:
        parsed = load_yaml_text(decode_text(data, path=label))
    except StrictLoadError as exc:
        return None, [violation("INVALID_DOCUMENT", f"{label}: {exc}", label)]
    if not isinstance(parsed, dict):
        return None, [violation("INVALID_DOCUMENT", f"{label} must be a mapping", label)]
    return parsed, []


def _load_config_from_base(
    repo_dir: str | pathlib.Path, base_sha: str
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, list[dict[str, Any]]]:
    """Return ``(config_or_none, valid_config_or_none, violations)``."""

    try:
        raw = git_show(repo_dir, base_sha, "oracle.config.yaml")
    except (GitCommandError, OSError):
        raw = None
    if raw is None:
        return None, None, [
            violation(
                "MISSING_BASE_CONFIG",
                "oracle.config.yaml is missing at the graded base SHA",
                "oracle.config.yaml",
            )
        ]
    config, load_violations = _load_yaml_bytes(raw, "oracle.config.yaml")
    if config is None:
        return None, None, load_violations
    schema_result = validate_schema("oracle.config", config)
    schema_violations = [
        violation(
            "CONFIG_SCHEMA_INVALID",
            f"oracle.config.yaml schema error: {error['message']}",
            error["path"],
        )
        for error in schema_result["errors"]
    ]
    return config, (config if schema_result["valid"] else None), schema_violations


def _unsupported_test_language_violations(
    repo_dir: str | pathlib.Path,
    base_sha: str,
    head_sha: str,
    config: dict[str, Any] | None,
    changed: list[str],
) -> list[dict[str, Any]]:
    static_policy = config.get("static_policy") if isinstance(config, dict) else None
    if not isinstance(static_policy, dict):
        return []
    test_globs = [
        glob for glob in static_policy.get("test_globs") or [] if isinstance(glob, str)
    ]
    if not test_globs:
        return []
    holdout_globs = [
        glob
        for glob in static_policy.get("holdout_only_test_paths") or []
        if isinstance(glob, str)
    ]
    test_spec = compile_pathspec(test_globs)
    holdout_spec = compile_pathspec(holdout_globs)
    non_executable = {ext.lower() for ext in NON_EXECUTABLE_FIXTURE_EXTENSIONS}
    unsupported = {ext.lower() for ext in UNSUPPORTED_EXECUTABLE_EXTENSIONS}

    present = head_tree_files(repo_dir, head_sha)
    candidates: list[str] = []
    seen: set[str] = set()
    for path in present:
        if path in seen:
            continue
        seen.add(path)
        candidates.append(path)

    violations: list[dict[str, Any]] = []
    for path in candidates:
        if not test_spec.match_file(path):
            continue
        if holdout_spec.match_file(path):
            continue
        suffix = pathlib.PurePosixPath(path).suffix.lower()
        if suffix in non_executable:
            continue
        if suffix in unsupported:
            violations.append(
                violation(
                    "UNSUPPORTED_TEST_LANGUAGE",
                    f"test path {path!r} uses executable extension {suffix!r} with no v1.0 language pack",
                    path,
                )
            )
    return violations


def _missing_unit_tests_violations(
    config: dict[str, Any] | None,
    contract: dict[str, Any] | None,
    diff_entries: list[dict[str, str]],
) -> list[dict[str, Any]]:
    if not isinstance(config, dict) or not isinstance(contract, dict):
        return []
    if contract.get("change_type") not in {"feature", "bugfix"}:
        return []
    unit_tests = config.get("unit_tests")
    if isinstance(unit_tests, dict):
        required = unit_tests.get("require_tests_on_feature_bugfix", True)
    else:
        required = True
    if required is not True:
        return []

    static_policy = config.get("static_policy")
    if not isinstance(static_policy, dict):
        return []
    source_roots = [
        glob for glob in static_policy.get("source_roots") or [] if isinstance(glob, str)
    ]
    test_globs = [
        glob for glob in static_policy.get("test_globs") or [] if isinstance(glob, str)
    ]
    if not source_roots:
        return []
    source_spec = compile_pathspec(source_roots)
    test_spec = compile_pathspec(test_globs)

    source_changed = any(source_spec.match_file(entry["path"]) for entry in diff_entries)
    # Deleting a test file MUST NOT satisfy require_tests_on_feature_bugfix.
    test_added_or_modified = any(
        entry.get("status") != "D" and test_spec.match_file(entry["path"])
        for entry in diff_entries
    )
    if source_changed and not test_added_or_modified:
        return [
            violation(
                "MISSING_UNIT_TESTS",
                "feature/bugfix changes source_roots without adding or modifying a test matching test_globs",
            )
        ]
    return []


def evaluate_static_gate_offline(
    repo_dir: str | pathlib.Path,
    base_sha: str,
    head_sha: str,
    contract_path: str | pathlib.Path,
    state_path: str | pathlib.Path,
    opaque_hashes: bool = False,
) -> dict[str, Any]:
    """Run every offline-capable ``Job R`` gate and return a structured result."""

    repo_dir = pathlib.Path(repo_dir)
    violations: list[dict[str, Any]] = []
    changed: list[str] = []

    # ---- Step 1: state + contract integrity --------------------------------
    try:
        contract_bytes = pathlib.Path(contract_path).read_bytes()
    except OSError:
        contract_bytes = b""
        violations.append(
            violation("CONTRACT_NOT_FOUND", "contract file could not be read", str(contract_path))
        )
    try:
        state = load_structured_file(state_path)
    except (OSError, StrictLoadError) as exc:
        state = None
        violations.append(
            violation("INVALID_STATE", f"state file could not be loaded: {exc}", str(state_path))
        )
    if not isinstance(state, dict):
        state = None
        violations.append(violation("INVALID_STATE", "state must be a mapping", str(state_path)))
    contract = None
    if contract_bytes:
        contract, contract_load_violations = _load_yaml_bytes(
            contract_bytes, "contract.yaml"
        )
        violations.extend(contract_load_violations)

    # Config is needed for budget checks in Step 1; it is parsed here but its
    # own failures are reported in Step 3 below.
    base_config, valid_base_config, config_violations = _load_config_from_base(
        repo_dir, base_sha
    )

    if isinstance(state, dict):
        state_schema = validate_schema("state", state)
        violations.extend(
            violation(
                "STATE_SCHEMA_INVALID",
                f"state schema error: {error['message']}",
                error["path"],
            )
            for error in state_schema["errors"]
        )
        if state.get("status") == "pending_phase_b":
            violations.append(
                violation(
                    "CONTRACT_INCOMPLETE",
                    "state.status is 'pending_phase_b', Phase B is incomplete",
                    "/status",
                )
            )
        elif state.get("status") != "active":
            violations.append(
                violation(
                    "CONTRACT_NOT_ACTIVE",
                    f"state.status is {state.get('status')!r}, expected 'active'",
                    "/status",
                )
            )

    if isinstance(contract, dict):
        contract_validation = validate_contract(
            contract,
            config=valid_base_config,
            state=state,
            contract_bytes=contract_bytes,
            opaque_hashes=opaque_hashes,
            require_active=True,
        )
        violations.extend(contract_validation["violations"])

    # ---- Step 2: base SHA must be an ancestor of head SHA -------------------
    try:
        ancestor = is_ancestor(repo_dir, base_sha, head_sha)
    except GitCommandError as exc:
        ancestor = False
        violations.append(
            violation("GIT_ERROR", f"merge-base check failed: {exc.stderr.strip()[:400]}")
        )
    if not ancestor:
        violations.append(
            violation(
                "STALE_BASE_REBASE_REQUIRED",
                "graded base SHA is not an ancestor of the graded head SHA",
                f"{base_sha}..{head_sha}",
            )
        )

    # ---- Step 3: strict base config + capability gate -----------------------
    violations.extend(config_violations)
    if base_config is not None:
        violations.extend(check_unsupported_capabilities(base_config))

    # ---- Steps 4-5: changed paths, locked paths, Fast Lane, scope -----------
    diff_entries: list[dict[str, str]] = []
    try:
        diff_entries = diff_tree(repo_dir, base_sha, head_sha)
        changed = [entry["path"] for entry in diff_entries]
        violations.extend(
            check_locked_changes(
                repo_dir, base_sha, head_sha, base_config or valid_base_config, contract
            )
        )
        if isinstance(contract, dict) and contract.get("lane") == "fast":
            violations.extend(
                fast_lane_violations(
                    repo_dir, base_sha, head_sha, base_config, contract
                )
            )
        violations.extend(
            contract_scope_violations(repo_dir, base_sha, head_sha, contract)
        )
        # ---- Step 6: archive / tree reconciliation -------------------------
        violations.extend(archive_tree_violations(repo_dir, head_sha))
    except (GitCommandError, LockedPathError) as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        violations.append(
            violation("GIT_ERROR", f"trusted git/static check failed: {detail.strip()[:400]}")
        )
        return gate_result(
            violations,
            base_sha=base_sha,
            head_sha=head_sha,
            changed_paths=changed,
        )

    # ---- Steps 7-8: language support + zero-test bypass lock ----------------
    try:
        violations.extend(
            _unsupported_test_language_violations(
                repo_dir, base_sha, head_sha, base_config, changed
            )
        )
        violations.extend(
            _missing_unit_tests_violations(base_config, contract, diff_entries)
        )
    except LockedPathError as exc:
        violations.append(
            violation("CONFIG_SCHEMA_INVALID", f"invalid static_policy glob: {exc}")
        )

    return gate_result(
        merge_results(gate_result(violations))["violations"],
        base_sha=base_sha,
        head_sha=head_sha,
        changed_paths=changed,
        effective_locked_paths=effective_locked_paths(
            base_config, contract if isinstance(contract, dict) else None
        ),
    )
