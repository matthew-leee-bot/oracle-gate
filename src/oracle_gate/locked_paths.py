"""Recursive locked-path floor, Fast-Lane checks and archive reconciliation.

Patterns are matched with ``pathspec``'s gitwildmatch implementation, never
with ``fnmatch``: gitignore semantics make ``**/Dockerfile*`` match the root
``Dockerfile`` as well as ``api/Dockerfile``.
"""

from __future__ import annotations

import hashlib
import io
import pathlib
import subprocess
import tarfile
from typing import Any, Iterable, Sequence

import pathspec

from .constants import (
    BOOTSTRAP_NEVER_UNLOCKABLE_PATTERNS,
    BOOTSTRAP_UNLOCKABLE_PATTERNS,
    FAST_LANE_FORBIDDEN_EXTENSIONS,
    FRAMEWORK_MANDATORY_LOCKED_PATHS,
)
from .results import violation

SAFE_GIT_FLAGS: tuple[str, ...] = (
    "-c",
    "safe.directory=*",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.symlinks=false",
    "-c",
    "protocol.file.allow=never",
)


class GitCommandError(RuntimeError):
    """A git command failed while running a trusted static gate."""

    def __init__(self, args: Sequence[str], returncode: int, stderr: str):
        self.args_list = list(args)
        self.returncode = returncode
        self.stderr = stderr
        super().__init__(f"git {' '.join(args)} failed ({returncode}): {stderr.strip()}")


class LockedPathError(RuntimeError):
    """A configured pathspec could not be parsed."""


def run_git(
    repo_dir: str | pathlib.Path,
    args: Sequence[str],
    *,
    input_bytes: bytes | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    command = ["git", *SAFE_GIT_FLAGS, *args]
    completed = subprocess.run(
        command,
        cwd=str(repo_dir),
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if check and completed.returncode != 0:
        stderr = completed.stderr.decode("utf-8", "replace")
        raise GitCommandError(command, completed.returncode, stderr)
    return completed


def compile_pathspec(patterns: Iterable[str]) -> pathspec.PathSpec:
    try:
        return pathspec.PathSpec.from_lines("gitwildmatch", list(patterns))
    except Exception as exc:  # pathspec raises several pattern-specific errors
        raise LockedPathError(f"invalid path pattern: {exc}") from exc


def matches_any(path: str, patterns: Iterable[str]) -> bool:
    return compile_pathspec(patterns).match_file(path)


def normalize_repo_path(path: str) -> str:
    cleaned = path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def auto_locked_service_paths(config: dict[str, Any] | None) -> list[str]:
    """Every ``services[].dockerfile`` plus its build context ``.dockerignore``."""

    if not isinstance(config, dict):
        return []
    paths: list[str] = []
    for service in config.get("services") or []:
        if not isinstance(service, dict):
            continue
        dockerfile = service.get("dockerfile")
        if isinstance(dockerfile, str) and dockerfile.strip():
            paths.append(normalize_repo_path(dockerfile))
        context = service.get("context")
        if isinstance(context, str):
            context = normalize_repo_path(context)
            if context in ("", "."):
                paths.append(".dockerignore")
            else:
                paths.append(f"{context.rstrip('/')}/.dockerignore")
    return paths


def effective_locked_paths(
    config: dict[str, Any] | None,
    contract: dict[str, Any] | None = None,
) -> list[str]:
    """``FRAMEWORK_MANDATORY_LOCKED_PATHS`` ∪ config ∪ auto-locked build files."""

    patterns: list[str] = list(FRAMEWORK_MANDATORY_LOCKED_PATHS)
    if isinstance(config, dict):
        security = config.get("security")
        if isinstance(security, dict):
            for pattern in security.get("locked_paths") or []:
                if isinstance(pattern, str):
                    patterns.append(pattern)
    patterns.extend(auto_locked_service_paths(config))
    # Preserve declaration order while removing exact duplicates.
    seen: set[str] = set()
    result: list[str] = []
    for pattern in patterns:
        if pattern in seen:
            continue
        seen.add(pattern)
        result.append(pattern)
    return result


def mandatory_floor_paths(config: dict[str, Any] | None) -> list[str]:
    return [*FRAMEWORK_MANDATORY_LOCKED_PATHS, *auto_locked_service_paths(config)]



def _decode_path(raw: bytes) -> str:
    return raw.decode("utf-8", "surrogateescape")


def _validate_git_ref(ref: str, label: str = "git ref") -> str:
    if not isinstance(ref, str) or not ref.strip():
        raise GitCommandError([label], 1, f"{label} must be a non-empty string")
    cleaned = ref.strip()
    if cleaned.startswith("-") or any(ch in cleaned for ch in ("\x00", "\n", "\r")):
        raise GitCommandError([label], 1, f"unsafe {label}: {cleaned!r}")
    return cleaned


def diff_tree(
    repo_dir: str | pathlib.Path, base_sha: str, head_sha: str
) -> list[dict[str, str]]:
    """Return ``[{"status": "M", "path": "..."}]`` for base..head.

    ``--no-renames`` forces a rename to appear as a delete + add so both the
    old and the new path are checked against the locked-path floor.
    """

    base_ref = _validate_git_ref(base_sha, "base_sha")
    head_ref = _validate_git_ref(head_sha, "head_sha")
    completed = run_git(
        repo_dir,
        [
            "diff-tree",
            "-r",
            "--no-renames",
            "--name-status",
            "-z",
            base_ref,
            head_ref,
            "--",
        ],
    )
    tokens = completed.stdout.split(b"\x00")
    entries: list[dict[str, str]] = []
    index = 0
    while index < len(tokens):
        raw_status = tokens[index]
        if raw_status == b"":
            index += 1
            continue
        status = _decode_path(raw_status)
        if index + 1 >= len(tokens):
            raise GitCommandError(
                ["diff-tree"], 1, "malformed -z output: missing path token"
            )
        path = _decode_path(tokens[index + 1])
        entries.append({"status": status[:1], "path": normalize_repo_path(path)})
        index += 2
    return entries


def changed_paths(
    repo_dir: str | pathlib.Path, base_sha: str, head_sha: str
) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for entry in diff_tree(repo_dir, base_sha, head_sha):
        path = entry["path"]
        if path not in seen:
            seen.add(path)
            result.append(path)
    return result


def is_ancestor(repo_dir: str | pathlib.Path, base_sha: str, head_sha: str) -> bool:
    base_ref = _validate_git_ref(base_sha, "base_sha")
    head_ref = _validate_git_ref(head_sha, "head_sha")
    completed = run_git(
        repo_dir,
        ["merge-base", "--is-ancestor", base_ref, head_ref],
        check=False,
    )
    return completed.returncode == 0


def git_show(
    repo_dir: str | pathlib.Path, sha: str, path: str
) -> bytes | None:
    ref = _validate_git_ref(sha, "sha")
    completed = run_git(repo_dir, ["show", f"{ref}:{path}"], check=False)
    if completed.returncode != 0:
        return None
    return completed.stdout


def head_tree_files(repo_dir: str | pathlib.Path, sha: str) -> list[str]:
    ref = _validate_git_ref(sha, "sha")
    completed = run_git(repo_dir, ["ls-tree", "-r", "-z", "--name-only", ref])
    return [
        normalize_repo_path(_decode_path(token))
        for token in completed.stdout.split(b"\x00")
        if token
    ]


def check_locked_changes(
    repo_dir: str | pathlib.Path,
    base_sha: str,
    head_sha: str,
    config: dict[str, Any] | None,
    contract: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Fail closed when any changed path hits the effective locked-path floor.

    * ``change_type: bootstrap`` unlocks only container build files.
    * ``contract.allowed_unlocked_paths`` may unlock only repo-added extra
      locked paths, never the framework mandatory floor.
    """

    change_type = contract.get("change_type") if isinstance(contract, dict) else None
    bootstrap = change_type == "bootstrap"

    allowed_unlocked: list[str] = []
    if isinstance(contract, dict):
        for pattern in contract.get("allowed_unlocked_paths") or []:
            if isinstance(pattern, str):
                allowed_unlocked.append(pattern)

    floor_patterns = mandatory_floor_paths(config)
    floor_spec = compile_pathspec(floor_patterns)
    container_spec = compile_pathspec(BOOTSTRAP_UNLOCKABLE_PATTERNS)
    never_unlock_spec = compile_pathspec(BOOTSTRAP_NEVER_UNLOCKABLE_PATTERNS)
    unlocked_spec = compile_pathspec(allowed_unlocked) if allowed_unlocked else None

    violations: list[dict[str, Any]] = []
    for pattern in allowed_unlocked:
        if pattern in floor_patterns:
            violations.append(
                violation(
                    "LOCKED_PATH_VIOLATION",
                    f"contract.allowed_unlocked_paths may not name the mandatory floor path {pattern!r}",
                    pattern,
                )
            )

    extra_locked: list[str] = []
    if isinstance(config, dict):
        security = config.get("security")
        if isinstance(security, dict):
            extra_locked = [
                pattern
                for pattern in (security.get("locked_paths") or [])
                if isinstance(pattern, str)
            ]
    extra_spec = compile_pathspec(extra_locked)

    for path in changed_paths(repo_dir, base_sha, head_sha):
        if never_unlock_spec.match_file(path):
            violations.append(
                violation(
                    "LOCKED_PATH_VIOLATION",
                    f"changed path {path!r} is inside the non-unlockable framework floor",
                    path,
                )
            )
            continue
        if floor_spec.match_file(path):
            if bootstrap and container_spec.match_file(path):
                continue
            violations.append(
                violation(
                    "LOCKED_PATH_VIOLATION",
                    f"changed path {path!r} is inside the framework mandatory locked-path floor",
                    path,
                )
            )
            continue
        if extra_spec.match_file(path):
            if bootstrap and container_spec.match_file(path):
                continue
            if unlocked_spec is not None and unlocked_spec.match_file(path):
                continue
            violations.append(
                violation(
                    "LOCKED_PATH_VIOLATION",
                    f"changed path {path!r} is locked by repo policy and not explicitly unlocked",
                    path,
                )
            )
    return violations


def fast_lane_violations(
    repo_dir: str | pathlib.Path,
    base_sha: str,
    head_sha: str,
    config: dict[str, Any] | None,
    contract: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """100% allowlist match, 0 locked paths, 0 executable/script extensions."""

    allowlist: list[str] = []
    if isinstance(config, dict):
        security = config.get("security")
        if isinstance(security, dict):
            allowlist = [
                pattern
                for pattern in (security.get("fast_lane_allowlist") or [])
                if isinstance(pattern, str)
            ]
    allow_spec = compile_pathspec(allowlist)
    locked_spec = compile_pathspec(effective_locked_paths(config, contract))
    forbidden = {ext.lower() for ext in FAST_LANE_FORBIDDEN_EXTENSIONS}

    violations: list[dict[str, Any]] = []
    for path in changed_paths(repo_dir, base_sha, head_sha):
        suffix = pathlib.PurePosixPath(path).suffix.lower()
        if not allow_spec.match_file(path):
            violations.append(
                violation(
                    "FAST_LANE_PATH_VIOLATION",
                    f"fast-lane path {path!r} is not in the extension-safe allowlist",
                    path,
                )
            )
        if locked_spec.match_file(path):
            violations.append(
                violation(
                    "FAST_LANE_PATH_VIOLATION",
                    f"fast-lane path {path!r} matches EFFECTIVE_LOCKED_PATHS",
                    path,
                )
            )
        if suffix in forbidden or path.lower().endswith(".doctest"):
            violations.append(
                violation(
                    "FAST_LANE_PATH_VIOLATION",
                    f"fast-lane path {path!r} has an executable/script/code extension",
                    path,
                )
            )
    return violations


def contract_scope_violations(
    repo_dir: str | pathlib.Path,
    base_sha: str,
    head_sha: str,
    contract: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    if not isinstance(contract, dict):
        return []
    globs = [
        item
        for item in (contract.get("allowed_path_globs") or [])
        if isinstance(item, str)
    ]
    if not globs:
        return []
    spec = compile_pathspec(globs)
    violations: list[dict[str, Any]] = []
    for path in changed_paths(repo_dir, base_sha, head_sha):
        if not spec.match_file(path):
            violations.append(
                violation(
                    "PATH_OUTSIDE_CONTRACT_SCOPE",
                    f"changed path {path!r} is outside contract.allowed_path_globs",
                    path,
                )
            )
    return violations


def _parse_ls_tree(stdout: bytes) -> dict[str, tuple[str, str, str]]:
    entries: dict[str, tuple[str, str, str]] = {}
    for record in stdout.split(b"\x00"):
        if not record:
            continue
        try:
            metadata, raw_path = record.split(b"\t", 1)
            mode, object_type, oid = metadata.decode("ascii").split(" ")
        except ValueError as exc:
            raise GitCommandError(["ls-tree"], 1, "malformed ls-tree -z output") from exc
        entries[_decode_path(raw_path)] = (mode, object_type, oid)
    return entries


def _git_blob_oid(data: bytes, oid_length: int) -> str:
    header = f"blob {len(data)}\0".encode("ascii")
    digest = hashlib.sha1(header + data) if oid_length <= 40 else hashlib.sha256(header + data)
    return digest.hexdigest()


def archive_tree_violations(
    repo_dir: str | pathlib.Path, head_sha: str
) -> list[dict[str, Any]]:
    """Reconcile ``git archive <sha>`` against ``git ls-tree -r -z <sha>`` 1:1.

    Catches ``.gitattributes`` ``export-ignore`` (missing entries) and
    ``export-subst`` (content hash mismatch), as well as extra archive entries.
    """

    ref = _validate_git_ref(head_sha, "head_sha")
    tree_completed = run_git(repo_dir, ["ls-tree", "-r", "-z", "--full-tree", ref])
    tree_entries = _parse_ls_tree(tree_completed.stdout)
    blobs = {
        path: (mode, oid)
        for path, (mode, object_type, oid) in tree_entries.items()
        if object_type == "blob"
    }

    archive_completed = run_git(
        repo_dir, ["archive", "--format=tar", ref], check=False
    )
    if archive_completed.returncode != 0:
        return [
            violation(
                "ARCHIVE_TREE_MISMATCH",
                "git archive failed for the graded head",
                head_sha,
            )
        ]

    archived: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(archive_completed.stdout), mode="r:") as tar:
            for member in tar:
                if member.isdir():
                    continue
                name = normalize_repo_path(member.name.rstrip("/"))
                if member.isfile():
                    handle = tar.extractfile(member)
                    if handle is None:
                        raise tarfile.TarError(f"unreadable archive member {name}")
                    archived[name] = handle.read()
                elif member.issym():
                    archived[name] = member.linkname.encode("utf-8", "surrogateescape")
                else:
                    # Hard links and device nodes are never produced by git archive.
                    archived[name] = b""
    except (tarfile.TarError, OSError) as exc:
        return [
            violation(
                "ARCHIVE_TREE_MISMATCH",
                f"git archive output is not a readable tar stream: {type(exc).__name__}",
                head_sha,
            )
        ]

    violations: list[dict[str, Any]] = []
    missing = sorted(set(blobs) - set(archived))
    extra = sorted(set(archived) - set(blobs))
    for path in missing:
        violations.append(
            violation(
                "ARCHIVE_TREE_MISMATCH",
                f"tracked path {path!r} is missing from git archive (.gitattributes export-ignore suspected)",
                path,
            )
        )
    for path in extra:
        violations.append(
            violation(
                "ARCHIVE_TREE_MISMATCH",
                f"git archive contains untracked path {path!r}",
                path,
            )
        )
    for path in sorted(set(blobs) & set(archived)):
        _mode, oid = blobs[path]
        expected = oid.lower()
        actual = _git_blob_oid(archived[path], len(expected))
        if actual != expected:
            violations.append(
                violation(
                    "ARCHIVE_TREE_MISMATCH",
                    f"git archive content for {path!r} differs from its blob (.gitattributes export-subst suspected)",
                    path,
                )
            )
    return violations


# Compatibility aliases used by callers/tests that describe the computation
# rather than the stored value.
compute_effective_locked_paths = effective_locked_paths
check_locked_paths = check_locked_changes
verify_archive_tree = archive_tree_violations
