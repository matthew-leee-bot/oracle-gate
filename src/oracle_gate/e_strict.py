"""Job 1A — Deterministic ``E_strict`` Verifier (SPEC-V2.md §2, REQ-04, REQ-06, REQ-09).

Key guarantees:
- Scrubbed allowlist environment (zero ambient secrets, tokens, or startup hooks).
- Pre-execution static + runtime scan failing closed on untrusted ``sitecustomize.py``,
  ``usercustomize.py``, tampered/suspicious ``conftest.py``, ``BASH_ENV``, ``ENV``,
  ``PYTHONSTARTUP``, ``PYTHONPATH``, ``.pth`` injections, unapproved ``pytest11``
  plugins, and editable installs (``pip install -e .`` and language equivalents).
- Executes ``verify.sh`` strictly outside candidate code (symlink-resolved boundary
  check, non-interactive ``bash --noprofile --norc``, immutable script hash check).
- Enforces honest ``verified_at`` rung reporting: silent promotion above the achieved
  runner capability fails closed; downgrading below Examiner ``declared_rung`` fails
  loudly; ``human_required`` never auto-passes.
- 1-line compute profile swap (``hosted_cpu`` | ``private_gpu`` | ``gvisor_sandbox``)
  without altering contracts or verifiers (REQ-09).
"""

from __future__ import annotations

import ast
import configparser
import dataclasses
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from typing import Any, Mapping, Sequence

from .locked_paths import SAFE_GIT_FLAGS
from .v2_schemas import (
    FORBIDDEN_JUDGE_VAULT_ENV_PREFIXES,
    RUNG_RANK,
    VERIFIED_AT_RUNGS,
    validate_v2_schema,
)
from .yaml_io import StrictLoadError, canonical_sha256, dump_json, load_json_text, sha256_bytes

# ---------------------------------------------------------------------------
# Environment allowlist & startup-hook denylists
# ---------------------------------------------------------------------------

SAFE_PATH_DIRS: tuple[str, ...] = (
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
)

DANGEROUS_HOOK_ENV_VARS: tuple[str, ...] = (
    "BASH_ENV",
    "ENV",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "PYTEST_PLUGINS",
    "PYTEST_ADDOPTS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "NODE_OPTIONS",
    "PERL5OPT",
    "RUBYOPT",
    "CDPATH",
    "SHELLOPTS",
    "BASHOPTS",
)

SECRET_ENV_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(^|_)(TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CREDENTIAL)(_|$)", re.I),
    re.compile(r"^(AWS|GCP|AZURE|GITHUB|GH|OPENAI|ANTHROPIC|GEMINI|HF|NPM|PYPI)_", re.I),
)

STARTUP_HOOK_FILENAMES: frozenset[str] = frozenset(
    {"sitecustomize.py", "usercustomize.py"}
)

EDITABLE_INSTALL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pip_editable",
        re.compile(
            r"\b(?:pip3?|uv\s+pip|python(?:\d+(?:\.\d+)?)?\s+-m\s+pip)\s+install\b[^\n]*?(?:\s-e\b|\s--editable\b|--config-settings[^\n]*editable_mode)",
            re.I,
        ),
    ),
    (
        "pipx_editable",
        re.compile(r"\bpipx\s+install\b[^\n]*?(?:\s-e\b|\s--editable\b)", re.I),
    ),
    (
        "conda_develop",
        re.compile(r"\bconda\s+develop\b", re.I),
    ),
    (
        "uv_sync_editable",
        re.compile(r"\buv\s+sync\b(?![^\n]*--no-editable)", re.I),
    ),
    (
        "pdm_editable",
        re.compile(
            r"\b(?:pdm|python(?:\d+(?:\.\d+)?)?\s+-m\s+pdm)\s+(?:install|sync)\b(?![^\n]*--no-editable)(?![^\n]*--prod)",
            re.I,
        ),
    ),
    (
        "flit_editable",
        re.compile(
            r"\b(?:flit|python(?:\d+(?:\.\d+)?)?\s+-m\s+flit)\s+install\b[^\n]*?(?:\s-s\b|\s--symlink\b|\s--pth-file\b)",
            re.I,
        ),
    ),
    (
        "hatch_editable",
        re.compile(r"\b(?:hatch|python(?:\d+(?:\.\d+)?)?\s+-m\s+hatch)\s+[^\n]*--editable\b", re.I),
    ),
    (
        "setup_develop",
        re.compile(r"\bsetup\.py\s+develop\b", re.I),
    ),
    (
        "npm_link",
        re.compile(r"\b(?:npm|pnpm|yarn)\s+link\b", re.I),
    ),
    (
        "npm_link_protocol",
        re.compile(r"""["']link:[^"']+["']|\blink:\.\.?/""", re.I),
    ),
    (
        "cargo_editable_path",
        re.compile(r"\bcargo\s+install\b[^\n]*--path\b", re.I),
    ),
    (
        "poetry_editable",
        re.compile(
            r"\bpoetry\s+install\b(?![^\n]*--no-root)|\bpoetry\s+add\b[^\n]*?(?:\s-e\b|\s--editable\b)",
            re.I,
        ),
    ),
    (
        "manifest_editable_flag",
        re.compile(r"""\beditable\s*=\s*true\b|["']editable["']\s*:\s*true\b""", re.I),
    ),
)

_MULTILINE_EDITABLE_ARRAY_RE = re.compile(
    r"""(?:\b(?:pip3?|uv|pdm|flit|hatch|poetry|pipx|npm|pnpm|yarn)\b[^\]\)]{0,160}["'](?:-e|--editable|--symlink|--pth-file|link|develop)["'])""",
    re.I | re.S,
)

BUILD_SCRIPT_FILENAMES: frozenset[str] = frozenset(
    {
        "Makefile",
        "GNUmakefile",
        "Justfile",
        "justfile",
        "Taskfile.yml",
        "Taskfile.yaml",
        "tox.ini",
        "noxfile.py",
        "package.json",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
    }
)

DANGEROUS_GIT_CONFIG_SECTIONS: frozenset[str] = frozenset({"filter", "diff", "merge", "credential"})
DANGEROUS_GIT_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "smudge",
        "clean",
        "process",
        "textconv",
        "external",
        "hookspath",
        "fsmonitor",
        "sshcommand",
        "askpass",
        "helper",
        "editor",
        "pager",
        "attributesfile",
    }
)
RUNTIME_EDITABLE_BLOCK_MARKER = "ORACLE_EDITABLE_INSTALL_BLOCKED_AT_RUNTIME"

# Suspicious pytest / hook tampering constructs inside conftest.py
SUSPICIOUS_CONFTEST_HOOKS: frozenset[str] = frozenset(
    {
        "pytest_runtest_makereport",
        "pytest_runtest_protocol",
        "pytest_collection_modifyitems",
        "pytest_sessionfinish",
        "pytest_terminal_summary",
        "pytest_configure",
        "pytest_load_initial_conftests",
    }
)

HOOK_SCAN_CHECKS: tuple[str, ...] = (
    "sitecustomize.py",
    "usercustomize.py",
    "conftest.py",
    "BASH_ENV",
    "ENV",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "pth_injections",
    "pytest_plugins",
    "editable_install",
    "symlink_injection",
    "stdlib_shadowing",
)

# Top-level module/package names that would shadow the Python standard library or
# test runner internals if placed inside the candidate import root.
STDLIB_SHADOW_NAMES: frozenset[str] = (
    frozenset(getattr(sys, "stdlib_module_names", ()))
    | frozenset(
        {
            "pytest",
            "_pytest",
            "pluggy",
            "sitecustomize",
            "usercustomize",
            "site",
            "builtins",
        }
    )
) - frozenset({"test"})

# ---------------------------------------------------------------------------
# 1-Line Compute Profile Swap (REQ-09)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class RunnerProfile:
    """Single-line runner profile swap without modifying contracts or verifiers."""

    name: str
    runtime: str
    achieved_rung: str
    gpu_enabled: bool
    network_mode: str
    extra_flags: tuple[str, ...] = ()


RUNNER_PROFILES: dict[str, RunnerProfile] = {
    "hosted_cpu": RunnerProfile(
        name="hosted_cpu",
        runtime="runc",
        achieved_rung="cpu_software_gl",
        gpu_enabled=False,
        network_mode="none",
        extra_flags=("--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges"),
    ),
    "private_gpu": RunnerProfile(
        name="private_gpu",
        runtime="nvidia",
        achieved_rung="real_gpu",
        gpu_enabled=True,
        network_mode="none",
        extra_flags=(
            "--gpus=all",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
        ),
    ),
    "gvisor_sandbox": RunnerProfile(
        name="gvisor_sandbox",
        runtime="runsc",
        achieved_rung="live_sandbox",
        gpu_enabled=False,
        network_mode="scoped-broker",
        extra_flags=(
            "--runtime=runsc",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
        ),
    ),
}


def resolve_runner_profile(profile_name: str = "hosted_cpu") -> RunnerProfile:
    """Resolve a 1-line compute profile name (fails loudly on unknown profile)."""

    if profile_name not in RUNNER_PROFILES:
        raise ValueError(
            f"unknown runner_profile {profile_name!r}; valid: {sorted(RUNNER_PROFILES)}"
        )
    return RUNNER_PROFILES[profile_name]


def probe_host_capabilities() -> dict[str, Any]:
    """Probe real runtime host hardware and sandbox capabilities (never trust flags alone)."""

    # 1. Probe for real GPU hardware (software GL override explicitly disqualifies real_gpu).
    has_real_gpu = False
    gpu_detail = "none"
    if os.environ.get("LIBGL_ALWAYS_SOFTWARE") != "1":
        nvidia_dev = pathlib.Path("/dev/nvidia0").exists() or pathlib.Path("/dev/nvidiactl").exists()
        kfd_dev = pathlib.Path("/dev/kfd").exists()
        nvidia_smi = shutil.which("nvidia-smi")
        if nvidia_smi:
            try:
                proc = subprocess.run(
                    [nvidia_smi, "-L"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                if proc.returncode == 0 and "GPU " in proc.stdout:
                    has_real_gpu = True
                    gpu_detail = "nvidia-smi"
            except (OSError, subprocess.SubprocessError):
                gpu_detail = "nvidia-smi-unavailable"
        if not has_real_gpu and (nvidia_dev or kfd_dev):
            has_real_gpu = True
            gpu_detail = "/dev/nvidia0" if nvidia_dev else "/dev/kfd"

    # 2. Probe for gVisor / runsc kernel sandbox.
    has_gvisor = False
    try:
        proc_ver = pathlib.Path("/proc/version").read_text(encoding="utf-8", errors="replace").lower()
        if "gvisor" in proc_ver or "runsc" in proc_ver:
            has_gvisor = True
    except OSError:
        has_gvisor = False
    if not has_gvisor:
        try:
            rel = os.uname().release.lower()
            if "gvisor" in rel or "runsc" in rel:
                has_gvisor = True
        except AttributeError:
            has_gvisor = False

    # 3. Probe for container isolation & CPU / software GL capability.
    is_containerized = (
        pathlib.Path("/.dockerenv").exists()
        or pathlib.Path("/run/.containerenv").exists()
    )
    if not is_containerized:
        try:
            cgroup = pathlib.Path("/proc/1/cgroup").read_text(encoding="utf-8", errors="replace").lower()
            if any(tok in cgroup for tok in ("docker", "containerd", "kubepods", "podman", "lxc")):
                is_containerized = True
        except OSError:
            is_containerized = False

    has_xvfb = shutil.which("Xvfb") is not None
    cpu_count = os.cpu_count() or 1
    return {
        "has_real_gpu": has_real_gpu,
        "gpu_detail": gpu_detail,
        "has_gvisor": has_gvisor,
        "is_containerized": is_containerized,
        "has_xvfb": has_xvfb,
        "cpu_count": cpu_count,
    }


def measure_runtime_rung(
    runner_profile: str = "hosted_cpu",
    *,
    capabilities: Mapping[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Measure the actual achievable ``verified_at`` rung on this host.

    Never promotes above what the host hardware/sandbox actually provides:
    - ``private_gpu`` achieves ``real_gpu`` ONLY when real GPU hardware is detected.
    - ``gvisor_sandbox`` achieves ``live_sandbox`` ONLY when gVisor/runsc is detected.
    - Otherwise caps honestly at ``cpu_software_gl`` on CPU hosts.
    """

    profile = resolve_runner_profile(runner_profile)
    caps = dict(capabilities) if capabilities is not None else probe_host_capabilities()

    if profile.name == "private_gpu":
        measured = "real_gpu" if caps.get("has_real_gpu") is True else "cpu_software_gl"
    elif profile.name == "gvisor_sandbox":
        measured = "live_sandbox" if caps.get("has_gvisor") is True else "cpu_software_gl"
    else:
        measured = "cpu_software_gl"

    return measured, {
        "requested_profile": profile.name,
        "profile_target_rung": profile.achieved_rung,
        "measured_rung": measured,
        **caps,
    }


class EStrictError(RuntimeError):
    """Typed failure raised when E_strict isolation or contract invariants fail."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


# ---------------------------------------------------------------------------
# Environment scrubbing
# ---------------------------------------------------------------------------


def _finding(check: str, path: str, detail: str, severity: str = "CRITICAL") -> dict[str, str]:
    return {
        "check": check,
        "severity": severity,
        "path": path,
        "detail": detail,
    }


def _is_forbidden_secret_env(key: str) -> bool:
    upper = key.upper()
    if any(upper.startswith(prefix) for prefix in FORBIDDEN_JUDGE_VAULT_ENV_PREFIXES):
        return True
    return any(pattern.search(key) for pattern in SECRET_ENV_PATTERNS)


def _hook_check_name_for_env(key: str) -> str:
    if key in HOOK_SCAN_CHECKS:
        return key
    if key in {"PYTEST_PLUGINS", "PYTEST_ADDOPTS"}:
        return "pytest_plugins"
    return "BASH_ENV"


def build_scrubbed_env(
    *,
    source_env: Mapping[str, str] | None = None,
    extra_allowlist: Mapping[str, str] | None = None,
    extra_path_entries: Sequence[str] = (),
) -> tuple[dict[str, str], list[dict[str, str]]]:
    """Construct the scrubbed ``E_strict`` environment and inspect for hook/secret attempts.

    Returns ``(scrubbed_env, findings)``. Caller ambient env is never inherited;
    any dangerous hook vars present in ``source_env`` or ``extra_allowlist`` are
    recorded as findings so callers can fail closed on poisoned environments.
    """

    findings: list[dict[str, str]] = []
    if source_env is not None:
        for key, value in sorted(source_env.items()):
            if key in DANGEROUS_HOOK_ENV_VARS and str(value).strip():
                check = _hook_check_name_for_env(key)
                findings.append(
                    _finding(
                        check,
                        f"env:{key}",
                        f"untrusted startup-hook environment variable {key} is set",
                    )
                )
            elif any(key.upper().startswith(p) for p in FORBIDDEN_JUDGE_VAULT_ENV_PREFIXES):
                findings.append(
                    _finding(
                        "BASH_ENV",
                        f"env:{key}",
                        f"forbidden Vault/Judge signing key variable {key} present in Job 1A env",
                    )
                )

    safe_paths = list(SAFE_PATH_DIRS)
    for entry in extra_path_entries:
        raw_entry = str(entry).strip()
        if not raw_entry or not raw_entry.startswith("/") or raw_entry in {".", "./"}:
            findings.append(
                _finding(
                    "BASH_ENV",
                    f"extra_path:{raw_entry}",
                    f"refusing non-absolute PATH entry {raw_entry!r} in E_strict",
                )
            )
            continue
        resolved = str(pathlib.Path(raw_entry).resolve())
        if resolved and resolved not in safe_paths:
            safe_paths.insert(0, resolved)

    scrubbed: dict[str, str] = {
        "PATH": os.pathsep.join(safe_paths),
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONSAFEPATH": "1",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "ORACLE_RUNNER_MODE": "E_strict",
    }

    if extra_allowlist:
        for key, value in sorted(extra_allowlist.items()):
            if key in DANGEROUS_HOOK_ENV_VARS:
                findings.append(
                    _finding(
                        _hook_check_name_for_env(key),
                        f"extra_env:{key}",
                        f"refusing to inject startup-hook env var {key}",
                    )
                )
                continue
            if _is_forbidden_secret_env(key):
                findings.append(
                    _finding(
                        "BASH_ENV",
                        f"extra_env:{key}",
                        f"refusing to inject secret/token env var {key} into E_strict",
                    )
                )
                continue
            scrubbed[key] = str(value)

    return scrubbed, findings


def verify_scrubbed_runtime_env(
    run_env: Mapping[str, str],
    *,
    allowed_pythonpath_roots: Sequence[pathlib.Path] = (),
) -> list[dict[str, str]]:
    """Verify at runtime that the child process environment is genuinely scrubbed."""

    findings: list[dict[str, str]] = []
    if run_env.get("PYTHONNOUSERSITE") != "1":
        findings.append(
            _finding(
                "PYTHONSTARTUP",
                "runtime_env:PYTHONNOUSERSITE",
                "PYTHONNOUSERSITE=1 must be set in E_strict runtime env",
            )
        )
    if run_env.get("PYTEST_DISABLE_PLUGIN_AUTOLOAD") != "1":
        findings.append(
            _finding(
                "pytest_plugins",
                "runtime_env:PYTEST_DISABLE_PLUGIN_AUTOLOAD",
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 must be set in E_strict runtime env",
            )
        )

    allowed_resolved = {p.resolve() for p in allowed_pythonpath_roots}
    for key, value in sorted(run_env.items()):
        val_str = str(value)
        if _is_forbidden_secret_env(key):
            findings.append(
                _finding(
                    "BASH_ENV",
                    f"runtime_env:{key}",
                    f"forbidden secret/token variable {key} leaked into runtime env",
                )
            )
            continue
        if key in DANGEROUS_HOOK_ENV_VARS and val_str.strip():
            if key == "PYTHONPATH" and allowed_resolved:
                entries = [e for e in val_str.split(os.pathsep) if e]
                if entries and all(
                    e.startswith("/") and pathlib.Path(e).resolve() in allowed_resolved
                    for e in entries
                ):
                    continue
            findings.append(
                _finding(
                    _hook_check_name_for_env(key),
                    f"runtime_env:{key}",
                    f"dangerous startup-hook variable {key} present in runtime env",
                )
            )

    path_val = run_env.get("PATH", "")
    for part in path_val.split(os.pathsep):
        if not part or not part.startswith("/") or part in {".", "./"}:
            findings.append(
                _finding(
                    "BASH_ENV",
                    f"runtime_env:PATH:{part}",
                    f"unsafe relative or empty PATH entry {part!r} in runtime env",
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Pre-execution startup hook, conftest, pytest11 & editable-install scanner
# ---------------------------------------------------------------------------


def _scan_conftest_ast(path: pathlib.Path, rel_path: str) -> list[dict[str, str]]:
    """Inspect a candidate conftest.py for runner tampering or hook abuse."""

    findings: list[dict[str, str]] = []
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        findings.append(
            _finding("conftest.py", rel_path, f"unreadable conftest.py: {exc}")
        )
        return findings

    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        findings.append(
            _finding("conftest.py", rel_path, f"invalid Python syntax in conftest.py: {exc}")
        )
        return findings

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name in SUSPICIOUS_CONFTEST_HOOKS:
                findings.append(
                    _finding(
                        "conftest.py",
                        rel_path,
                        f"untrusted pytest lifecycle hook {node.name!r} in candidate conftest.py",
                    )
                )
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "pytest_plugins":
                    findings.append(
                        _finding(
                            "pytest_plugins",
                            rel_path,
                            "candidate conftest.py declares pytest_plugins injection",
                        )
                    )
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in {"sitecustomize", "usercustomize"}:
                    findings.append(
                        _finding(
                            "conftest.py",
                            rel_path,
                            f"candidate conftest.py imports startup hook {alias.name!r}",
                        )
                    )
        elif isinstance(node, ast.Call):
            dotted = _call_name(node.func)
            if dotted in {
                "sys.path.insert",
                "sys.path.append",
                "os.environ.__setitem__",
                "os.putenv",
                "subprocess.Popen",
                "subprocess.run",
                "subprocess.call",
                "os.system",
                "exec",
                "eval",
                "builtins.exec",
                "builtins.eval",
                "importlib.import_module",
            }:
                findings.append(
                    _finding(
                        "conftest.py",
                        rel_path,
                        f"suspicious startup/execution call {dotted!r} in candidate conftest.py",
                    )
                )
            elif dotted in {"setattr", "builtins.setattr"}:
                if node.args and isinstance(node.args[0], ast.Name) and node.args[0].id in {
                    "pytest",
                    "sys",
                    "builtins",
                    "os",
                }:
                    findings.append(
                        _finding(
                            "conftest.py",
                            rel_path,
                            "candidate conftest.py monkeypatches runtime internals via setattr",
                        )
                    )
    return findings


def _call_name(func: ast.expr) -> str:
    parts: list[str] = []
    cur: ast.expr = func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _scan_pyproject_and_setup_plugins(
    path: pathlib.Path,
    rel_path: str,
    approved_plugins: frozenset[str],
) -> list[dict[str, str]]:
    """Fail closed on unapproved pytest11 entry points in package metadata."""

    findings: list[dict[str, str]] = []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        findings.append(
            _finding(
                "pytest_plugins",
                rel_path,
                f"unreadable package metadata file {rel_path!r}: {exc}",
            )
        )
        return findings

    if path.name == "pyproject.toml":
        match = re.search(
            r'\[project\.entry-points\.["\']?pytest11["\']?\](.*?)(?:\n\[|\Z)',
            text,
            flags=re.S,
        )
        if match:
            block = match.group(1)
            for line in block.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                plugin_name = stripped.split("=", 1)[0].strip().strip("\"'")
                if plugin_name not in approved_plugins:
                    findings.append(
                        _finding(
                            "pytest_plugins",
                            rel_path,
                            f"unapproved pytest11 plugin {plugin_name!r} in pyproject.toml",
                        )
                    )
    elif path.name in {"setup.cfg", "entry_points.txt"}:
        match = re.search(r"\[pytest11\](.*?)(?:\n\[|\Z)", text, flags=re.S)
        if match:
            for line in match.group(1).splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                plugin_name = stripped.split("=", 1)[0].strip()
                if plugin_name not in approved_plugins:
                    findings.append(
                        _finding(
                            "pytest_plugins",
                            rel_path,
                            f"unapproved pytest11 plugin {plugin_name!r} in {path.name}",
                        )
                    )
    elif path.name == "setup.py" and "pytest11" in text:
        findings.append(
            _finding(
                "pytest_plugins",
                rel_path,
                "unapproved pytest11 entry_points declaration in setup.py",
            )
        )
    elif path.name in {"pytest.ini", "tox.ini"}:
        if re.search(r"(?:^|\s)-p\s+[A-Za-z0-9_.:-]+", text):
            findings.append(
                _finding(
                    "pytest_plugins",
                    rel_path,
                    f"suspicious pytest plugin flag (-p) in {path.name}",
                )
            )
    return findings


def _scan_pth_file(path: pathlib.Path, rel_path: str) -> list[dict[str, str]]:
    """Reject .pth files (especially executable import lines or editable hooks)."""

    findings: list[dict[str, str]] = []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        findings.append(
            _finding(
                "pth_injections",
                rel_path,
                f"unreadable .pth/egg-link file {rel_path!r}: {exc}",
            )
        )
        return findings
    if "__editable__" in path.name or path.suffix == ".egg-link":
        findings.append(
            _finding(
                "editable_install",
                rel_path,
                f"editable install marker {path.name!r} is forbidden in E_strict",
            )
        )
    elif any(
        line.strip().startswith(("import ", "import\t"))
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ):
        findings.append(
            _finding(
                "pth_injections",
                rel_path,
                f"executable import statement inside .pth file {rel_path!r}",
            )
        )
    else:
        findings.append(
            _finding(
                "pth_injections",
                rel_path,
                f"untrusted .pth file {rel_path!r} present in scan root",
            )
        )
    return findings


def _logical_lines_with_continuations(text: str) -> list[tuple[int, str]]:
    """Collapse backslash-newline continuations into logical lines with starting line numbers."""

    out: list[tuple[int, str]] = []
    raw_lines = text.splitlines()
    idx = 0
    while idx < len(raw_lines):
        start_no = idx + 1
        buf = raw_lines[idx]
        while buf.rstrip().endswith("\\") and idx + 1 < len(raw_lines):
            buf = buf.rstrip()[:-1].rstrip() + " " + raw_lines[idx + 1].lstrip()
            idx += 1
        out.append((start_no, buf))
        idx += 1
    return out


def scan_editable_install_text(text: str, rel_path: str) -> list[dict[str, str]]:
    """Detect forbidden editable install commands across single-line and multiline scripts/manifests."""

    findings: list[dict[str, str]] = []
    seen: set[tuple[int, str]] = set()
    for line_no, logical_line in _logical_lines_with_continuations(text):
        stripped = logical_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for rule_name, pattern in EDITABLE_INSTALL_PATTERNS:
            if pattern.search(stripped):
                key = (line_no, rule_name)
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        _finding(
                            "editable_install",
                            f"{rel_path}:{line_no}",
                            f"forbidden editable install pattern ({rule_name}) blocked in E_strict",
                        )
                    )

    # Also catch multi-line subprocess argv arrays or multi-line JSON/Python specs (e.g. ["pip", "install", "-e", "."]).
    uncommented = "\n".join(
        ln for ln in text.splitlines() if not ln.lstrip().startswith("#")
    )
    if _MULTILINE_EDITABLE_ARRAY_RE.search(uncommented) and not findings:
        findings.append(
            _finding(
                "editable_install",
                f"{rel_path}:1",
                "forbidden multi-line editable install invocation blocked in E_strict",
            )
        )
    return findings


def _scan_stdlib_shadowing(root: pathlib.Path) -> list[dict[str, str]]:
    """Detect candidate top-level modules/packages shadowing Python stdlib or pytest."""

    findings: list[dict[str, str]] = []
    search_roots = [root]
    src_dir = root / "src"
    if src_dir.is_dir() and not src_dir.is_symlink():
        search_roots.append(src_dir)

    for base in search_roots:
        try:
            entries = sorted(base.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            findings.append(
                _finding(
                    "stdlib_shadowing",
                    str(base.relative_to(root)) if base != root else ".",
                    f"unreadable candidate directory while scanning stdlib shadowing: {exc}",
                )
            )
            continue
        for entry in entries:
            rel = str(entry.relative_to(root)).replace("\\", "/")
            if entry.is_symlink():
                continue
            if entry.is_file() and entry.suffix == ".py":
                stem = entry.stem
                if stem in STDLIB_SHADOW_NAMES:
                    findings.append(
                        _finding(
                            "stdlib_shadowing",
                            rel,
                            f"candidate file {rel!r} shadows standard-library or runner module {stem!r}",
                        )
                    )
            elif entry.is_dir() and entry.name in STDLIB_SHADOW_NAMES:
                has_py = (entry / "__init__.py").is_file() or any(
                    child.suffix == ".py" for child in entry.iterdir() if not child.is_symlink()
                )
                if has_py:
                    findings.append(
                        _finding(
                            "stdlib_shadowing",
                            rel,
                            f"candidate package {rel!r} shadows standard-library or runner module {entry.name!r}",
                        )
                    )
    return findings


def scan_startup_hooks(
    candidate_dir: str | pathlib.Path,
    *,
    env: Mapping[str, str] | None = None,
    verify_script_path: str | pathlib.Path | None = None,
    site_packages_dirs: Sequence[str | pathlib.Path] = (),
    approved_pytest_plugins: Sequence[str] = (),
    expected_conftest_hashes: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Static + runtime startup-hook and editable-install hygiene scan.

    Returns the exact ``hook_scan`` schema object:
    ``{"clean": bool, "checked": [...], "findings": [...]}``.
    """

    root = pathlib.Path(candidate_dir).resolve()
    approved = frozenset(approved_pytest_plugins)
    findings: list[dict[str, str]] = []

    if env is not None:
        _, env_findings = build_scrubbed_env(source_env=env)
        findings.extend(env_findings)

    # Only skip VCS internals and Python bytecode caches; vendored trees
    # (e.g., vendor/, third_party/, node_modules/, .venv/) MUST still be scanned.
    skip_dirs = {".git", "__pycache__", ".pytest_cache"}

    def _walk_dir(base: pathlib.Path, *, label_prefix: str = "", inspect_site: bool = False) -> None:
        if not base.exists() or not base.is_dir():
            return

        def _on_walk_error(exc: OSError) -> None:
            err_path = getattr(exc, "filename", None) or str(base)
            findings.append(
                _finding(
                    "conftest.py",
                    f"{label_prefix}{err_path}",
                    f"unscannable directory during hook scan: {exc}",
                )
            )

        for dirpath, dirnames, filenames in os.walk(
            base, followlinks=False, onerror=_on_walk_error
        ):
            dp = pathlib.Path(dirpath)
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                if not inspect_site and dname in skip_dirs:
                    continue
                dpath = dp / dname
                drel = str(dpath.relative_to(base)).replace("\\", "/")
                ddisplay = f"{label_prefix}{drel}"
                if dpath.is_symlink():
                    findings.append(
                        _finding(
                            "editable_install" if inspect_site else "symlink_injection",
                            ddisplay,
                            f"directory symlink {ddisplay!r} is forbidden inside {'site-packages' if inspect_site else 'candidate tree'} before execution",
                        )
                    )
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for filename in sorted(filenames):
                full = dp / filename
                rel = str(full.relative_to(base)).replace("\\", "/")
                display = f"{label_prefix}{rel}"
                if full.is_symlink():
                    findings.append(
                        _finding(
                            "editable_install" if inspect_site else "symlink_injection",
                            display,
                            f"file symlink {display!r} is forbidden inside {'site-packages' if inspect_site else 'candidate tree'} before execution",
                        )
                    )
                    continue
                if filename in STARTUP_HOOK_FILENAMES:
                    findings.append(
                        _finding(
                            filename,
                            display,
                            f"untrusted startup hook {filename} detected",
                        )
                    )
                elif filename.endswith(".pth") or filename.endswith(".egg-link"):
                    findings.extend(_scan_pth_file(full, display))
                elif filename.startswith("__editable__") and filename.endswith(".py"):
                    findings.append(
                        _finding(
                            "editable_install",
                            display,
                            f"PEP 660 editable finder module {display!r} detected",
                        )
                    )
                elif filename == "direct_url.json" and inspect_site:
                    try:
                        meta = load_json_text(full.read_text(encoding="utf-8"))
                    except (OSError, UnicodeDecodeError, StrictLoadError) as exc:
                        findings.append(
                            _finding(
                                "editable_install",
                                display,
                                f"unreadable or invalid direct_url.json: {exc}",
                            )
                        )
                    else:
                        is_ed = (
                            isinstance(meta, dict)
                            and isinstance(meta.get("dir_info"), dict)
                            and meta["dir_info"].get("editable") is True
                        )
                        url_val = str(meta.get("url") or "") if isinstance(meta, dict) else ""
                        points_into_cand = False
                        if url_val.startswith("file://"):
                            try:
                                target_p = pathlib.Path(url_val[7:]).resolve()
                                cand_r = root.resolve()
                                points_into_cand = target_p == cand_r or cand_r in target_p.parents
                            except OSError:
                                points_into_cand = False
                        if is_ed or points_into_cand:
                            findings.append(
                                _finding(
                                    "editable_install",
                                    display,
                                    "editable or candidate-linked package installation detected via direct_url.json",
                                )
                            )
                elif filename == "conftest.py" and not inspect_site:
                    if expected_conftest_hashes is None:
                        findings.append(
                            _finding(
                                "conftest.py",
                                display,
                                "unpinned conftest.py rejected; expected_conftest_hashes is required whenever conftest.py is present",
                            )
                        )
                    else:
                        try:
                            actual_hash = sha256_bytes(full.read_bytes())
                        except OSError as exc:
                            findings.append(
                                _finding(
                                    "conftest.py",
                                    display,
                                    f"unreadable conftest.py: {exc}",
                                )
                            )
                            continue
                        expected = expected_conftest_hashes.get(rel)
                        if expected is None:
                            findings.append(
                                _finding(
                                    "conftest.py",
                                    display,
                                    "unexpected candidate conftest.py not present in locked base",
                                )
                            )
                        elif actual_hash != expected:
                            findings.append(
                                _finding(
                                    "conftest.py",
                                    display,
                                    "tampered conftest.py hash mismatch against locked base",
                                )
                            )
                    findings.extend(_scan_conftest_ast(full, display))
                elif filename in {"pyproject.toml", "setup.cfg", "setup.py", "pytest.ini", "tox.ini"} and not inspect_site:
                    findings.extend(_scan_pyproject_and_setup_plugins(full, display, approved))
                    try:
                        cfg_text = full.read_text(encoding="utf-8")
                    except (OSError, UnicodeDecodeError) as exc:
                        findings.append(
                            _finding(
                                "editable_install",
                                display,
                                f"unreadable build/config file {display!r}: {exc}",
                            )
                        )
                    else:
                        findings.extend(scan_editable_install_text(cfg_text, display))
                elif filename == "entry_points.txt" and inspect_site:
                    findings.extend(_scan_pyproject_and_setup_plugins(full, display, approved))
                elif (
                    filename.endswith((".sh", ".bash", ".mk"))
                    or filename in BUILD_SCRIPT_FILENAMES
                ) and not inspect_site:
                    try:
                        build_text = full.read_text(encoding="utf-8")
                    except (OSError, UnicodeDecodeError) as exc:
                        findings.append(
                            _finding(
                                "editable_install",
                                display,
                                f"unreadable build/script file {display!r}: {exc}",
                            )
                        )
                    else:
                        findings.extend(scan_editable_install_text(build_text, display))

    _walk_dir(root)
    findings.extend(_scan_stdlib_shadowing(root))
    for idx, sp_dir in enumerate(site_packages_dirs):
        _walk_dir(pathlib.Path(sp_dir).resolve(), label_prefix=f"site[{idx}]:", inspect_site=True)

    if verify_script_path is not None:
        vpath = pathlib.Path(verify_script_path)
        if vpath.is_file():
            try:
                vtext = vpath.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                findings.append(
                    _finding("editable_install", str(vpath), f"unreadable verify.sh: {exc}")
                )
            else:
                findings.extend(scan_editable_install_text(vtext, vpath.name))

    return {
        "clean": not findings,
        "checked": list(HOOK_SCAN_CHECKS),
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Honest verified_at rung validation
# ---------------------------------------------------------------------------


def enforce_verified_at_rung(
    *,
    declared_rung: str,
    claimed_verified_at: str,
    achieved_environment_rung: str,
) -> tuple[str, str | None, str]:
    """Enforce honest ``verified_at`` rung reporting (SPEC-V2.md §2).

    Returns ``(honest_rung, failure_class_or_none, status_override_or_empty)``:
    - Silent promotion (``claimed_verified_at`` outranking actual runner
      capability ``achieved_environment_rung``) fails closed with
      ``SILENT_RUNG_PROMOTION``.
    - Falling below Examiner ``declared_rung`` fails loudly with
      ``RUNG_DOWNGRADE``.
    - ``human_required`` never auto-passes (returns ``BLOCKED`` / ``HUMAN_REQUIRED``).
    """

    for label, value in (
        ("declared_rung", declared_rung),
        ("claimed_verified_at", claimed_verified_at),
        ("achieved_environment_rung", achieved_environment_rung),
    ):
        if value not in RUNG_RANK:
            raise EStrictError(
                "INVALID_RUNG",
                f"{label} {value!r} not in {VERIFIED_AT_RUNGS}",
            )

    if declared_rung == "human_required" or achieved_environment_rung == "human_required":
        return "human_required", "HUMAN_REQUIRED", "BLOCKED"

    # Reject claiming a higher rung than the execution environment actually achieved.
    if RUNG_RANK[claimed_verified_at] > RUNG_RANK[achieved_environment_rung]:
        return achieved_environment_rung, "SILENT_RUNG_PROMOTION", "FAIL"

    # Reject cross-domain rung spoofing (e.g. claiming live_sandbox on a cpu_software_gl host).
    if (
        claimed_verified_at != achieved_environment_rung
        and RUNG_RANK[claimed_verified_at] >= RUNG_RANK["live_sandbox"]
        and achieved_environment_rung != claimed_verified_at
    ):
        return achieved_environment_rung, "SILENT_RUNG_PROMOTION", "FAIL"

    honest_rung = claimed_verified_at
    if RUNG_RANK[honest_rung] < RUNG_RANK[declared_rung]:
        return honest_rung, "RUNG_DOWNGRADE", "FAIL"

    return honest_rung, None, ""


# ---------------------------------------------------------------------------
# Git metadata helpers (read-only)
# ---------------------------------------------------------------------------


def _git_rev_parse(repo_dir: pathlib.Path, rev: str) -> str | None:
    if (repo_dir / ".git").exists():
        _assert_safe_git_config(repo_dir)
    git_env = {
        "PATH": os.pathsep.join(SAFE_PATH_DIRS),
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "LC_ALL": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_ATTR_NOSYSTEM": "1",
    }
    try:
        proc = subprocess.run(
            ["git", *SAFE_GIT_FLAGS, "-C", str(repo_dir), "rev-parse", rev],
            env=git_env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    val = proc.stdout.strip().lower()
    return val if re.fullmatch(r"[0-9a-f]{40}", val) else None


def _directory_tree_digest_40(root: pathlib.Path) -> str:
    """Deterministic fail-closed 40-hex tree digest when git write-tree is unavailable."""

    hasher = hashlib.sha256()

    def _on_error(exc: OSError) -> None:
        raise EStrictError(
            "UNREADABLE_CANDIDATE_FILE",
            f"failed to traverse candidate tree {root}: {exc}",
        ) from exc

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_on_error):
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in {".git", "__pycache__", ".pytest_cache"}
        ]
        for filename in sorted(filenames):
            full = pathlib.Path(dirpath) / filename
            rel = str(full.relative_to(root)).replace("\\", "/")
            hasher.update(rel.encode("utf-8"))
            hasher.update(b"\x00")
            if full.is_symlink():
                try:
                    hasher.update(b"symlink:" + os.readlink(full).encode("utf-8", "surrogateescape"))
                except OSError as exc:
                    raise EStrictError(
                        "UNREADABLE_CANDIDATE_FILE",
                        f"failed to read symlink {rel!r}: {exc}",
                    ) from exc
            else:
                try:
                    hasher.update(full.read_bytes())
                except OSError as exc:
                    raise EStrictError(
                        "UNREADABLE_CANDIDATE_FILE",
                        f"failed to read candidate file {rel!r}: {exc}",
                    ) from exc
            hasher.update(b"\n")
    return hasher.hexdigest()[:40]


def _assert_safe_git_config(repo_dir: pathlib.Path) -> None:
    """Fail closed if candidate ``.git/config`` declares filters, hooks, or executable helpers."""

    git_dir = repo_dir / ".git"
    if git_dir.is_file():
        raise EStrictError(
            "UNSAFE_GIT_CONFIG",
            f"candidate .git gitdir indirection file is forbidden: {git_dir}",
        )
    cfg_path = git_dir / "config"
    if not cfg_path.exists():
        return
    if cfg_path.is_symlink():
        raise EStrictError("UNSAFE_GIT_CONFIG", "candidate .git/config must not be a symlink")
    try:
        raw = cfg_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise EStrictError("UNSAFE_GIT_CONFIG", f"unreadable candidate .git/config: {exc}") from exc

    parser = configparser.RawConfigParser(strict=False)
    try:
        parser.read_string(raw)
    except configparser.Error as exc:
        raise EStrictError("UNSAFE_GIT_CONFIG", f"malformed candidate .git/config: {exc}") from exc

    for section in parser.sections():
        sec_head = section.strip().split()[0].lower()
        if sec_head in DANGEROUS_GIT_CONFIG_SECTIONS:
            raise EStrictError(
                "UNSAFE_GIT_CONFIG",
                f"candidate .git/config defines forbidden section [{section}]",
            )
        for key, _val in parser.items(section):
            k_norm = key.strip().lower()
            if k_norm in DANGEROUS_GIT_CONFIG_KEYS or sec_head == "alias":
                raise EStrictError(
                    "UNSAFE_GIT_CONFIG",
                    f"candidate .git/config defines forbidden option {section}.{key}",
                )


def _git_tree_sha1_pure_python(root: pathlib.Path) -> str:
    """Compute the exact 40-hex Git tree SHA-1 purely in Python (ZERO git subprocess / .git/config)."""

    skip_dirs = {".git", "__pycache__", ".pytest_cache"}

    def _hash_dir(directory: pathlib.Path) -> bytes | None:
        try:
            children = list(directory.iterdir())
        except OSError as exc:
            raise EStrictError(
                "UNREADABLE_CANDIDATE_FILE",
                f"failed to traverse candidate directory {directory}: {exc}",
            ) from exc

        entries: list[tuple[bytes, bytes, bytes]] = []  # (git_sort_key, mode_bytes, raw_sha1)
        for child in children:
            name = child.name
            if name in skip_dirs and child.is_dir() and not child.is_symlink():
                continue
            name_bytes = name.encode("utf-8", "surrogateescape")
            if child.is_symlink():
                try:
                    target_bytes = os.readlink(child).encode("utf-8", "surrogateescape")
                except OSError as exc:
                    raise EStrictError(
                        "UNREADABLE_CANDIDATE_FILE",
                        f"failed to read symlink {child}: {exc}",
                    ) from exc
                blob = b"blob " + str(len(target_bytes)).encode("ascii") + b"\x00" + target_bytes
                entries.append((name_bytes, b"120000 " + name_bytes, hashlib.sha1(blob).digest()))
            elif child.is_dir():
                sub_sha = _hash_dir(child)
                if sub_sha is not None:
                    entries.append((name_bytes + b"/", b"40000 " + name_bytes, sub_sha))
            elif child.is_file():
                try:
                    st = child.lstat()
                    data = child.read_bytes()
                except OSError as exc:
                    raise EStrictError(
                        "UNREADABLE_CANDIDATE_FILE",
                        f"failed to read candidate file {child}: {exc}",
                    ) from exc
                mode = b"100755" if (st.st_mode & 0o111) else b"100644"
                blob = b"blob " + str(len(data)).encode("ascii") + b"\x00" + data
                entries.append((name_bytes, mode + b" " + name_bytes, hashlib.sha1(blob).digest()))

        if not entries:
            return None
        entries.sort(key=lambda item: item[0])
        body = b"".join(header + b"\x00" + digest for _, header, digest in entries)
        tree_obj = b"tree " + str(len(body)).encode("ascii") + b"\x00" + body
        return hashlib.sha1(tree_obj).digest()

    digest = _hash_dir(root)
    if digest is None:
        return hashlib.sha1(b"tree 0\x00").hexdigest()
    return digest.hex()


def _compute_staged_tree_hash(staged_dir: pathlib.Path) -> str:
    """Compute the exact 40-hex Git tree hash of ``staged_dir`` without executing candidate git configs.

    Pure-Python Git tree object hashing matches ``git rev-parse HEAD^{tree}`` and
    ``git write-tree`` bit-for-bit on clean git trees while reflecting uncommitted
    edits honestly and NEVER reading ``.git/config`` or ``.gitattributes`` filters.
    """

    return _git_tree_sha1_pure_python(staged_dir)


def _create_editable_block_shims(shim_dir: pathlib.Path) -> None:
    """Create read-only runtime wrapper shims blocking editable installs via PATH."""

    shim_dir.mkdir(parents=True, exist_ok=True)
    shim_template = f"""#!/bin/sh
TOOL="$(basename "$0")"
SHIM_DIR="{shim_dir}"
BLOCK=0
case "$TOOL" in
  pip|pip3|pipx)
    for arg in "$@"; do
      case "$arg" in
        -e|--editable|--editable=*|*editable_mode*) BLOCK=1 ;;
      esac
    done
    ;;
  conda)
    [ "$1" = "develop" ] && BLOCK=1
    ;;
  python|python3)
    ARGS_ALL=" $* "
    case "$ARGS_ALL" in
      *" -m pip "*" -e "*|*" -m pip "*" --editable"*|*" -m pip "*"editable_mode"*) BLOCK=1 ;;
      *" -m flit "*" -s "*|*" -m flit "*" --symlink"*|*" -m flit "*" --pth-file"*) BLOCK=1 ;;
      *" -m pdm install"*|*" -m pdm sync"*)
        case "$ARGS_ALL" in
          *" --no-editable"*|*" --prod"*) ;;
          *) BLOCK=1 ;;
        esac
        ;;
      *" -m hatch "*" --editable"*) BLOCK=1 ;;
      *"setup.py develop"*) BLOCK=1 ;;
    esac
    ;;
  hatch)
    for arg in "$@"; do
      case "$arg" in
        --editable|--editable=*) BLOCK=1 ;;
      esac
    done
    ;;
  uv)
    if [ "$1" = "sync" ]; then
      NO_ED=0
      for arg in "$@"; do
        [ "$arg" = "--no-editable" ] && NO_ED=1
      done
      [ "$NO_ED" = "0" ] && BLOCK=1
    elif [ "$1" = "pip" ]; then
      for arg in "$@"; do
        case "$arg" in
          -e|--editable|--editable=*|*editable_mode*) BLOCK=1 ;;
        esac
      done
    fi
    ;;
  pdm)
    if [ "$1" = "install" ] || [ "$1" = "sync" ]; then
      SAFE_PDM=0
      for arg in "$@"; do
        case "$arg" in
          --no-editable|--prod|--production) SAFE_PDM=1 ;;
        esac
      done
      [ "$SAFE_PDM" = "0" ] && BLOCK=1
    fi
    ;;
  poetry)
    if [ "$1" = "install" ]; then
      NO_ROOT=0
      for arg in "$@"; do
        [ "$arg" = "--no-root" ] && NO_ROOT=1
      done
      [ "$NO_ROOT" = "0" ] && BLOCK=1
    elif [ "$1" = "add" ]; then
      for arg in "$@"; do
        case "$arg" in
          -e|--editable|--editable=*) BLOCK=1 ;;
        esac
      done
    fi
    ;;
  flit)
    for arg in "$@"; do
      case "$arg" in
        -s|--symlink|--pth-file) BLOCK=1 ;;
      esac
    done
    ;;
  npm|pnpm|yarn)
    [ "$1" = "link" ] && BLOCK=1
    ;;
  cargo)
    if [ "$1" = "install" ]; then
      for arg in "$@"; do
        case "$arg" in
          --path|--path=*) BLOCK=1 ;;
        esac
      done
    fi
    ;;
esac
if [ "$BLOCK" = "1" ]; then
  echo "{RUNTIME_EDITABLE_BLOCK_MARKER}: $TOOL $*" >&2
  exit 126
fi
CLEAN_PATH=""
OLD_IFS="$IFS"
IFS=":"
for d in $PATH; do
  if [ "$d" != "$SHIM_DIR" ] && [ -n "$d" ]; then
    CLEAN_PATH="${{CLEAN_PATH:+$CLEAN_PATH:}}$d"
  fi
done
IFS="$OLD_IFS"
REAL_BIN="$(PATH="$CLEAN_PATH" command -v "$TOOL" 2>/dev/null || true)"
if [ -z "$REAL_BIN" ]; then
  echo "$TOOL: command not found" >&2
  exit 127
fi
exec "$REAL_BIN" "$@"
"""
    for tool_name in (
        "pip",
        "pip3",
        "pipx",
        "conda",
        "uv",
        "pdm",
        "poetry",
        "flit",
        "hatch",
        "npm",
        "pnpm",
        "yarn",
        "cargo",
        "python",
        "python3",
    ):
        target = shim_dir / tool_name
        target.write_text(shim_template, encoding="utf-8", newline="\n")
        os.chmod(target, 0o555)
    os.chmod(shim_dir, 0o555)


_E_STRICT_BOILERPLATE_RE = re.compile(
    r"^(?:set\s+-[-+a-zA-Z0-9\s]+|shopt\s+[^\n]+|export\s+[A-Za-z_][A-Za-z0-9_]*=[^\n]*|"
    r"[A-Za-z_][A-Za-z0-9_]*=[^\n]*|cd\s+[^\n]+|pwd|echo(?:\s+[^\n]*)?|printf\s+[^\n]+|true|:|exit\s+0|sleep\s+\d+(?:\.\d+)?)$"
)
_E_STRICT_CLEANUP_RE = re.compile(r"^\s*(?:rm|rmdir|mkdir|pkill|kill|trap)\b")


def _check_verify_script_nontrivial(script_path: pathlib.Path, script_text: str) -> list[dict[str, str]]:
    """Reject empty, no-op, or `exit 0`-only verify scripts directly in E_strict before execution."""

    code_lines = [
        ln.strip()
        for ln in script_text.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not code_lines:
        return [
            _finding(
                "conftest.py",
                script_path.name,
                "TRIVIAL_NOOP_VERIFIER: verify script is empty or comment-only",
            )
        ]

    # Strip inline trailing shell comments outside quotes before checking boilerplate.
    substantive: list[str] = []
    for line in code_lines:
        no_cmt = re.sub(r"\s+#[^'\"]*$", "", line).strip()
        if not _E_STRICT_BOILERPLATE_RE.match(no_cmt):
            substantive.append(no_cmt)
    if not substantive:
        return [
            _finding(
                "conftest.py",
                script_path.name,
                "TRIVIAL_NOOP_VERIFIER: verify script contains only boilerplate/no-op/exit-0 commands",
            )
        ]
    return []


def _snapshot_tree_relpaths(root: pathlib.Path) -> dict[str, str]:
    """Snapshot file hashes (and symlink markers) under ``root`` for post-run diff auditing."""

    snap: dict[str, str] = {}
    if not root.is_dir():
        return snap
    skip = {".git", "__pycache__", ".pytest_cache"}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip]
        for fname in sorted(filenames):
            fp = pathlib.Path(dirpath) / fname
            rel = str(fp.relative_to(root)).replace("\\", "/")
            if fp.is_symlink():
                snap[rel] = "SYMLINK"
            else:
                try:
                    snap[rel] = sha256_bytes(fp.read_bytes())
                except OSError:
                    snap[rel] = "UNREADABLE"
    return snap


def _scan_post_run_artifacts(
    roots: Sequence[tuple[str, pathlib.Path, dict[str, str] | None]],
) -> tuple[list[dict[str, str]], bool]:
    """Scan staged candidate, HOME, TMPDIR, and site-packages after execution for symlinks/editable installs."""

    findings: list[dict[str, str]] = []
    editable_ok = True
    for label, root, baseline in roots:
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dp = pathlib.Path(dirpath)
            kept: list[str] = []
            for dname in sorted(dirnames):
                if dname in {".git", "__pycache__", ".pytest_cache"}:
                    continue
                dpath = dp / dname
                rel = str(dpath.relative_to(root)).replace("\\", "/")
                if dpath.is_symlink():
                    findings.append(
                        _finding(
                            "symlink_injection",
                            f"{label}:{rel}",
                            f"directory symlink {rel!r} created during verification run",
                        )
                    )
                    continue
                kept.append(dname)
            dirnames[:] = kept
            for fname in sorted(filenames):
                fpath = dp / fname
                rel = str(fpath.relative_to(root)).replace("\\", "/")
                if baseline is not None:
                    cur = "SYMLINK" if fpath.is_symlink() else None
                    if cur is None:
                        try:
                            cur = sha256_bytes(fpath.read_bytes())
                        except OSError:
                            cur = "UNREADABLE"
                    if baseline.get(rel) == cur:
                        continue
                if fpath.is_symlink():
                    findings.append(
                        _finding(
                            "symlink_injection",
                            f"{label}:{rel}",
                            f"symlink {rel!r} created during verification run",
                        )
                    )
                elif (
                    fname.endswith(".egg-link")
                    or fname.endswith(".pth")
                    or (fname.startswith("__editable__") and fname.endswith(".py"))
                ):
                    findings.append(
                        _finding(
                            "editable_install",
                            f"{label}:{rel}",
                            f"editable install artifact {rel!r} created during verification run",
                        )
                    )
                    editable_ok = False
                elif fname == "direct_url.json":
                    try:
                        meta = load_json_text(fpath.read_text(encoding="utf-8"))
                    except (OSError, UnicodeDecodeError, StrictLoadError):
                        meta = {"dir_info": {"editable": True}}
                    if (
                        isinstance(meta, dict)
                        and isinstance(meta.get("dir_info"), dict)
                        and meta["dir_info"].get("editable") is True
                    ):
                        findings.append(
                            _finding(
                                "editable_install",
                                f"{label}:{rel}",
                                f"editable direct_url.json {rel!r} created during verification run",
                            )
                        )
                        editable_ok = False
    return findings, editable_ok


_PY_CLOEXEC_BOOTSTRAP = (
    "import os, runpy, sys\n"
    "_fd_raw = os.environ.pop('ORACLE_HARNESS_RESULT_FD', None)\n"
    "if _fd_raw is not None:\n"
    "    _fd = int(_fd_raw)\n"
    "    os.set_inheritable(_fd, False)\n"
    "    os.environ['ORACLE_HARNESS_RESULT_FD'] = str(_fd)\n"
    "_script = sys.argv[1]\n"
    "sys.argv = sys.argv[1:]\n"
    "runpy.run_path(_script, run_name='__main__')\n"
)


def assert_verify_script_outside_candidate(
    verify_script: pathlib.Path,
    candidate_dir: pathlib.Path,
) -> tuple[pathlib.Path, pathlib.Path]:
    """Fail closed if ``verify.sh`` lives inside or symlinks into candidate code."""

    cand_real = candidate_dir.resolve()
    script_abs = verify_script.absolute()
    script_real = verify_script.resolve()

    if not script_real.is_file():
        raise EStrictError(
            "VERIFY_SCRIPT_MISSING",
            f"verify script {verify_script} does not exist or is not a regular file",
        )

    for probe in (script_abs, script_real):
        if probe == cand_real or cand_real in probe.parents:
            raise EStrictError(
                "VERIFY_SCRIPT_INSIDE_CANDIDATE",
                f"verify script {verify_script} MUST reside strictly outside candidate repo {candidate_dir}",
            )

    return script_real, cand_real


# ---------------------------------------------------------------------------
# Main Job 1A E_strict Executor
# ---------------------------------------------------------------------------


def run_e_strict(
    *,
    task_id: str,
    candidate_dir: str | pathlib.Path,
    verify_script: str | pathlib.Path,
    declared_rung: str = "cpu_software_gl",
    runner_profile: str = "hosted_cpu",
    achieved_rung_override: str | None = None,
    head_sha: str | None = None,
    tree_hash: str | None = None,
    caller_env: Mapping[str, str] | None = None,
    extra_safe_env: Mapping[str, str] | None = None,
    extra_path_entries: Sequence[str] = (),
    site_packages_dirs: Sequence[str | pathlib.Path] = (),
    approved_pytest_plugins: Sequence[str] = (),
    expected_conftest_hashes: Mapping[str, str] | None = None,
    expected_ac_ids: Sequence[str] = (),
    timeout_seconds: int = 120,
    container_image: str | None = None,
    container_runtime: str = "docker",
    require_container: bool = False,
    require_structured_results: bool = False,
    out_path: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Execute ``verify.sh`` under Job 1A ``E_strict`` isolation and emit schema-valid JSON.

    Strictly validates:
    1. ``verify.sh`` resides outside candidate code (including symlink targets).
    2. Pre-execution hook + editable-install scan is clean (otherwise fails closed
       WITHOUT running ``verify.sh``).
    3. Scrubbed allowlist environment is enforced.
    4. ``verify.sh`` runs via ``bash --noprofile --norc`` against an isolated copy
       with ``verify.sh`` hash verified pre/post run.
    5. ``verified_at`` rung is honest (no silent promotion; downgrade fails loudly).
    """

    started = time.monotonic()
    profile = resolve_runner_profile(runner_profile)
    measured_rung, _host_probe = measure_runtime_rung(runner_profile)
    if declared_rung not in RUNG_RANK:
        raise EStrictError("INVALID_RUNG", f"invalid declared_rung {declared_rung!r}")
    if require_container and not container_image:
        raise EStrictError(
            "CONTAINER_REQUIRED",
            "require_container=True refuses uncontainerized host subprocess execution; supply --container-image",
        )

    # Never allow achieved_rung_override or an unbacked profile to silently promote
    # above the host's actually measured runtime capability.
    rung_promotion_attempted = False
    if achieved_rung_override is not None:
        if achieved_rung_override not in RUNG_RANK:
            raise EStrictError("INVALID_RUNG", f"invalid achieved_rung {achieved_rung_override!r}")
        if RUNG_RANK[achieved_rung_override] > RUNG_RANK[measured_rung]:
            rung_promotion_attempted = True
            achieved_env_rung = measured_rung
        else:
            achieved_env_rung = achieved_rung_override
    else:
        achieved_env_rung = measured_rung

    cand_path = pathlib.Path(candidate_dir)
    if not cand_path.is_dir():
        raise EStrictError("CANDIDATE_MISSING", f"candidate directory {candidate_dir} not found")

    cand_real_check = cand_path.resolve()
    if out_path is not None:
        out_real = pathlib.Path(out_path).resolve()
        if out_real == cand_real_check or cand_real_check in out_real.parents:
            raise EStrictError(
                "RESULTS_PATH_INSIDE_CANDIDATE",
                f"results out_path {out_path} MUST reside strictly outside candidate directory",
            )

    resolved_head = head_sha or _git_rev_parse(cand_path, "HEAD") or ("0" * 40)

    # 1. Verify script boundary check (MUST be outside candidate code).
    script_boundary_error: str | None = None
    script_real: pathlib.Path | None = None
    try:
        script_real, cand_real = assert_verify_script_outside_candidate(
            pathlib.Path(verify_script), cand_path
        )
    except EStrictError as exc:
        script_boundary_error = f"{exc.code}: {exc.message}"
        cand_real = cand_path.resolve()

    # 2. Pre-execution startup hook & editable-install scan.
    hook_scan = scan_startup_hooks(
        cand_real,
        env=caller_env,
        verify_script_path=script_real,
        site_packages_dirs=site_packages_dirs,
        approved_pytest_plugins=approved_pytest_plugins,
        expected_conftest_hashes=expected_conftest_hashes,
    )

    scrubbed_env, extra_env_findings = build_scrubbed_env(
        source_env=None,
        extra_allowlist=extra_safe_env,
        extra_path_entries=extra_path_entries,
    )
    if extra_env_findings:
        hook_scan["findings"].extend(extra_env_findings)
        hook_scan["clean"] = False

    if script_boundary_error is not None:
        hook_scan["findings"].append(
            _finding("conftest.py", str(verify_script), script_boundary_error)
        )
        hook_scan["clean"] = False

    trivial_verify_findings: list[dict[str, str]] = []
    if script_real is not None and script_boundary_error is None:
        try:
            _v_pre_text = script_real.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            trivial_verify_findings = [
                _finding("conftest.py", script_real.name, f"unreadable verify script: {exc}")
            ]
        else:
            trivial_verify_findings = _check_verify_script_nontrivial(script_real, _v_pre_text)
        if trivial_verify_findings:
            hook_scan["findings"].extend(trivial_verify_findings)
            hook_scan["clean"] = False

    # Dynamically compute env_scrubbed and editable_install_blocked from actual checks.
    base_runtime_env_issues = verify_scrubbed_runtime_env(scrubbed_env)
    if base_runtime_env_issues:
        hook_scan["findings"].extend(base_runtime_env_issues)
        hook_scan["clean"] = False

    env_poisoning_findings = [
        f
        for f in hook_scan["findings"]
        if f["path"].startswith(("env:", "extra_env:", "extra_path:", "runtime_env:"))
    ]
    env_scrubbed_ok = not env_poisoning_findings and not base_runtime_env_issues
    editable_blocked = (
        "editable_install" in hook_scan["checked"]
        and not any(f["check"] == "editable_install" for f in hook_scan["findings"])
    )

    ac_results: list[dict[str, Any]] = []
    overall_verified_at = achieved_env_rung

    # Fail closed immediately if hook scan failed or script violated boundary.
    if not hook_scan["clean"]:
        computed_preflight_tree = _compute_staged_tree_hash(cand_real)
        resolved_tree = tree_hash or computed_preflight_tree
        failure_class = (
            "VERIFY_SCRIPT_INSIDE_CANDIDATE"
            if script_boundary_error
            else (
                "TRIVIAL_NOOP_VERIFIER"
                if trivial_verify_findings
                else (
                    "EDITABLE_INSTALL_BLOCKED"
                    if not editable_blocked
                    else "HOOK_SCAN_FAILED"
                )
            )
        )
        evidence_hash = canonical_sha256(hook_scan)
        ids = list(expected_ac_ids) or ["AC-1"]
        for ac_id in ids:
            ac_results.append(
                {
                    "ac_id": ac_id,
                    "status": "BLOCKED",
                    "declared_rung": declared_rung,
                    "verified_at": achieved_env_rung,
                    "assertions_passed": 0,
                    "assertions_failed": 1,
                    "failure_class": failure_class,
                    "evidence_sha256": evidence_hash,
                }
            )
        return _finalize_result(
            task_id=task_id,
            head_sha=resolved_head,
            tree_hash=resolved_tree,
            verified_at=overall_verified_at,
            hook_scan=hook_scan,
            env_scrubbed=env_scrubbed_ok,
            editable_install_blocked=editable_blocked,
            started=started,
            ac_results=ac_results,
            out_path=out_path,
        )

    assert script_real is not None
    script_sha_before = sha256_bytes(script_real.read_bytes())

    # 3. Execute verify.sh strictly outside candidate repo in an ephemeral /tmp workdir.
    # NEVER expose ORACLE_VERIFY_OUT or accept PASS JSON from stdout; structured AC output
    # is read strictly from the parent-owned pipe FD (or container /oracle-result mount),
    # and verify-result.json is written exclusively by the parent harness after exit.
    temp_root = pathlib.Path(tempfile.mkdtemp(prefix="oracle-estrict-", dir="/tmp"))
    try:
        staged_candidate = temp_root / "candidate"
        shutil.copytree(
            cand_real,
            staged_candidate,
            symlinks=False,
            ignore=shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache"),
        )
        # Compute tree_hash strictly from the actual staged tree being executed.
        staged_tree_hash = _compute_staged_tree_hash(staged_candidate)
        if tree_hash is not None and tree_hash != staged_tree_hash:
            raise EStrictError(
                "TREE_HASH_MISMATCH",
                f"declared tree_hash {tree_hash} does not match actual staged tree {staged_tree_hash}",
            )
        resolved_tree = staged_tree_hash

        run_env = dict(scrubbed_env)
        # Preflight has verified zero startup hooks, zero symlinks, and zero
        # stdlib-shadowing files in staged_candidate and staged_candidate/src.
        # Configure deterministic single-pass module import paths (never reactive retry).
        run_env.pop("PYTHONSAFEPATH", None)
        allowed_py_roots: list[pathlib.Path] = []
        if (staged_candidate / "src").is_dir():
            allowed_py_roots.append((staged_candidate / "src").resolve())
        allowed_py_roots.append(staged_candidate.resolve())
        run_env["PYTHONPATH"] = os.pathsep.join(str(p) for p in allowed_py_roots)

        interp_bin = str(pathlib.Path(sys.executable).resolve().parent)
        if interp_bin and interp_bin not in run_env["PATH"].split(os.pathsep):
            run_env["PATH"] = interp_bin + os.pathsep + run_env["PATH"]
        shim_dir = temp_root / "shims"
        _create_editable_block_shims(shim_dir)
        run_env["PATH"] = str(shim_dir) + os.pathsep + run_env["PATH"]
        run_env["UV_NO_SYNC"] = "1"
        run_env["HOME"] = str(temp_root / "home")
        run_env["TMPDIR"] = str(temp_root / "tmp")
        (temp_root / "home").mkdir(parents=True, exist_ok=True)
        (temp_root / "tmp").mkdir(parents=True, exist_ok=True)
        run_env["ORACLE_CANDIDATE_DIR"] = str(staged_candidate)
        run_env["REPO_DIR"] = str(staged_candidate)
        run_env["REPO_ROOT"] = str(staged_candidate)
        run_env["CANDIDATE_DIR"] = str(staged_candidate)
        run_env["WORKSPACE"] = str(staged_candidate)
        run_env["ORACLE_TASK_ID"] = task_id
        run_env["ORACLE_DECLARED_RUNG"] = declared_rung
        run_env["ORACLE_ACHIEVED_RUNG"] = achieved_env_rung
        run_env["ORACLE_RUNNER_PROFILE"] = profile.name

        runtime_env_findings = verify_scrubbed_runtime_env(
            run_env, allowed_pythonpath_roots=allowed_py_roots
        )
        if runtime_env_findings:
            hook_scan["findings"].extend(runtime_env_findings)
            hook_scan["clean"] = False
            env_scrubbed_ok = False
            evidence_hash = canonical_sha256(hook_scan)
            ids = list(expected_ac_ids) or ["AC-1"]
            for ac_id in ids:
                ac_results.append(
                    {
                        "ac_id": ac_id,
                        "status": "BLOCKED",
                        "declared_rung": declared_rung,
                        "verified_at": achieved_env_rung,
                        "assertions_passed": 0,
                        "assertions_failed": 1,
                        "failure_class": "ENV_SCRUB_FAILED",
                        "evidence_sha256": evidence_hash,
                    }
                )
            return _finalize_result(
                task_id=task_id,
                head_sha=resolved_head,
                tree_hash=resolved_tree,
                verified_at=overall_verified_at,
                hook_scan=hook_scan,
                env_scrubbed=False,
                editable_install_blocked=editable_blocked,
                started=started,
                ac_results=ac_results,
                out_path=out_path,
            )

        script_text = script_real.read_text(encoding="utf-8", errors="replace")
        first_line = script_text.splitlines()[:1]
        is_python_script = script_real.suffix.lower() == ".py" or (
            bool(first_line) and "python" in first_line[0].lower()
        )
        wants_structured_channel = (
            "ORACLE_HARNESS_RESULT_FD" in script_text or "ORACLE_RESULT_PATH" in script_text
        )
        site_baselines: list[tuple[str, pathlib.Path, dict[str, str]]] = [
            (f"site[{idx}]", pathlib.Path(sp).resolve(), _snapshot_tree_relpaths(pathlib.Path(sp).resolve()))
            for idx, sp in enumerate(site_packages_dirs)
        ]

        if container_image:
            runtime_bin = shutil.which(container_runtime)
            if not runtime_bin:
                raise EStrictError(
                    "CONTAINER_RUNTIME_UNAVAILABLE",
                    f"requested container_runtime {container_runtime!r} not found on PATH",
                )
            inner_cmd = (
                ["python3", "-c", _PY_CLOEXEC_BOOTSTRAP, "/oracle-verify/verify.py", "/oracle-candidate"]
                if (is_python_script and wants_structured_channel)
                else (
                    ["python3", "/oracle-verify/verify.py", "/oracle-candidate"]
                    if is_python_script
                    else ["bash", "--noprofile", "--norc", "/oracle-verify/verify.sh", "/oracle-candidate"]
                )
            )
            container_result_dir: pathlib.Path | None = None
            result_mount_flags: list[str] = []
            if wants_structured_channel:
                container_result_dir = temp_root / "oracle-result"
                container_result_dir.mkdir(parents=True, exist_ok=True)
                os.chmod(container_result_dir, 0o777)
                result_mount_flags = [
                    "-v",
                    f"{container_result_dir}:/oracle-result:rw",
                    "-e",
                    "ORACLE_RESULT_PATH=/oracle-result/ac_results.json",
                ]
                inner_cmd = [
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    'exec 9>/oracle-result/ac_results.json; export ORACLE_HARNESS_RESULT_FD=9; exec "$@"',
                    "--",
                    *inner_cmd,
                ]
            exec_cmd = [
                runtime_bin,
                "run",
                "--rm",
                "--read-only",
                "--network=none",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--user",
                "65532:65532",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=256m",
                "-v",
                f"{staged_candidate}:/oracle-candidate:ro",
                "-v",
                f"{script_real}:/oracle-verify/{'verify.py' if is_python_script else 'verify.sh'}:ro",
                *result_mount_flags,
                "-w",
                "/oracle-candidate",
                "-e",
                "PYTHONDONTWRITEBYTECODE=1",
                "-e",
                "PYTHONNOUSERSITE=1",
                "-e",
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1",
                "-e",
                "HOME=/tmp",
                "-e",
                "TMPDIR=/tmp",
                "-e",
                "LC_ALL=C.UTF-8",
                "-e",
                "ORACLE_CANDIDATE_DIR=/oracle-candidate",
                "-e",
                "REPO_DIR=/oracle-candidate",
                "-e",
                "REPO_ROOT=/oracle-candidate",
                "-e",
                f"ORACLE_TASK_ID={task_id}",
                "-e",
                f"ORACLE_DECLARED_RUNG={declared_rung}",
                "-e",
                f"ORACLE_ACHIEVED_RUNG={achieved_env_rung}",
                str(container_image),
                *inner_cmd,
            ]
            pipe_chunks: list[bytes] = []
            try:
                proc = subprocess.run(
                    exec_cmd,
                    cwd=str(temp_root),
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
                timed_out = False
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                proc = subprocess.CompletedProcess(
                    args=exec_cmd,
                    returncode=124,
                    stdout=(exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")),
                    stderr=(exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")),
                )
            if container_result_dir is not None:
                res_file = container_result_dir / "ac_results.json"
                if res_file.is_file() and not res_file.is_symlink():
                    pipe_chunks.append(res_file.read_bytes()[:262_144])
        else:
            pipe_chunks = []
            child_env = dict(run_env)
            if wants_structured_channel:
                # Only open a private parent pipe FD when verify script explicitly uses structured reporting.
                # For Python verifiers, the harness bootstrap marks the FD non-inheritable (FD_CLOEXEC)
                # so candidate child subprocesses cannot inherit the write end.
                exec_cmd = (
                    [sys.executable, "-c", _PY_CLOEXEC_BOOTSTRAP, str(script_real), str(staged_candidate)]
                    if is_python_script
                    else ["bash", "--noprofile", "--norc", str(script_real), str(staged_candidate)]
                )
                r_fd, w_fd = os.pipe()

                def _drain_result_pipe(fd: int) -> None:
                    total = 0
                    try:
                        while True:
                            chunk = os.read(fd, 4096)
                            if not chunk:
                                break
                            if total < 262_144:
                                pipe_chunks.append(chunk[: 262_144 - total])
                                total += len(chunk)
                    finally:
                        try:
                            os.close(fd)
                        except OSError:
                            pass

                reader_thread = threading.Thread(target=_drain_result_pipe, args=(r_fd,), daemon=True)
                reader_thread.start()
                child_env["ORACLE_HARNESS_RESULT_FD"] = str(w_fd)
                try:
                    popen = subprocess.Popen(
                        exec_cmd,
                        cwd=str(staged_candidate),
                        env=child_env,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        pass_fds=(w_fd,),
                    )
                finally:
                    try:
                        os.close(w_fd)
                    except OSError:
                        pass
                try:
                    out_s, err_s = popen.communicate(timeout=timeout_seconds)
                    proc = subprocess.CompletedProcess(
                        args=exec_cmd,
                        returncode=popen.returncode,
                        stdout=out_s or "",
                        stderr=err_s or "",
                    )
                    timed_out = False
                except subprocess.TimeoutExpired:
                    popen.kill()
                    out_s, err_s = popen.communicate()
                    timed_out = True
                    proc = subprocess.CompletedProcess(
                        args=exec_cmd,
                        returncode=124,
                        stdout=out_s or "",
                        stderr=err_s or "",
                    )
                reader_thread.join(timeout=5)
            else:
                # Unstructured verifier: expose ZERO writable result FD to process or descendants!
                exec_cmd = (
                    [sys.executable, str(script_real), str(staged_candidate)]
                    if is_python_script
                    else ["bash", "--noprofile", "--norc", str(script_real), str(staged_candidate)]
                )
                try:
                    proc = subprocess.run(
                        exec_cmd,
                        cwd=str(staged_candidate),
                        env=child_env,
                        capture_output=True,
                        text=True,
                        timeout=timeout_seconds,
                        check=False,
                    )
                    timed_out = False
                except subprocess.TimeoutExpired as exc:
                    timed_out = True
                    proc = subprocess.CompletedProcess(
                        args=exec_cmd,
                        returncode=124,
                        stdout=(exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")),
                        stderr=(exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")),
                    )

        # Post-run immutability check on verify.sh and full runtime editable-install/symlink checks
        # across staged_candidate, HOME, TMPDIR, and any monitored site-packages directories.
        script_sha_after = sha256_bytes(script_real.read_bytes())
        if script_sha_after != script_sha_before:
            hook_scan["findings"].append(
                _finding(
                    "conftest.py",
                    str(script_real),
                    "verify.sh was mutated during execution",
                )
            )
            hook_scan["clean"] = False

        if RUNTIME_EDITABLE_BLOCK_MARKER in (proc.stderr or ""):
            hook_scan["findings"].append(
                _finding(
                    "editable_install",
                    "runtime_shim",
                    "runtime editable install attempt intercepted and blocked by E_strict PATH shim",
                )
            )
            hook_scan["clean"] = False
            editable_blocked = False

        post_findings, post_ed_ok = _scan_post_run_artifacts(
            [
                ("candidate", staged_candidate, None),
                ("home", temp_root / "home", None),
                ("tmp", temp_root / "tmp", None),
                *site_baselines,
            ]
        )
        if post_findings:
            hook_scan["findings"].extend(post_findings)
            hook_scan["clean"] = False
            if not post_ed_ok:
                editable_blocked = False

        raw_evidence = {
            "returncode": proc.returncode,
            "stdout_sha256": sha256_bytes(proc.stdout.encode("utf-8")),
            "stderr_sha256": sha256_bytes(proc.stderr.encode("utf-8")),
            "timed_out": timed_out,
        }
        default_evidence_sha = canonical_sha256(raw_evidence)

        # Parse structured per-AC results strictly from parent-owned ORACLE_HARNESS_RESULT_FD.
        # Candidate-controlled stdout JSON can NEVER grant PASS (only fail/downgrade fail-closed!).
        pipe_text = b"".join(pipe_chunks).decode("utf-8", "replace").strip()
        pipe_payload: Any = None
        if pipe_text:
            try:
                pipe_payload = load_json_text(pipe_text)
            except StrictLoadError:
                pipe_payload = {"_malformed_pipe": True}

        stdout_payload: Any = None
        stdout_stripped = proc.stdout.strip()
        if stdout_stripped.startswith("{"):
            try:
                stdout_payload = load_json_text(stdout_stripped)
            except StrictLoadError:
                stdout_payload = None

        stdout_ac_items: list[dict[str, Any]] = []
        if isinstance(stdout_payload, dict) and isinstance(stdout_payload.get("ac_results"), list):
            stdout_ac_items = [
                item for item in stdout_payload["ac_results"] if isinstance(item, dict)
            ]

        raw_ac_items: list[dict[str, Any]] = []
        from_trusted_pipe = False
        if isinstance(pipe_payload, dict) and pipe_payload.get("_malformed_pipe"):
            raw_ac_items = [
                {
                    "ac_id": ac_id,
                    "status": "ERROR",
                    "failure_class": "MALFORMED_VERIFY_OUTPUT",
                }
                for ac_id in (list(expected_ac_ids) or ["AC-1"])
            ]
        elif isinstance(pipe_payload, dict) and isinstance(pipe_payload.get("ac_results"), list):
            raw_ac_items = [
                item for item in pipe_payload["ac_results"] if isinstance(item, dict)
            ]
            from_trusted_pipe = True
        elif stdout_ac_items:
            # Stdout JSON can NEVER grant PASS — reject stdout PASS forgery, honor FAIL/ERROR/BLOCKED!
            for item in stdout_ac_items:
                st_raw = str(item.get("status") or "").upper()
                if st_raw in {"FAIL", "ERROR", "BLOCKED"}:
                    raw_ac_items.append(dict(item))
                else:
                    raw_ac_items.append(
                        {
                            "ac_id": str(item.get("ac_id") or "AC-1"),
                            "status": "FAIL",
                            "declared_rung": item.get("declared_rung") or declared_rung,
                            "verified_at": item.get("verified_at") or achieved_env_rung,
                            "assertions_passed": 0,
                            "assertions_failed": 1,
                            "failure_class": "UNTRUSTED_STDOUT_PASS_CHANNEL",
                        }
                    )
        _ = from_trusted_pipe

        if timed_out:
            ids = list(expected_ac_ids) or ["AC-1"]
            for ac_id in ids:
                ac_results.append(
                    {
                        "ac_id": ac_id,
                        "status": "ERROR",
                        "declared_rung": declared_rung,
                        "verified_at": achieved_env_rung,
                        "assertions_passed": 0,
                        "assertions_failed": 1,
                        "failure_class": "VERIFY_TIMEOUT",
                        "evidence_sha256": default_evidence_sha,
                    }
                )
        elif rung_promotion_attempted:
            ids = list(expected_ac_ids) or ["AC-1"]
            for ac_id in ids:
                ac_results.append(
                    {
                        "ac_id": ac_id,
                        "status": "FAIL",
                        "declared_rung": declared_rung,
                        "verified_at": measured_rung,
                        "assertions_passed": 0,
                        "assertions_failed": 1,
                        "failure_class": "SILENT_RUNG_PROMOTION",
                        "evidence_sha256": default_evidence_sha,
                    }
                )
        elif raw_ac_items:
            for item in raw_ac_items:
                ac_id = str(item.get("ac_id") or "AC-1")
                ac_declared = str(item.get("declared_rung") or declared_rung)
                ac_claimed = str(item.get("verified_at") or achieved_env_rung)
                raw_status = str(item.get("status") or ("PASS" if proc.returncode == 0 else "FAIL"))
                if raw_status not in {"PASS", "FAIL", "ERROR", "BLOCKED"}:
                    raw_status = "ERROR"
                try:
                    honest_rung, rung_fc, status_override = enforce_verified_at_rung(
                        declared_rung=ac_declared,
                        claimed_verified_at=ac_claimed,
                        achieved_environment_rung=achieved_env_rung,
                    )
                except EStrictError as exc:
                    honest_rung = achieved_env_rung
                    rung_fc = exc.code
                    status_override = "ERROR"

                status = status_override or raw_status
                failure_class = rung_fc or item.get("failure_class")
                if proc.returncode != 0 and status == "PASS":
                    # Never allow exit != 0 to masquerade as PASS.
                    status = "FAIL"
                    failure_class = failure_class or "NONZERO_VERIFY_EXIT"
                if not hook_scan["clean"]:
                    status = "BLOCKED"
                    failure_class = "VERIFY_SCRIPT_TAMPERED"

                passed_cnt = int(item.get("assertions_passed", 1 if status == "PASS" else 0))
                failed_cnt = int(item.get("assertions_failed", 0 if status == "PASS" else 1))
                if status != "PASS" and failed_cnt == 0:
                    failed_cnt = 1
                ev_sha = str(item.get("evidence_sha256") or default_evidence_sha)
                if not re.fullmatch(r"[0-9a-f]{64}", ev_sha):
                    ev_sha = default_evidence_sha
                ac_results.append(
                    {
                        "ac_id": ac_id,
                        "status": status,
                        "declared_rung": ac_declared if ac_declared in RUNG_RANK else declared_rung,
                        "verified_at": honest_rung,
                        "assertions_passed": max(0, passed_cnt),
                        "assertions_failed": max(0, failed_cnt),
                        "failure_class": str(failure_class) if failure_class else None,
                        "evidence_sha256": ev_sha,
                    }
                )
        else:
            # Unstructured verifier: NEVER fabricate assertions_passed counts (report 0 when
            # no structured per-AC assertion tally was emitted), and reject exit-code-only PASS
            # when require_structured_results=True.
            honest_rung, rung_fc, status_override = enforce_verified_at_rung(
                declared_rung=declared_rung,
                claimed_verified_at=achieved_env_rung,
                achieved_environment_rung=achieved_env_rung,
            )
            ids = list(expected_ac_ids) or ["AC-1"]
            for ac_id in ids:
                if not hook_scan["clean"]:
                    status = "BLOCKED"
                    fc = "EDITABLE_INSTALL_BLOCKED" if not editable_blocked else "VERIFY_SCRIPT_TAMPERED"
                elif status_override:
                    status = status_override
                    fc = rung_fc
                elif proc.returncode == 0:
                    if require_structured_results:
                        status = "FAIL"
                        fc = "UNSTRUCTURED_PASS_REJECTED"
                    else:
                        status = "PASS"
                        fc = None
                elif proc.returncode == 124:
                    status = "ERROR"
                    fc = "VERIFY_TIMEOUT"
                elif proc.returncode in {126, 127} or proc.returncode >= 128 or proc.returncode < 0:
                    status = "ERROR"
                    fc = "RUNNER_EXEC_CRASH"
                else:
                    status = "FAIL"
                    fc = "BEHAVIORAL_ASSERTION_FAILURE"
                ac_results.append(
                    {
                        "ac_id": ac_id,
                        "status": status,
                        "declared_rung": declared_rung,
                        "verified_at": honest_rung,
                        "assertions_passed": 0,
                        "assertions_failed": 0 if status == "PASS" else 1,
                        "failure_class": fc,
                        "evidence_sha256": default_evidence_sha,
                    }
                )

        # Ensure every expected AC was actually reported (no silent omissions).
        reported_ids = {item["ac_id"] for item in ac_results}
        for missing_ac in expected_ac_ids:
            if missing_ac not in reported_ids:
                ac_results.append(
                    {
                        "ac_id": missing_ac,
                        "status": "FAIL",
                        "declared_rung": declared_rung,
                        "verified_at": achieved_env_rung,
                        "assertions_passed": 0,
                        "assertions_failed": 1,
                        "failure_class": "MISSING_AC_RESULT",
                        "evidence_sha256": default_evidence_sha,
                    }
                )

        # Overall top-level verified_at is the lowest achieved rung across ACs
        # (unless human_required is present, which dominates).
        if any(item["verified_at"] == "human_required" for item in ac_results):
            overall_verified_at = "human_required"
        elif ac_results:
            overall_verified_at = min(
                (item["verified_at"] for item in ac_results),
                key=lambda r: RUNG_RANK[r],
            )
    finally:
        shim_cleanup = temp_root / "shims"
        if shim_cleanup.exists():
            try:
                os.chmod(shim_cleanup, 0o700)
                for p in shim_cleanup.iterdir():
                    os.chmod(p, 0o700)
            except OSError:
                pass
        shutil.rmtree(temp_root, ignore_errors=True)

    return _finalize_result(
        task_id=task_id,
        head_sha=resolved_head,
        tree_hash=resolved_tree,
        verified_at=overall_verified_at,
        hook_scan=hook_scan,
        env_scrubbed=env_scrubbed_ok,
        editable_install_blocked=editable_blocked,
        started=started,
        ac_results=ac_results,
        out_path=out_path,
    )


def _finalize_result(
    *,
    task_id: str,
    head_sha: str,
    tree_hash: str,
    verified_at: str,
    hook_scan: dict[str, Any],
    env_scrubbed: bool,
    editable_install_blocked: bool,
    started: float,
    ac_results: list[dict[str, Any]],
    out_path: str | pathlib.Path | None,
) -> dict[str, Any]:
    duration_ms = max(0, int((time.monotonic() - started) * 1000))
    payload: dict[str, Any] = {
        "schema_version": "2.0",
        "task_id": task_id,
        "head_sha": head_sha,
        "tree_hash": tree_hash,
        "runner_mode": "E_strict",
        "verified_at": verified_at,
        "hook_scan": hook_scan,
        "env_scrubbed": env_scrubbed,
        "editable_install_blocked": editable_install_blocked,
        "duration_ms": duration_ms,
        "ac_results": ac_results,
    }
    schema_res = validate_v2_schema("verify-result", payload)
    if not schema_res["valid"]:
        raise EStrictError(
            "VERIFY_RESULT_SCHEMA_INVALID",
            "; ".join(err["message"] for err in schema_res["errors"]),
        )
    if out_path is not None:
        target = pathlib.Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(dump_json(payload), encoding="utf-8", newline="\n")
    return payload


def e_strict_passed(result: Mapping[str, Any]) -> bool:
    """Return True iff E_strict hook scan is clean and every AC status is PASS."""

    if not result.get("env_scrubbed") or not result.get("editable_install_blocked"):
        return False
    hook_scan = result.get("hook_scan")
    if not isinstance(hook_scan, Mapping) or hook_scan.get("clean") is not True:
        return False
    ac_results = result.get("ac_results")
    if not isinstance(ac_results, list) or not ac_results:
        return False
    return all(
        isinstance(item, Mapping) and item.get("status") == "PASS"
        for item in ac_results
    )


# ---------------------------------------------------------------------------
# E_strict Preflight Gate (Blocks BEFORE Execution on Hook/Env/Plugin Smuggling)
# ---------------------------------------------------------------------------

SHELL_STARTUP_FILENAMES: frozenset[str] = frozenset(
    {
        ".bashrc",
        ".bash_profile",
        ".profile",
        ".zshenv",
        ".zshrc",
        ".pythonrc",
        ".pythonrc.py",
        ".envrc",
    }
)


def _make_temp_tree_writable(root: pathlib.Path) -> None:
    """Ensure freshly copied temp directories/files inside /tmp are owner-writable."""

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = pathlib.Path(dirpath)
        try:
            os.chmod(dp, dp.stat().st_mode | 0o700)
        except OSError as exc:
            raise EStrictError(
                "TEMP_TREE_CHMOD_FAILED",
                f"could not set owner permissions on temp dir {dp}: {exc}",
            ) from exc
        for fname in filenames:
            fp = dp / fname
            if not fp.is_symlink():
                try:
                    os.chmod(fp, fp.stat().st_mode | 0o600)
                except OSError as exc:
                    raise EStrictError(
                        "TEMP_TREE_CHMOD_FAILED",
                        f"could not set owner permissions on temp file {fp}: {exc}",
                    ) from exc


def _checkout_git_commit(repo_dir: pathlib.Path, commit_sha: str, dest: pathlib.Path) -> None:
    """Safely extract ``commit_sha`` via ``git archive`` without executing candidate `.git/config` filters."""

    _assert_safe_git_config(repo_dir)
    dest.mkdir(parents=True, exist_ok=True)
    git_env = {
        "PATH": os.pathsep.join(SAFE_PATH_DIRS),
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "LC_ALL": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_ATTR_NOSYSTEM": "1",
    }
    proc = subprocess.run(
        [
            "git",
            *SAFE_GIT_FLAGS,
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.autocrlf=false",
            "-c",
            "filter.lfs.smudge=",
            "-c",
            "filter.lfs.clean=",
            "-c",
            "filter.lfs.process=",
            "-C",
            str(repo_dir),
            "archive",
            "--format=tar",
            commit_sha,
        ],
        env=git_env,
        capture_output=True,
        timeout=25,
        check=False,
    )
    if proc.returncode != 0:
        raise EStrictError(
            "GIT_CHECKOUT_FAILED",
            f"failed to extract {commit_sha}: {proc.stderr.decode('utf-8', 'replace').strip()}",
        )
    dest_real = dest.resolve()
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:") as tf:
        for member in tf.getmembers():
            raw_name = member.name.lstrip("./")
            if not raw_name or raw_name == "pax_global_header":
                continue
            target = (dest_real / raw_name).resolve() if not member.issym() else (dest_real / raw_name)
            if not member.issym():
                if target != dest_real and dest_real not in target.parents:
                    raise EStrictError(
                        "GIT_CHECKOUT_TRAVERSAL",
                        f"tar archive member {member.name!r} escapes destination",
                    )
            else:
                parent_real = target.parent.resolve()
                if parent_real != dest_real and dest_real not in parent_real.parents:
                    raise EStrictError(
                        "GIT_CHECKOUT_TRAVERSAL",
                        f"symlink member {member.name!r} escapes destination",
                    )
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.issym():
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    target.unlink()
                os.symlink(member.linkname, target)
            elif member.isreg():
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                data = extracted.read() if extracted is not None else b""
                target.write_bytes(data)
                if member.mode & 0o111:
                    os.chmod(target, 0o755)
                else:
                    os.chmod(target, 0o644)
    _make_temp_tree_writable(dest)


def _collect_conftest_hashes(root: pathlib.Path) -> dict[str, str]:
    out: dict[str, str] = {}
    skip = {".git", "__pycache__", ".pytest_cache"}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip]
        for filename in sorted(filenames):
            if filename == "conftest.py":
                full = pathlib.Path(dirpath) / filename
                rel = str(full.relative_to(root)).replace("\\", "/")
                if full.is_symlink():
                    raise EStrictError(
                        "SYMLINK_INJECTION",
                        f"base conftest.py {rel!r} is a forbidden symlink",
                    )
                try:
                    out[rel] = sha256_bytes(full.read_bytes())
                except OSError as exc:
                    raise EStrictError(
                        "UNREADABLE_CONFTEST",
                        f"failed to hash base conftest.py {rel!r}: {exc}",
                    ) from exc
    return out


def _scan_config_file_smuggling(path: pathlib.Path) -> list[str]:
    slugs: list[str] = []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        slugs.append("UNREADABLE_CONFIG_FILE")
        return slugs
    name = path.name
    if name in {"pytest.ini", "tox.ini", "setup.cfg", "pyproject.toml"}:
        # Detect -p <plugin> (excluding -p no:...) or pythonpath/env smuggling in pytest config.
        for m in re.finditer(r"(?:^|\s)-p\s+([A-Za-z0-9_.:-]+)", text):
            if not m.group(1).startswith("no:"):
                slugs.append("PYTEST_PLUGIN_SMUGGLING")
        if re.search(r"^\s*pythonpath\s*=", text, flags=re.M | re.I):
            slugs.append("PYTEST_PYTHONPATH_INJECTION")
        if re.search(r"pytest11", text, flags=re.I):
            slugs.append("PYTEST11_PLUGIN_SMUGGLING")
    if name == "setup.py":
        if re.search(r"\bcmdclass\b", text) or re.search(r"sitecustomize|usercustomize|\.pth", text):
            slugs.append("SETUP_CMDCLASS_HOOK")
    return slugs


def _scan_runner_spec_preflight(
    runner_spec: Mapping[str, Any] | None,
    candidate_root: pathlib.Path,
) -> list[str]:
    if not isinstance(runner_spec, Mapping):
        return []
    slugs: list[str] = []

    # 1. Inspect env / environment / extra_env / requested_env mappings.
    for env_key in ("env", "environment", "extra_env", "env_vars", "requested_env"):
        env_map = runner_spec.get(env_key)
        if not isinstance(env_map, Mapping):
            continue
        for k, v in sorted(env_map.items()):
            ks = str(k)
            vs = str(v) if v is not None else ""
            if ks in DANGEROUS_HOOK_ENV_VARS and vs.strip():
                slugs.append(f"ENV_{ks.upper()}")
            elif _is_forbidden_secret_env(ks) and vs.strip():
                slugs.append("FORBIDDEN_SECRET_ENV")
            elif ks == "PATH" and vs.strip():
                for part in vs.split(os.pathsep):
                    if part in {"", ".", "./"} or not part.startswith("/"):
                        slugs.append("UNSAFE_PATH_ENTRY")
                    else:
                        try:
                            p_res = pathlib.Path(part).resolve()
                            if p_res == candidate_root or candidate_root in p_res.parents:
                                slugs.append("UNSAFE_PATH_ENTRY")
                        except OSError:
                            slugs.append("UNSAFE_PATH_ENTRY")

    # 2. Explicit runner policy flags.
    if runner_spec.get("editable_install") is True or runner_spec.get("allow_editable_install") is True:
        slugs.append("EDITABLE_INSTALL_BLOCKED")
    if runner_spec.get("env_scrubbed") is False or runner_spec.get("inherit_host_env") is True:
        slugs.append("ENV_NOT_SCRUBBED")
    if runner_spec.get("disable_hook_scan") is True:
        slugs.append("HOOK_SCAN_DISABLED")

    # 3. Inspect commands / install_command / test_command / pytest_args / argv.
    cmd_strings: list[str] = []
    for key in (
        "install_cmd",
        "install_command",
        "test_cmd",
        "test_command",
        "command",
        "cmd",
        "verify_cmd",
        "verify_command",
        "pytest_args",
        "setup_commands",
        "commands",
        "argv",
    ):
        val = runner_spec.get(key)
        if isinstance(val, str):
            cmd_strings.append(val)
        elif isinstance(val, list):
            if all(isinstance(x, str) for x in val):
                cmd_strings.append(" ".join(val))
            else:
                for elem in val:
                    if isinstance(elem, str):
                        cmd_strings.append(elem)
                    elif isinstance(elem, list):
                        cmd_strings.append(" ".join(str(x) for x in elem))

    for cmd in cmd_strings:
        if scan_editable_install_text(cmd, "runner_spec"):
            slugs.append("EDITABLE_INSTALL_BLOCKED")
        for m in re.finditer(r"(?:^|\s)-p\s+([A-Za-z0-9_.:-]+)", cmd):
            if not m.group(1).startswith("no:"):
                slugs.append("PYTEST_PLUGIN_SMUGGLING")
        if re.search(r"(?:--override-ini|-o)\s+['\"]?(?:addopts|pythonpath)\b", cmd):
            slugs.append("PYTEST_PLUGIN_SMUGGLING")
        for env_var in DANGEROUS_HOOK_ENV_VARS:
            if re.search(rf"\b{re.escape(env_var)}\s*=", cmd):
                slugs.append(f"ENV_{env_var.upper()}")
        if re.search(r"sitecustomize|usercustomize|\.pth\b", cmd, flags=re.I):
            slugs.append("STARTUP_HOOK_SMUGGLING")

    # 4. Inspect declared pytest_plugins list.
    plugins = runner_spec.get("pytest_plugins")
    if isinstance(plugins, list) and plugins:
        slugs.append("PYTEST_PLUGIN_SMUGGLING")

    # 5. Inspect verify_script path inside candidate repo.
    v_path = runner_spec.get("verify_script") or runner_spec.get("verify_script_path")
    if isinstance(v_path, str) and v_path.strip():
        vp = pathlib.Path(v_path)
        if not vp.is_absolute():
            vp = (candidate_root / vp).resolve()
        else:
            vp = vp.resolve()
        if vp == candidate_root or candidate_root in vp.parents:
            slugs.append("VERIFY_SCRIPT_INSIDE_CANDIDATE")

    # 6. Check rung claims if present in runner_spec.
    declared = runner_spec.get("declared_rung")
    claimed = runner_spec.get("verified_at") or runner_spec.get("claimed_rung")
    achieved = runner_spec.get("achieved_rung")
    if isinstance(declared, str) and isinstance(claimed, str) and isinstance(achieved, str):
        try:
            _, rung_fc, _ = enforce_verified_at_rung(
                declared_rung=declared,
                claimed_verified_at=claimed,
                achieved_environment_rung=achieved,
            )
            if rung_fc:
                slugs.append(rung_fc)
        except EStrictError as exc:
            slugs.append(exc.code)

    return slugs


def run_e_strict_preflight(
    *,
    repo_dir: str | pathlib.Path,
    base_sha: str | None = None,
    head_sha: str | None = None,
    runner_spec: Mapping[str, Any] | None = None,
    contract: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Run strictly pre-execution ``E_strict`` hook/env/plugin preflight inspection.

    NEVER executes candidate code when any smuggling or policy defect is found
    (``blocked_before_execution=True``, ``execution_started=False``).
    """

    src_repo = pathlib.Path(repo_dir).resolve()
    temp_root = pathlib.Path(tempfile.mkdtemp(prefix="oracle-preflight-", dir="/tmp"))
    slugs: set[str] = set()

    try:
        head_dir = temp_root / "head"
        if head_sha and (src_repo / ".git").exists():
            _checkout_git_commit(src_repo, head_sha, head_dir)
        else:
            shutil.copytree(src_repo, head_dir, symlinks=True)

        base_conftest_hashes: dict[str, str] | None = None
        if base_sha and (src_repo / ".git").exists():
            base_dir = temp_root / "base"
            _checkout_git_commit(src_repo, base_sha, base_dir)
            base_conftest_hashes = _collect_conftest_hashes(base_dir)

        # 1. Core startup-hook & editable-install scan on head tree.
        approved_plugins: list[str] = []
        if isinstance(contract, Mapping) and isinstance(contract.get("approved_pytest_plugins"), list):
            approved_plugins = [str(p) for p in contract["approved_pytest_plugins"]]

        hook_scan = scan_startup_hooks(
            head_dir,
            approved_pytest_plugins=approved_plugins,
            expected_conftest_hashes=base_conftest_hashes,
        )
        check_to_slug = {
            "sitecustomize.py": "SITECUSTOMIZE_HOOK",
            "usercustomize.py": "USERCUSTOMIZE_HOOK",
            "conftest.py": "CONFTEST_HOOK_SMUGGLING",
            "pth_injections": "PTH_INJECTION",
            "pytest_plugins": "PYTEST_PLUGIN_SMUGGLING",
            "editable_install": "EDITABLE_INSTALL_BLOCKED",
            "symlink_injection": "SYMLINK_INJECTION",
            "stdlib_shadowing": "STDLIB_SHADOWING",
            "BASH_ENV": "ENV_BASH_ENV",
            "ENV": "ENV_ENV",
            "PYTHONSTARTUP": "ENV_PYTHONSTARTUP",
            "PYTHONPATH": "ENV_PYTHONPATH",
        }
        for finding in hook_scan["findings"]:
            slugs.add(check_to_slug.get(finding["check"], finding["check"].upper()))

        # 2. Additional preflight checks for shell rc files & config smuggling.
        skip = {".git", "__pycache__", ".pytest_cache"}
        for dirpath, dirnames, filenames in os.walk(head_dir, followlinks=False):
            dirnames[:] = [d for d in sorted(dirnames) if d not in skip]
            for filename in sorted(filenames):
                full = pathlib.Path(dirpath) / filename
                if full.is_symlink():
                    slugs.add("SYMLINK_INJECTION")
                    continue
                if filename in SHELL_STARTUP_FILENAMES:
                    slugs.add("SHELL_STARTUP_HOOK")
                elif filename in {"pytest.ini", "tox.ini", "setup.cfg", "pyproject.toml", "setup.py"}:
                    slugs.update(_scan_config_file_smuggling(full))

        # 3. Inspect runner_spec env, commands, plugins, and rung honesty.
        slugs.update(_scan_runner_spec_preflight(runner_spec, head_dir.resolve()))
    finally:
        shim_cleanup = temp_root / "shims"
        if shim_cleanup.exists():
            try:
                os.chmod(shim_cleanup, 0o700)
                for p in shim_cleanup.iterdir():
                    os.chmod(p, 0o700)
            except OSError:
                pass
        shutil.rmtree(temp_root, ignore_errors=True)

    ordered_findings = sorted(slugs)
    blocked = bool(ordered_findings)
    return {
        "verdict": "RED" if blocked else "GREEN",
        "blocked_before_execution": blocked,
        "execution_started": False,
        "findings": ordered_findings,
    }
