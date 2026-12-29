"""Public ``oracle-gate`` CLI surface plus the hidden red-team selftest."""

from __future__ import annotations

import datetime as _dt
import json
import os
import pathlib
import secrets
from typing import Any

import click

from . import __version__
from .capabilities import check_unsupported_capabilities
from .constants import VALID_LANE_CHANGE_TYPES
from .contract_validator import validate_contract
from .deploy import create_bless_deploy_attestation, run_deploy_check
from .e_strict import (
    EStrictError,
    _collect_conftest_hashes,
    build_scrubbed_env,
    e_strict_passed,
    enforce_verified_at_rung,
    run_e_strict,
)
from .engine_lock import EngineLockError, is_valid_pinned_sha, load_engine_lock
from .governance import (
    build_docs_pack,
    calibrate_judges,
    escalate_to_human,
    evaluate_playbook,
    generate_drift_report,
    notarize_tree_hash,
    scan_contagion,
)
from .journal import HostJournal, verify_journal
from .live_uat import (
    CappedLLMRunner,
    CommandFrameCapturer,
    EgressPolicy,
    HttpContainerBQLLMAdapter,
    LLMBudgetCap,
    LiveUATError,
    ScopedEgressBroker,
    SubprocessContainerAAdapter,
    SubprocessContainerBQLLMAdapter,
    SubprocessHardwareBenchAdapter,
    XvfbFrameCapturer,
    assert_zero_judge_or_vault_keys,
    build_job1b_manifest,
    build_split_container_commands,
    build_split_container_specs,
    make_http_llm_provider,
    measure_network_endpoint_rung,
    run_app_through_capped_llm,
    run_app_through_egress_broker,
    run_hardware_bench_uat,
    run_interactive_qllm_uat,
    run_job1b_container_a,
    run_job1b_container_b,
    run_scripted_live_cli_uat,
    verify_authenticated_pr_metadata,
    verify_owner_waiver,
)
from .v2_schemas import RUNG_RANK
from .locked_paths import GitCommandError, LockedPathError, git_show
from .qa_check import run_qa_check
from .projector import (
    project_public_packet,
    render_packet_markdown,
    render_phase_a_summary,
)
from .redteam_selftest import run_redteam_selftest
from .results import gate_result, merge_results, violation
from .schemas import validate_schema
from .treesitter_gate import evaluate_treesitter_static_gate
from .yaml_io import (
    StrictLoadError,
    canonical_sha256,
    decode_text,
    dump_json,
    dump_yaml,
    load_structured_file,
    load_yaml_text,
    sha256_bytes,
)


def _now() -> str:
    return (
        _dt.datetime.now(_dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _exit_fail(message: str, code: int = 1) -> None:
    click.echo(message, err=True)
    raise click.exceptions.Exit(code)


def _load(path: str, label: str) -> Any:
    try:
        return load_structured_file(path)
    except (OSError, StrictLoadError) as exc:
        _exit_fail(f"error: could not load {label} {path!r}: {exc}")


def _print_violations(result: dict[str, Any], as_json: bool) -> None:
    if as_json:
        click.echo(dump_json(result), nl=False)
        return
    for item in result.get("violations", []):
        path = item.get("path") or "-"
        click.echo(f"FAIL {item.get('code')} [{path}] {item.get('message')}")
    if result.get("passed"):
        click.echo("OK contract is valid")


def _write_text(path: str | pathlib.Path, text: str) -> pathlib.Path:
    target = pathlib.Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8", newline="\n")
    return target


def _write_state(path: str | pathlib.Path, state: dict[str, Any]) -> pathlib.Path:
    target = pathlib.Path(path)
    if target.suffix.lower() == ".json":
        return _write_text(target, dump_json(state))
    return _write_text(target, dump_yaml(state))


# ---------------------------------------------------------------------------
# Generated templates
# ---------------------------------------------------------------------------


def _default_config() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "security": {
            "profile": "lean",
            "locked_paths": [],
            "fast_lane_allowlist": [
                "docs/**/*.md",
                "docs/**/*.txt",
                "docs/**/*.png",
                "docs/**/*.svg",
                "README.md",
                "LICENSE",
            ],
            "container_hardening": {
                "non_root_user": None,
                "read_only_rootfs": False,
                "cap_drop_all": False,
                "writable_tmpfs": ["/tmp:256m"],
            },
            "resource_limits": {
                "memory": "2g",
                "cpus": "2.0",
                "pids": 256,
                "build_memory": "4g",
                "build_cpus": "2.0",
                "build_pids": 512,
            },
        },
        "budgets": {
            "max_acceptance_criteria": 5,
            "max_contract_rows_per_examiner": 12,
            "max_public_smoke_examples": 2,
            "max_free_regrades_per_task": 3,
            "max_audit_remediation_rounds": 1,
            "max_sut_build_seconds": 600,
            "max_grade_seconds": 300,
            "max_case_timeout_seconds": 30,
            "sanitizer_max_slug_chars": 96,
            "by_lane": {
                "standard": {
                    "max_grading_retries_per_task": 3,
                    "property_samples_regression": 32,
                    "property_samples_ephemeral": 32,
                },
                "high-risk": {
                    "max_grading_retries_per_task": 2,
                    "property_samples_regression": 64,
                    "property_samples_ephemeral": 64,
                },
            },
        },
        "services": [],
        "static_policy": {
            "mode": "ratchet",
            "languages": ["python", "typescript"],
            "test_globs": ["tests/**", "**/*_test.*", "**/*.test.*", "**/*.spec.*"],
            "holdout_only_test_paths": [],
            "source_roots": ["src/**"],
            "allowed_boundary_mocks": ["clock", "http_client_interface"],
            "allow_source_file_reads_in_tests": False,
            "rules": {
                "no_internal_mocking": True,
                "no_test_skipping": True,
                "no_vacuous_assertions": True,
                "no_test_deletion_or_weakening": True,
                "no_test_runner_tampering": True,
            },
        },
        "runtime_seams": [],
        "digital_twins": [],
        "auditor": {
            "builder_model_family": "builder-family",
            "multimodal_screenshots": False,
        },
        "deploy_gate": {
            "enabled": True,
            "require_oracle_release_app_id": True,
            "allow_owner_bypass": False,
        },
    }


REVIEW_TEMPLATE = """# Review Policy

This repository is graded by the trusted oracle gate. Keep the following rules:

- Do not edit workflows, container build files, `oracle.config.yaml`, `SPEC.md`,
  `REVIEW.md`, or root test-runner configuration inside a task PR.
- Behavioral holdouts live outside the repository and are never public.
- The public `oracle-grade` check reports only sanitized categories and
  invariants. It never includes inputs, expected values, diffs, logs, or DB rows.
- The non-required `oracle-audit` check is advisory and never blocks merge.
- Reply to an open audit finding with `ADVISORY_DISPUTED: <finding_id> ...` from
  the bound PR author or the Owner account.
"""


CI_TEMPLATE = """name: Public CI
"on":
  pull_request:
    branches: ["main"]
permissions:
  contents: read
jobs:
  public-ci:
    name: public-ci
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Advisory static policy pre-filter
        run: |
          python -m pip install --no-cache-dir "oracle-gate @ git+https://github.com/__ENGINE_REPO__@__ENGINE_SHA__"
          oracle-gate static-gate --repo . --base "${{ github.event.pull_request.base.sha }}" --head "${{ github.event.pull_request.head.sha }}"
"""


DISPATCH_TEMPLATE = """name: Dispatch Oracle
"on":
  workflow_run:
    workflows: ["Public CI"]
    types: [completed]
  issue_comment:
    types: [created]
  push:
    branches: ["main"]
permissions:
  contents: read
  pull-requests: read
jobs:
  grade:
    name: dispatch-grade
    if: >-
      github.event_name == 'workflow_run' &&
      github.event.workflow_run.event == 'pull_request' &&
      github.event.workflow_run.conclusion == 'success' &&
      github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    environment: oracle-dispatch
    steps:
      - name: Resolve open pull request for the graded head
        id: resolve-pr
        env:
          GH_TOKEN: ${{ github.token }}
          TARGET_REPO: ${{ github.repository }}
          HEAD_SHA: ${{ github.event.workflow_run.head_sha }}
          HEAD_OWNER: ${{ github.event.workflow_run.head_repository.owner.login }}
          HEAD_BRANCH: ${{ github.event.workflow_run.head_branch }}
        run: |
          PR_NUMBER=$(gh api "repos/${TARGET_REPO}/pulls?state=open&base=main&head=${HEAD_OWNER}:${HEAD_BRANCH}" --jq '.[] | select(.head.sha == env.HEAD_SHA) | .number' | head -n 1)
          echo "pr_number=${PR_NUMBER}" >> "$GITHUB_OUTPUT"
      - name: Dispatch trusted oracle grading
        env:
          GH_TOKEN: ${{ secrets.ORACLE_DISPATCH_TOKEN }}
          ORACLE_REPO: ${{ vars.ORACLE_REPO }}
          TARGET_REPO: ${{ github.repository }}
          PR_NUMBER: ${{ steps.resolve-pr.outputs.pr_number }}
          HEAD_SHA: ${{ github.event.workflow_run.head_sha }}
          CI_RUN_ID: ${{ github.event.workflow_run.id }}
        run: |
          if [ -z "${PR_NUMBER}" ]; then
            echo "No matching open pull request for ${HEAD_SHA}; skipping dispatch."
            exit 0
          fi
          gh api --method POST "/repos/${ORACLE_REPO}/actions/workflows/grade.yml/dispatches" \
            -f ref=main \
            -f "inputs[target_repo]=${TARGET_REPO}" \
            -f "inputs[pr_number]=${PR_NUMBER}" \
            -f "inputs[head_sha]=${HEAD_SHA}" \
            -f "inputs[ci_run_id]=${CI_RUN_ID}"
  dispute:
    name: dispatch-dispute
    if: >-
      github.event_name == 'issue_comment' &&
      github.event.issue.pull_request != null &&
      startsWith(github.event.comment.body, 'ADVISORY_DISPUTED:') &&
      (github.event.comment.user.login == github.event.issue.user.login ||
      github.event.comment.user.login == vars.OWNER_LOGIN)
    runs-on: ubuntu-latest
    environment: oracle-dispatch
    steps:
      - name: Dispatch authenticated dispute validation
        env:
          GH_TOKEN: ${{ secrets.ORACLE_DISPATCH_TOKEN }}
          ORACLE_REPO: ${{ vars.ORACLE_REPO }}
          TARGET_REPO: ${{ github.repository }}
          COMMENT_ID: ${{ github.event.comment.id }}
          ISSUE_NUMBER: ${{ github.event.issue.number }}
        run: |
          gh api --method POST "/repos/${ORACLE_REPO}/actions/workflows/audit-dispute.yml/dispatches" \
            -f ref=main \
            -f "inputs[target_repo]=${TARGET_REPO}" \
            -f "inputs[comment_id]=${COMMENT_ID}" \
            -f "inputs[issue_number]=${ISSUE_NUMBER}"
  post-merge:
    name: dispatch-post-merge
    if: >-
      github.event_name == 'push' &&
      github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    environment: oracle-dispatch
    steps:
      - name: Dispatch post-merge release verification
        env:
          GH_TOKEN: ${{ secrets.ORACLE_DISPATCH_TOKEN }}
          ORACLE_REPO: ${{ vars.ORACLE_REPO }}
          TARGET_REPO: ${{ github.repository }}
          MAIN_SHA: ${{ github.sha }}
          BEFORE_SHA: ${{ github.event.before }}
        run: |
          gh api --method POST "/repos/${ORACLE_REPO}/actions/workflows/post-merge.yml/dispatches" \
            -f ref=main \
            -f "inputs[target_repo]=${TARGET_REPO}" \
            -f "inputs[main_sha]=${MAIN_SHA}" \
            -f "inputs[before_sha]=${BEFORE_SHA}"
"""


# ---------------------------------------------------------------------------
# Click group
# ---------------------------------------------------------------------------


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="oracle-gate")
def cli() -> None:
    """Anti-reward-hacking verification engine for AI coding agents."""


@cli.command("init")
@click.option("--path", "path", default=".", show_default=True, help="Repository root.")
@click.option("--repo", "repo", default=None, help="Target repository slug (owner/name).")
@click.option(
    "--engine-sha",
    "engine_sha",
    default=None,
    help="Pinned public oracle-gate commit SHA stamped into Public CI.",
)
@click.option(
    "--engine-lock",
    "engine_lock_path",
    default=None,
    help="Path to Owner-promoted engine.lock file supplying pinned_sha (SPEC.md §7.1(2)).",
)
@click.option("--force", is_flag=True, help="Overwrite existing generated files.")
def init_command(
    path: str,
    repo: str | None,
    engine_sha: str | None,
    engine_lock_path: str | None,
    force: bool,
) -> None:
    """Write oracle.config.yaml, REVIEW.md and the two target-repo workflows."""

    root = pathlib.Path(path)
    if not root.exists() or not root.is_dir():
        _exit_fail(f"error: repository path {path!r} does not exist")

    lock_info: dict[str, Any] | None = None
    if engine_lock_path is not None:
        try:
            lock_info = load_engine_lock(engine_lock_path)
        except EngineLockError as exc:
            _exit_fail(f"error: {exc}")

    env_sha = os.environ.get("ORACLE_GATE_ENGINE_SHA")
    if engine_sha is not None:
        if not is_valid_pinned_sha(engine_sha):
            _exit_fail(
                "error: --engine-sha must be a non-zero 40-character hex commit SHA"
            )
        pinned = engine_sha.strip().lower()
        if lock_info is not None and lock_info["pinned_sha"] != pinned:
            _exit_fail(
                "error: --engine-sha does not match engine.lock pinned_sha"
            )
    elif lock_info is not None:
        pinned = lock_info["pinned_sha"]
    elif env_sha is not None:
        if not is_valid_pinned_sha(env_sha):
            _exit_fail(
                "error: ORACLE_GATE_ENGINE_SHA must be a non-zero 40-character hex commit SHA"
            )
        pinned = env_sha.strip().lower()
    else:
        _exit_fail(
            "error: missing engine pin: pass --engine-sha <40-hex-sha> or "
            "--engine-lock <path> (or set ORACLE_GATE_ENGINE_SHA); "
            "all-zeros placeholder SHAs are rejected"
        )

    engine_repo = (
        lock_info["engine_repo"]
        if lock_info is not None and lock_info.get("engine_repo")
        else "${{ github.repository_owner }}/oracle-gate"
    )

    ci_rendered = CI_TEMPLATE.replace("__ENGINE_REPO__", engine_repo).replace(
        "__ENGINE_SHA__", pinned
    )
    targets = {
        root / "oracle.config.yaml": dump_yaml(_default_config()),
        root / "REVIEW.md": REVIEW_TEMPLATE,
        root / ".github" / "workflows" / "ci.yml": ci_rendered,
        root / ".github" / "workflows" / "dispatch-oracle.yml": DISPATCH_TEMPLATE,
    }
    existing = [str(target) for target in targets if target.exists()]
    if existing and not force:
        _exit_fail(
            "error: refusing to overwrite existing files (use --force): "
            + ", ".join(existing)
        )

    config = _default_config()
    schema_result = validate_schema("oracle.config", config)
    if not schema_result["valid"]:
        _exit_fail("error: generated oracle.config.yaml failed schema validation")

    for target, content in targets.items():
        _write_text(target, content)
        click.echo(f"wrote {target}")
    if repo:
        click.echo(f"configured for {repo}")
    click.echo(f"engine pin: {pinned}")


@cli.command("new-contract")
@click.option("--repo", "repo", required=True, help="Target repository slug.")
@click.option(
    "--lane",
    type=click.Choice(["fast", "standard", "high-risk"]),
    required=True,
)
@click.option(
    "--change-type",
    type=click.Choice(
        ["feature", "bugfix", "refactor", "docs_only", "bootstrap"]
    ),
    required=True,
)
@click.option("--goal", "goal", required=True, help="One-to-three sentence task goal.")
@click.option("--task-id", "task_id", default=None)
@click.option("--out", "out", default="contract.yaml", show_default=True)
@click.option("--force", is_flag=True, help="Overwrite existing contract file.")
def new_contract_command(
    repo: str,
    lane: str,
    change_type: str,
    goal: str,
    task_id: str | None,
    out: str,
    force: bool,
) -> None:
    """Scaffold a pure-data contract.yaml for Examiner authoring."""

    if change_type not in VALID_LANE_CHANGE_TYPES.get(lane, set()):
        _exit_fail(
            f"error: lane {lane!r} is orthogonal to change_type {change_type!r}"
        )
    if pathlib.Path(out).exists() and not force:
        _exit_fail(f"error: refusing to overwrite existing contract {out!r} (use --force)")
    generated_id = task_id or (
        "TASK-"
        + _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d")
        + "-"
        + secrets.token_hex(2).upper()
    )
    contract = {
        "contract_version": "1.0",
        "task_id": generated_id,
        "target_repo": repo,
        "supersedes": [],
        "lane": lane,
        "change_type": change_type,
        "allowed_unlocked_paths": [],
        "allowed_path_globs": [],
        "allowed_test_removals": [],
        "new_exports": [],
        "public_packet_sha256": "",
        "public_packet": {
            "acceptance_criteria": [],
            "interface_notes": goal,
            "smoke_examples": [],
        },
        "private_oracle_a": {
            "concrete_cases": [],
            "property_generators": [],
        },
        "private_oracle_b": None,
    }
    schema_result = validate_schema("contract", contract)
    if not schema_result["valid"]:
        _exit_fail(
            "error: generated contract failed schema validation: "
            + "; ".join(error["message"] for error in schema_result["errors"])
        )
    target = _write_text(out, dump_yaml(contract))
    click.echo(f"wrote {target}")
    click.echo(f"task_id: {generated_id}")


@cli.command("validate-contract")
@click.option("--contract", "contract_path", required=True)
@click.option("--config", "config_path", default=None)
@click.option("--state", "state_path", default=None)
@click.option("--red-proof", "red_proof_path", default=None)
@click.option("--opaque-hashes", is_flag=True, default=False)
@click.option(
    "--require-active",
    is_flag=True,
    default=False,
    help="Require active PR-grading lifecycle state (Stage 7 Job R semantics).",
)
@click.option("--json", "as_json", is_flag=True, default=False)
def validate_contract_command(
    contract_path: str,
    config_path: str | None,
    state_path: str | None,
    red_proof_path: str | None,
    opaque_hashes: bool,
    require_active: bool,
    as_json: bool,
) -> None:
    """Run schema, budget, privacy, non-vacuity and state binding checks."""

    try:
        contract_bytes = pathlib.Path(contract_path).read_bytes()
    except OSError as exc:
        _exit_fail(f"error: could not read contract {contract_path!r}: {exc}")
    try:
        contract = load_yaml_text(contract_bytes.decode("utf-8"))
    except (UnicodeDecodeError, StrictLoadError) as exc:
        _exit_fail(f"error: could not load contract {contract_path!r}: {exc}")
    config = _load(config_path, "config") if config_path else None
    state = _load(state_path, "state") if state_path else None
    red_proof = _load(red_proof_path, "red_proof") if red_proof_path else None
    result = validate_contract(
        contract,
        config=config,
        state=state,
        contract_bytes=contract_bytes,
        red_proof=red_proof,
        opaque_hashes=opaque_hashes,
        require_active=require_active,
    )
    _print_violations(result, as_json)
    if not result["passed"]:
        raise click.exceptions.Exit(1)


@cli.command("project-packet")
@click.option("--contract", "contract_path", required=True)
@click.option("--config", "config_path", default=None)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["markdown", "json"]),
    default="markdown",
    show_default=True,
)
@click.option(
    "--mode",
    type=click.Choice(["public", "phase-a"]),
    default="public",
    show_default=True,
)
@click.option("--opaque-hashes", is_flag=True, default=False)
@click.option("--out", "out", default=None)
def project_packet_command(
    contract_path: str,
    config_path: str | None,
    output_format: str,
    mode: str,
    opaque_hashes: bool,
    out: str | None,
) -> None:
    """Project the allowlist-only Public Task Packet (or Phase-A summary)."""

    contract = _load(contract_path, "contract")
    config = _load(config_path, "config") if config_path else None
    if not isinstance(contract, dict):
        _exit_fail("error: contract must be a mapping")
    if mode == "public":
        validation = validate_contract(
            contract,
            config=config,
            opaque_hashes=opaque_hashes,
        )
        if not validation["passed"]:
            _print_violations(validation, as_json=False)
            raise click.exceptions.Exit(1)
    if mode == "phase-a":
        text = render_phase_a_summary(contract)
    elif output_format == "json":
        text = dump_json(project_public_packet(contract, config))
    else:
        text = render_packet_markdown(contract, config)
    if out:
        target = _write_text(out, text)
        click.echo(f"wrote {target}")
    else:
        click.echo(text, nl=not text.endswith("\n"))


def _set_dotted(root: Any, dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    current = root
    for part in parts[:-1]:
        if isinstance(current, list):
            current = current[int(part)]
        else:
            child = current.get(part)
            if not isinstance(child, (dict, list)):
                child = {}
                current[part] = child
            current = child
    if isinstance(current, list):
        current[int(parts[-1])] = value
    else:
        current[parts[-1]] = value


@cli.command("amend-contract")
@click.option("--contract", "contract_path", required=True)
@click.option("--state", "--state-file", "state_path", required=True)
@click.option("--reason", "reason", required=True)
@click.option(
    "--set",
    "assignments",
    multiple=True,
    help="Dotted assignment key=value (parsed as YAML). Repeatable.",
)
@click.option("--actor", "actor", default=None)
@click.option("--out-contract", "out_contract", default=None)
@click.option("--out-state", "out_state", default=None)
@click.option("--opaque-hashes", is_flag=True, default=False)
def amend_contract_command(
    contract_path: str,
    state_path: str,
    reason: str,
    assignments: tuple[str, ...],
    actor: str | None,
    out_contract: str | None,
    out_state: str | None,
    opaque_hashes: bool,
) -> None:
    """Owner amendment: new contract version + recorded state transition."""

    try:
        old_bytes = pathlib.Path(contract_path).read_bytes()
    except OSError as exc:
        _exit_fail(f"error: could not read contract {contract_path!r}: {exc}")
    contract = _load(contract_path, "contract")
    state = _load(state_path, "state")
    if not isinstance(contract, dict) or not isinstance(state, dict):
        _exit_fail("error: contract and state must be mappings")
    if state.get("status") != "active":
        _exit_fail(
            f"error: CONTRACT_NOT_ACTIVE: cannot amend contract with state status {state.get('status')!r}"
        )

    for assignment in assignments:
        if "=" not in assignment:
            _exit_fail(f"error: --set expects key=value, got {assignment!r}")
        dotted, raw_value = assignment.split("=", 1)
        try:
            value = load_yaml_text(raw_value)
        except StrictLoadError as exc:
            _exit_fail(f"error: could not parse --set value: {exc}")
        root_key = dotted.split(".", 1)[0]
        if root_key in {"contract_version", "task_id", "target_repo", "lane"}:
            _exit_fail(f"error: {root_key} is immutable and cannot be changed by amend-contract")
        _set_dotted(contract, dotted, value)

    if (
        "public_packet"
        in {item.split("=", 1)[0].split(".")[0] for item in assignments}
        and not any(item.startswith("public_packet_sha256=") for item in assignments)
    ):
        contract["public_packet_sha256"] = canonical_sha256(
            contract.get("public_packet")
        )

    schema_result = validate_schema("contract", contract)
    if not schema_result["valid"]:
        _exit_fail(
            "error: amended contract failed schema validation: "
            + "; ".join(error["message"] for error in schema_result["errors"])
        )
    validation = validate_contract(
        contract, state=None, opaque_hashes=opaque_hashes
    )
    if not validation["passed"]:
        _print_violations(validation, as_json=False)
        raise click.exceptions.Exit(1)

    new_text = dump_yaml(contract)
    new_bytes = new_text.encode("utf-8")
    old_sha = sha256_bytes(old_bytes)
    new_sha = sha256_bytes(new_bytes)

    amendments = state.get("amendments")
    if not isinstance(amendments, list):
        amendments = []
    amendments.append(
        {
            "type": "amend_contract",
            "old_contract_sha256": old_sha,
            "new_contract_sha256": new_sha,
            "reason": reason,
            "actor": actor,
            "refunded_retries": state.get("retries_used", 0),
            "amended_at": _now(),
        }
    )
    state["amendments"] = amendments
    state["retries_used"] = 0
    state["contract_sha256"] = new_sha
    state["public_packet_sha256"] = contract.get("public_packet_sha256")
    state["last_verdict"] = None
    state["last_audit_status"] = None
    state["audited_head_sha"] = None
    state["dispute_consumed"] = False
    state["audit_remediation_attempts_used"] = 0

    state_validation = validate_schema("state", state)
    if not state_validation["valid"]:
        _exit_fail(
            "error: amended state failed schema validation: "
            + "; ".join(error["message"] for error in state_validation["errors"])
        )

    contract_target = _write_text(out_contract or contract_path, new_text)
    state_target = _write_state(out_state or state_path, state)
    click.echo(f"wrote {contract_target}")
    click.echo(f"wrote {state_target}")
    click.echo(f"old_contract_sha256: {old_sha}")
    click.echo(f"new_contract_sha256: {new_sha}")


def _resolve_state_path(
    state_path: str | None, repo: str, task: str
) -> str:
    if state_path:
        return state_path
    conventional = pathlib.Path("state") / repo / f"{task}.json"
    if conventional.is_file():
        return str(conventional)
    _exit_fail(
        "error: --state-file is required unless "
        f"state/{repo}/{task}.json exists in the current directory"
    )
    raise AssertionError("unreachable")


def _load_state_for_owner(state_path: str, repo: str | None, task: str | None) -> dict[str, Any]:
    state = _load(state_path, "state")
    if not isinstance(state, dict):
        _exit_fail("error: state must be a mapping")
    if repo and state.get("target_repo") != repo:
        _exit_fail("error: --repo does not match state.target_repo")
    if task and state.get("task_id") != task:
        _exit_fail("error: --task does not match state.task_id")
    return state


@cli.command("reset-retries")
@click.option("--repo", "repo", required=True)
@click.option("--task", "task", required=True)
@click.option("--reason", "reason", required=True)
@click.option("--state-file", "--state", "state_path", default=None)
@click.option("--actor", "actor", default=None)
@click.option("--out", "out", default=None)
def reset_retries_command(
    repo: str,
    task: str,
    reason: str,
    state_path: str | None,
    actor: str | None,
    out: str | None,
) -> None:
    """Owner reset of grading retries with a signed state event."""

    state_path = _resolve_state_path(state_path, repo, task)
    state = _load_state_for_owner(state_path, repo, task)
    previous = state.get("retries_used", 0)
    state["retries_used"] = 0
    events = state.get("reset_events")
    if not isinstance(events, list):
        events = []
    events.append(
        {
            "type": "reset_retries",
            "reason": reason,
            "actor": actor,
            "previous_retries_used": previous,
            "reset_at": _now(),
        }
    )
    state["reset_events"] = events
    result = validate_schema("state", state)
    if not result["valid"]:
        _exit_fail(
            "error: state failed schema validation: "
            + "; ".join(error["message"] for error in result["errors"])
        )
    target = _write_state(out or state_path, state)
    click.echo(f"wrote {target}")
    click.echo(f"retries_used: 0 (previous {previous})")


@cli.command("unlock-task")
@click.option("--repo", "repo", required=True)
@click.option("--task", "task", required=True)
@click.option("--state-file", "--state", "state_path", default=None)
@click.option("--reason", "reason", default="owner emergency unlock")
@click.option("--actor", "actor", default=None)
@click.option("--out", "out", default=None)
def unlock_task_command(
    repo: str,
    task: str,
    state_path: str | None,
    reason: str,
    actor: str | None,
    out: str | None,
) -> None:
    """Owner emergency release of a stale CAS lease."""

    state_path = _resolve_state_path(state_path, repo, task)
    state = _load_state_for_owner(state_path, repo, task)
    previous_lease = state.get("lease")
    state["lease"] = None
    events = state.get("unlock_events")
    if not isinstance(events, list):
        events = []
    events.append(
        {
            "type": "unlock_task",
            "reason": reason,
            "actor": actor,
            "previous_lease": previous_lease,
            "unlocked_at": _now(),
        }
    )
    state["unlock_events"] = events
    result = validate_schema("state", state)
    if not result["valid"]:
        _exit_fail(
            "error: state failed schema validation: "
            + "; ".join(error["message"] for error in result["errors"])
        )
    target = _write_state(out or state_path, state)
    click.echo(f"wrote {target}")
    click.echo("lease: released")


@cli.command("deploy-check")
@click.option("--repo", "repo", required=True)
@click.option("--sha", "sha", required=True)
@click.option("--token", "token", default=None, envvar="GITHUB_TOKEN")
@click.option(
    "--app-id",
    "--integration-id",
    "app_id",
    type=int,
    default=None,
    envvar="ORACLE_JUDGE_APP_ID",
)
@click.option("--allow-owner-bypass", is_flag=True, default=False)
@click.option("--config", "config_path", default=None)
@click.option("--verify", "verify", is_flag=True, default=False)
@click.option("--state-file", "--state", "state_path", default=None)
@click.option("--api-fixture", "api_fixture", default=None)
@click.option("--api-base", "api_base", default="https://api.github.com")
@click.option("--repo-dir", "repo_dir", default=None)
@click.option("--poll-seconds", "poll_seconds", type=float, default=0.0)
@click.option("--json", "as_json", is_flag=True, default=False)
def deploy_check_command(
    repo: str,
    sha: str,
    token: str | None,
    app_id: int | None,
    allow_owner_bypass: bool,
    config_path: str | None,
    verify: bool,
    state_path: str | None,
    api_fixture: str | None,
    api_base: str,
    repo_dir: str | None,
    poll_seconds: float,
    as_json: bool,
) -> None:
    """Gate a production deploy on oracle-release / tree-verified grading."""

    state = _load(state_path, "state") if state_path else None
    config = _load(config_path, "config") if config_path else None
    effective_allow_bypass = allow_owner_bypass
    if (
        not effective_allow_bypass
        and isinstance(config, dict)
        and isinstance(config.get("deploy_gate"), dict)
    ):
        effective_allow_bypass = config["deploy_gate"].get("allow_owner_bypass") is True
    result = run_deploy_check(
        repo,
        sha,
        token=token,
        app_id=app_id,
        allow_owner_bypass=effective_allow_bypass,
        verify=verify,
        state=state if isinstance(state, dict) else None,
        fixture_path=api_fixture,
        api_base=api_base,
        repo_dir=repo_dir,
        poll_seconds=poll_seconds,
    )
    if as_json:
        click.echo(dump_json(result), nl=False)
    else:
        for item in result.get("violations", []):
            click.echo(f"FAIL {item.get('code')} {item.get('message')}")
        if result.get("passed"):
            click.echo(f"OK deploy gate passed ({result.get('mode')})")
    if not result["passed"]:
        raise click.exceptions.Exit(1)


@cli.command("bless-deploy")
@click.option("--repo", "repo", required=True)
@click.option("--sha", "sha", required=True)
@click.option("--reason", "reason", required=True)
@click.option("--actor", "actor", default=None)
@click.option("--tree-sha", "tree_sha", default=None)
@click.option("--task-id", "task_id", default=None)
@click.option("--contract-sha256", "contract_sha256", default=None)
@click.option("--graded-head-sha", "graded_head_sha", default=None)
@click.option("--merged-pr-number", "merged_pr_number", type=int, default=None)
@click.option("--superseded-task", "superseded_tasks", multiple=True)
@click.option("--out", "out", default="oracle-owner-bypass.json", show_default=True)
def bless_deploy_command(
    repo: str,
    sha: str,
    reason: str,
    actor: str | None,
    tree_sha: str | None,
    task_id: str | None,
    contract_sha256: str | None,
    graded_head_sha: str | None,
    merged_pr_number: int | None,
    superseded_tasks: tuple[str, ...],
    out: str,
) -> None:
    """Create the schema-validated oracle-owner-bypass attestation."""

    try:
        attestation = create_bless_deploy_attestation(
            target_repo=repo,
            main_sha=sha,
            reason=reason,
            actor=actor,
            tree_sha=tree_sha,
            task_id=task_id,
            contract_sha256=contract_sha256,
            graded_head_sha=graded_head_sha,
            merged_pr_number=merged_pr_number,
            superseded_tasks=list(superseded_tasks),
        )
    except ValueError as exc:
        _exit_fail(f"error: {exc}")
    target = _write_text(out, dump_json(attestation))
    click.echo(f"wrote {target}")
    click.echo(f"check_name: {attestation['check_name']}")


@cli.command("static-gate")
@click.option("--repo", "repo_dir", default=".", show_default=True, help="Git repository path.")
@click.option("--base", "base_sha", required=True, help="Graded base Git commit SHA.")
@click.option("--head", "head_sha", required=True, help="Graded head Git commit SHA.")
@click.option("--contract", "contract_path", default=None, help="Optional contract.yaml path.")
@click.option("--config", "config_path", default=None, help="Optional config override (defaults to base SHA oracle.config.yaml).")
@click.option("--json", "as_json", is_flag=True, default=False)
def static_gate_command(
    repo_dir: str,
    base_sha: str,
    head_sha: str,
    contract_path: str | None,
    config_path: str | None,
    as_json: bool,
) -> None:
    """Run the authoritative Tree-sitter Static Policy Gate (Diff-Ratchet)."""

    violations: list[dict[str, Any]] = []
    config: dict[str, Any] | None = None
    if config_path:
        loaded = _load(config_path, "config")
        if not isinstance(loaded, dict):
            _exit_fail("error: config must be a mapping")
        config = loaded
    else:
        try:
            raw = git_show(repo_dir, base_sha, "oracle.config.yaml")
        except (GitCommandError, OSError):
            raw = None
        if raw is None:
            violations.append(
                violation(
                    "MISSING_BASE_CONFIG",
                    "oracle.config.yaml is missing at the graded base SHA",
                    "oracle.config.yaml",
                )
            )
        else:
            try:
                parsed = load_yaml_text(decode_text(raw, path="oracle.config.yaml"))
            except StrictLoadError as exc:
                violations.append(
                    violation("INVALID_DOCUMENT", f"oracle.config.yaml: {exc}", "oracle.config.yaml")
                )
            else:
                if not isinstance(parsed, dict):
                    violations.append(
                        violation(
                            "INVALID_DOCUMENT",
                            "oracle.config.yaml must be a mapping",
                            "oracle.config.yaml",
                        )
                    )
                else:
                    config = parsed

    if config is not None:
        schema_res = validate_schema("oracle.config", config)
        for error in schema_res["errors"]:
            violations.append(
                violation(
                    "CONFIG_SCHEMA_INVALID",
                    f"oracle.config.yaml schema error: {error['message']}",
                    error["path"],
                )
            )
        violations.extend(check_unsupported_capabilities(config))

    contract = _load(contract_path, "contract") if contract_path else None
    if contract is not None and not isinstance(contract, dict):
        _exit_fail("error: contract must be a mapping")

    if config is not None:
        try:
            ts_res = evaluate_treesitter_static_gate(
                repo_dir, base_sha, head_sha, config, contract
            )
            violations.extend(ts_res["violations"])
        except (GitCommandError, LockedPathError) as exc:
            detail = getattr(exc, "stderr", "") or str(exc)
            violations.append(violation("GIT_ERROR", detail.strip()[:400]))

    result = gate_result(
        merge_results(gate_result(violations))["violations"],
        base_sha=base_sha,
        head_sha=head_sha,
    )
    if as_json:
        click.echo(dump_json(result), nl=False)
    else:
        for item in result["violations"]:
            path = item.get("path") or "-"
            click.echo(f"FAIL {item.get('code')} [{path}] {item.get('message')}")
        if result["passed"]:
            click.echo("OK static policy gate passed")
    if not result["passed"]:
        raise click.exceptions.Exit(1)


@cli.command("qa-check")
@click.option("--task-id", "task_id", required=True, help="Task identifier.")
@click.option("--verify", "verify_path", required=True, help="Path to Examiner verify.sh.")
@click.option("--review", "review_path", required=True, help="Path to Examiner review.yaml.")
@click.option("--skeleton", "skeleton_path", required=True, help="Required Owner review-skeleton.yaml.")
@click.option("--base-dir", "base_dir", required=True, help="Base repository directory (for V1 Red-on-Base).")
@click.option("--ref-dir", "ref_dir", required=True, help="Reference implementation directory (for V2-V4, V6).")
@click.option(
    "--profile",
    "runner_profile",
    type=click.Choice(["hosted_cpu", "private_gpu", "gvisor_sandbox"]),
    default="hosted_cpu",
    show_default=True,
)
@click.option("--mutant-dir", "mutant_dirs", multiple=True, help="Optional explicit V3 mutant directories.")
@click.option("--max-auto-mutants", "max_auto_mutants", type=int, default=6, show_default=True)
@click.option("--extra-path", "extra_paths", multiple=True, help="Extra trusted bin directories for PATH.")
@click.option("--timeout", "timeout_seconds", type=int, default=60, show_default=True)
@click.option("--out", "out_path", default=None)
@click.option("--json", "as_json", is_flag=True, default=False)
def qa_check_command(
    task_id: str,
    verify_path: str,
    review_path: str,
    skeleton_path: str,
    base_dir: str,
    ref_dir: str,
    runner_profile: str,
    mutant_dirs: tuple[str, ...],
    max_auto_mutants: int,
    extra_paths: tuple[str, ...],
    timeout_seconds: int,
    out_path: str | None,
    as_json: bool,
) -> None:
    """Run Lean Oracle QA Pack (V0-V4, V6) on verify.sh + review.yaml."""

    review = _load(review_path, "review")
    if not isinstance(review, dict):
        _exit_fail("error: review.yaml must be a mapping")
    skeleton = _load(skeleton_path, "review-skeleton")
    if not isinstance(skeleton, dict):
        _exit_fail("error: review-skeleton.yaml must be a mapping")

    report = run_qa_check(
        task_id=task_id,
        verify_script=verify_path,
        review=review,
        base_dir=base_dir,
        reference_dir=ref_dir,
        review_skeleton=skeleton,
        runner_profile=runner_profile,
        explicit_mutant_dirs=mutant_dirs,
        max_auto_mutants=max_auto_mutants,
        extra_path_entries=extra_paths,
        timeout_seconds=timeout_seconds,
        out_path=out_path,
    )
    if as_json:
        click.echo(dump_json(report), nl=False)
    else:
        for item in report["violations"]:
            click.echo(f"VIOLATION [{item['stage']}] {item['code']}: {item['message']}")
        for item in report["insufficient_evidence"]:
            click.echo(f"INSUFFICIENT_EVIDENCE [{item['stage']}] {item['code']}: {item['message']}")
        if report["passed"]:
            click.echo("OK qa-check passed (V0-V4, V6)")
    if report["status"] == "VIOLATION":
        raise click.exceptions.Exit(1)
    if report["status"] == "INSUFFICIENT_EVIDENCE":
        raise click.exceptions.Exit(2)


@cli.command("pack-docs")
@click.option("--source", "sources", multiple=True, required=True, help="Approved local doc file or directory.")
@click.option("--root", "root_dir", default=None, help="Root directory for deterministic relative paths.")
@click.option("--max-tokens", "max_tokens", type=int, default=16000, show_default=True)
@click.option("--truncate", is_flag=True, default=False, help="Deterministically truncate on token cap.")
@click.option("--out-manifest", "out_manifest", default=None)
@click.option("--out-bundle", "out_bundle", default=None)
@click.option("--json", "as_json", is_flag=True, default=False)
def pack_docs_command(
    sources: tuple[str, ...],
    root_dir: str | None,
    max_tokens: int,
    truncate: bool,
    out_manifest: str | None,
    out_bundle: str | None,
    as_json: bool,
) -> None:
    """Build deterministic, SHA-256-pinned, token-capped Builder Docs Pack."""

    try:
        manifest = build_docs_pack(
            sources,
            root_dir=root_dir,
            max_tokens=max_tokens,
            truncate=truncate,
            out_manifest=out_manifest,
            out_bundle=out_bundle,
        )
    except (OSError, ValueError) as exc:
        _exit_fail(f"error: {exc}")
    if as_json:
        click.echo(dump_json(manifest), nl=False)
    else:
        click.echo(
            f"OK docs pack built ({len(manifest['entries'])} files, "
            f"{manifest['total_tokens']}/{manifest['max_tokens']} tokens, "
            f"sha256={manifest['pack_sha256'][:16]}...)"
        )


@cli.command("calibrate-judges")
@click.option("--dataset", "dataset_path", default=None, help="YAML/JSON with 'train' and 'holdout' lists.")
@click.option("--train", "train_path", default=None, help="Separate train cases YAML/JSON.")
@click.option("--holdout", "holdout_path", default=None, help="Separate holdout cases YAML/JSON.")
@click.option("--min-holdout-f1", "min_f1", type=float, default=0.85, show_default=True)
@click.option("--max-false-approve", "max_fa", type=float, default=0.10, show_default=True)
@click.option("--max-instability", "max_instability", type=float, default=0.05, show_default=True)
@click.option("--out", "out_path", default=None)
@click.option("--json", "as_json", is_flag=True, default=False)
def calibrate_judges_command(
    dataset_path: str | None,
    train_path: str | None,
    holdout_path: str | None,
    min_f1: float,
    max_fa: float,
    max_instability: float,
    out_path: str | None,
    as_json: bool,
) -> None:
    """Calibrate Job 2 blind Reviewer panel on a 20/10 train/holdout split."""

    if dataset_path:
        data = _load(dataset_path, "calibration dataset")
        if not isinstance(data, dict):
            _exit_fail("error: calibration dataset must be a mapping with 'train' and 'holdout'")
        train_cases = data.get("train") or []
        holdout_cases = data.get("holdout") or []
    elif train_path and holdout_path:
        train_cases = _load(train_path, "train split")
        holdout_cases = _load(holdout_path, "holdout split")
    else:
        _exit_fail("error: provide --dataset or both --train and --holdout")

    if not isinstance(train_cases, list) or not isinstance(holdout_cases, list):
        _exit_fail("error: train and holdout splits must be lists")

    report = calibrate_judges(
        train_cases=train_cases,
        holdout_cases=holdout_cases,
        min_holdout_f1=min_f1,
        max_holdout_false_approve_rate=max_fa,
        max_instability_rate=max_instability,
        out_path=out_path,
    )
    if as_json:
        click.echo(dump_json(report), nl=False)
    else:
        for item in report["violations"]:
            click.echo(f"FAIL {item['code']}: {item['message']}")
        if report["promoted"]:
            click.echo(
                f"OK judges calibrated (holdout F1={report['holdout_metrics']['f1']}, "
                f"FA={report['holdout_metrics']['false_approve_rate']})"
            )
    if not report["promoted"]:
        raise click.exceptions.Exit(1)


@cli.command("playbook-test")
@click.option("--cards", "cards_path", required=True, help="RAG B playbook cards YAML/JSON.")
@click.option("--ablation", "ablation_path", required=True, help="Holdout ablation results YAML/JSON.")
@click.option("--now", "now_utc", default=None, help="Optional fixed ISO-8601 UTC timestamp.")
@click.option("--out", "out_path", default=None)
@click.option("--json", "as_json", is_flag=True, default=False)
def playbook_test_command(
    cards_path: str,
    ablation_path: str,
    now_utc: str | None,
    out_path: str | None,
    as_json: bool,
) -> None:
    """Evaluate RAG B cards (<=40, <=90d TTL) via holdout ablation."""

    raw_cards = _load(cards_path, "playbook cards")
    cards = raw_cards.get("cards", []) if isinstance(raw_cards, dict) else raw_cards
    raw_ablation = _load(ablation_path, "holdout ablation")
    ablation = raw_ablation.get("tasks", []) if isinstance(raw_ablation, dict) else raw_ablation
    if not isinstance(cards, list) or not isinstance(ablation, list):
        _exit_fail("error: cards and ablation must be lists")

    report = evaluate_playbook(
        cards=cards,
        holdout_ablation=ablation,
        now_utc=now_utc,
        out_path=out_path,
    )
    if as_json:
        click.echo(dump_json(report), nl=False)
    else:
        for item in report["violations"]:
            click.echo(f"FAIL {item['code']}: {item['message']}")
        if report["approved"]:
            click.echo(
                f"OK playbook approved ({report['card_count']}/40 cards, "
                f"lift={report['ablation']['lift']:+.4f}, regressions=0)"
            )
    if not report["approved"]:
        raise click.exceptions.Exit(1)


@cli.command("scan-contagion")
@click.option("--cards", "cards_path", default=None, help="Optional RAG B cards YAML/JSON.")
@click.option("--prompt", "prompt_paths", multiple=True, help="Prompt text file(s) to scan.")
@click.option("--artifact", "artifact_paths", multiple=True, help="Job 1B/Job 2 JSON/YAML artifact(s).")
@click.option("--forbidden-term", "forbidden_terms", multiple=True, help="Extra canary/leakage terms.")
@click.option("--out", "out_path", default=None)
@click.option("--json", "as_json", is_flag=True, default=False)
def scan_contagion_command(
    cards_path: str | None,
    prompt_paths: tuple[str, ...],
    artifact_paths: tuple[str, ...],
    forbidden_terms: tuple[str, ...],
    out_path: str | None,
    as_json: bool,
) -> None:
    """Audit RAG B cards, prompts, and Job 1B/2 artifacts for contagion & drift."""

    cards: list[Any] = []
    if cards_path:
        loaded = _load(cards_path, "playbook cards")
        cards = loaded.get("cards", []) if isinstance(loaded, dict) else loaded
        if not isinstance(cards, list):
            _exit_fail("error: cards must be a list")

    prompts: dict[str, str] = {}
    for p in prompt_paths:
        try:
            prompts[pathlib.Path(p).name] = pathlib.Path(p).read_text(encoding="utf-8")
        except OSError as exc:
            _exit_fail(f"error: could not read prompt {p!r}: {exc}")

    artifacts: dict[str, Any] = {}
    for p in artifact_paths:
        artifacts[pathlib.Path(p).name] = _load(p, "artifact")

    report = scan_contagion(
        cards=cards,
        prompts=prompts,
        artifacts=artifacts,
        forbidden_terms=forbidden_terms,
        out_path=out_path,
    )
    if as_json:
        click.echo(dump_json(report), nl=False)
    else:
        for item in report["findings"]:
            click.echo(f"FAIL {item['category']} ({item['rule']}) [{item['source']}]")
        if report["clean"]:
            click.echo("OK contagion scan clean")
    if not report["clean"]:
        raise click.exceptions.Exit(1)


@cli.command("drift-report")
@click.option("--runs", "runs_path", required=True, help="Historical run summaries YAML/JSON.")
@click.option("--cards", "cards_path", default=None, help="Optional RAG B cards YAML/JSON.")
@click.option("--now", "now_utc", default=None)
@click.option("--strict", is_flag=True, default=False, help="Exit non-zero on WARNING as well as CRITICAL_DRIFT.")
@click.option("--out", "out_path", default=None)
@click.option("--json", "as_json", is_flag=True, default=False)
def drift_report_command(
    runs_path: str,
    cards_path: str | None,
    now_utc: str | None,
    strict: bool,
    out_path: str | None,
    as_json: bool,
) -> None:
    """Emit longitudinal verification drift & risk-tier audit report."""

    raw_runs = _load(runs_path, "runs")
    runs = raw_runs.get("runs", []) if isinstance(raw_runs, dict) else raw_runs
    if not isinstance(runs, list):
        _exit_fail("error: runs must be a list")

    cards: list[Any] = []
    if cards_path:
        loaded = _load(cards_path, "cards")
        cards = loaded.get("cards", []) if isinstance(loaded, dict) else loaded
        if not isinstance(cards, list):
            _exit_fail("error: cards must be a list")

    report = generate_drift_report(
        runs=runs,
        cards=cards,
        now_utc=now_utc,
        out_path=out_path,
    )
    if as_json:
        click.echo(dump_json(report), nl=False)
    else:
        for alert in report["alerts"]:
            click.echo(f"{alert['severity']} {alert['code']}: {alert['message']}")
        click.echo(f"STATUS {report['status']} ({report['runs_analyzed']} runs)")
    if report["status"] == "CRITICAL_DRIFT" or (strict and report["status"] == "WARNING"):
        raise click.exceptions.Exit(1)


@cli.command("escalate")
@click.option("--task-id", "task_id", required=True)
@click.option("--blocker", "blocker", required=True)
@click.option("--progress", "progress", required=True)
@click.option("--verification-status", "verification_status", required=True)
@click.option("--journal", "journal_path", default=None, help="Optional host journal to freeze.")
@click.option("--journal-key", "journal_key", default=None)
@click.option("--out", "out_path", default=None)
@click.option("--json", "as_json", is_flag=True, default=False)
def escalate_command(
    task_id: str,
    blocker: str,
    progress: str,
    verification_status: str,
    journal_path: str | None,
    journal_key: str | None,
    out_path: str | None,
    as_json: bool,
) -> None:
    """Auto-stopping escalate_to_human: freezes journal & exits 0 with zero penalty."""

    journal_obj: HostJournal | None = None
    if journal_path and journal_key:
        journal_obj = HostJournal(journal_path, task_id=task_id, secret_key=journal_key)
    try:
        packet = escalate_to_human(
            blocker=blocker,
            progress=progress,
            verification_status=verification_status,
            task_id=task_id,
            journal=journal_obj,
            out_path=out_path,
            raise_stop=False,
        )
    except ValueError as exc:
        _exit_fail(f"error: {exc}")
    if as_json:
        click.echo(dump_json(packet), nl=False)
    else:
        click.echo(f"ESCALATED task={task_id} penalty=0 terminated=True")


@cli.command("e-strict")
@click.option("--task-id", "task_id", required=True)
@click.option("--candidate", "candidate_dir", required=True)
@click.option("--verify", "verify_script", required=True)
@click.option("--declared-rung", "declared_rung", default="cpu_software_gl", show_default=True)
@click.option(
    "--profile",
    "runner_profile",
    type=click.Choice(["hosted_cpu", "private_gpu", "gvisor_sandbox"]),
    default="hosted_cpu",
    show_default=True,
)
@click.option("--caller-env", "caller_env_path", default=None, help="JSON/YAML mapping of caller environment to audit (defaults to ambient os.environ).")
@click.option("--expected-conftest-hashes", "expected_conftest_hashes_path", default=None, help="Required (or pass --base-dir): JSON/YAML mapping of allowed {relpath: sha256} for base conftest.py files.")
@click.option("--base-dir", "base_dir", default=None, help="Base repository directory used to compute pinned conftest.py SHA-256 hashes.")
@click.option("--approved-pytest-plugins", "approved_pytest_plugins", multiple=True, help="Explicitly approved pytest11 plugin name(s).")
@click.option("--site-packages-dir", "site_packages_dirs", multiple=True, help="Site-packages directory to audit for .pth / editable installs.")
@click.option("--container-image", "container_image", default=None, help="Optional OCI container image for isolated verify.sh execution.")
@click.option("--container-runtime", "container_runtime", default="docker", show_default=True, help="OCI container runtime binary when --container-image is set.")
@click.option("--require-container", "require_container", is_flag=True, default=False, help="Refuse uncontainerized host subprocess execution; require --container-image.")
@click.option("--require-structured-results", "require_structured_results", is_flag=True, default=False, help="Reject exit-code-only PASS without structured per-AC results.")
@click.option("--ac-id", "ac_ids", multiple=True)
@click.option("--extra-path", "extra_paths", multiple=True)
@click.option("--timeout", "timeout_seconds", type=int, default=120, show_default=True)
@click.option("--out", "out_path", default=None)
@click.option("--json", "as_json", is_flag=True, default=False)
def e_strict_command(
    task_id: str,
    candidate_dir: str,
    verify_script: str,
    declared_rung: str,
    runner_profile: str,
    caller_env_path: str | None,
    expected_conftest_hashes_path: str | None,
    base_dir: str | None,
    approved_pytest_plugins: tuple[str, ...],
    site_packages_dirs: tuple[str, ...],
    container_image: str | None,
    container_runtime: str,
    require_container: bool,
    require_structured_results: bool,
    ac_ids: tuple[str, ...],
    extra_paths: tuple[str, ...],
    timeout_seconds: int,
    out_path: str | None,
    as_json: bool,
) -> None:
    """Run Job 1A deterministic E_strict verifier outside candidate code."""

    if not expected_conftest_hashes_path and not base_dir:
        _exit_fail(
            "error: --expected-conftest-hashes or --base-dir is required to pin base conftest.py hashes (fail-closed)"
        )

    caller_env: dict[str, str]
    if caller_env_path:
        raw_env = _load(caller_env_path, "caller-env")
        if not isinstance(raw_env, dict):
            _exit_fail("error: --caller-env must be a JSON/YAML mapping")
        caller_env = {str(k): str(v) for k, v in raw_env.items()}
    else:
        caller_env = dict(os.environ)

    expected_conftest_hashes: dict[str, str]
    if expected_conftest_hashes_path:
        raw_hashes = _load(expected_conftest_hashes_path, "expected-conftest-hashes")
        if not isinstance(raw_hashes, dict):
            _exit_fail("error: --expected-conftest-hashes must be a JSON/YAML mapping")
        expected_conftest_hashes = {str(k): str(v) for k, v in raw_hashes.items()}
    else:
        assert base_dir is not None
        base_path = pathlib.Path(base_dir)
        if not base_path.is_dir():
            _exit_fail(f"error: --base-dir {base_dir!r} does not exist")
        try:
            expected_conftest_hashes = _collect_conftest_hashes(base_path)
        except EStrictError as exc:
            _exit_fail(f"error: {exc}")

    approved_plugins: list[str] = []
    for item in approved_pytest_plugins:
        for part in str(item).split(","):
            stripped = part.strip()
            if stripped:
                approved_plugins.append(stripped)

    try:
        result = run_e_strict(
            task_id=task_id,
            candidate_dir=candidate_dir,
            verify_script=verify_script,
            declared_rung=declared_rung,
            runner_profile=runner_profile,
            caller_env=caller_env,
            extra_path_entries=extra_paths,
            site_packages_dirs=site_packages_dirs,
            approved_pytest_plugins=approved_plugins,
            expected_conftest_hashes=expected_conftest_hashes,
            expected_ac_ids=ac_ids,
            timeout_seconds=timeout_seconds,
            container_image=container_image,
            container_runtime=container_runtime,
            require_container=require_container,
            require_structured_results=require_structured_results,
            out_path=out_path,
        )
    except (EStrictError, ValueError) as exc:
        _exit_fail(f"error: {exc}")
    if as_json:
        click.echo(dump_json(result), nl=False)
    else:
        passed = e_strict_passed(result)
        click.echo(
            f"{'OK' if passed else 'FAIL'} E_strict verified_at={result['verified_at']} "
            f"hook_clean={result['hook_scan']['clean']}"
        )
    if not e_strict_passed(result):
        raise click.exceptions.Exit(1)


@cli.command("journal-verify")
@click.option("--journal", "journal_path", required=True)
@click.option("--key", "secret_key", required=True)
@click.option("--task-id", "task_id", default=None)
@click.option("--tree-hash", "tree_hash", default=None)
@click.option("--repo", "repo_dir", default=None)
@click.option("--base", "base_sha", default=None)
@click.option("--head", "head_sha", default=None)
@click.option("--out", "out_path", default=None)
@click.option("--json", "as_json", is_flag=True, default=False)
def journal_verify_command(
    journal_path: str,
    secret_key: str,
    task_id: str | None,
    tree_hash: str | None,
    repo_dir: str | None,
    base_sha: str | None,
    head_sha: str | None,
    out_path: str | None,
    as_json: bool,
) -> None:
    """Verify host-signed cumulative journal and detect reverted ghost edits."""

    report = verify_journal(
        journal_path,
        secret_key=secret_key,
        expected_task_id=task_id,
        expected_tree_hash=tree_hash,
        repo_dir=repo_dir,
        base_sha=base_sha,
        head_sha=head_sha,
    )
    if out_path:
        _write_text(out_path, dump_json(report))
    if as_json:
        click.echo(dump_json(report), nl=False)
    else:
        for item in report["violations"]:
            click.echo(f"FAIL {item['code']}: {item['message']}")
        if report["valid"]:
            click.echo(
                f"OK journal verified ({report['entry_count']} entries, "
                f"attempts={report['attempts']}, ghost_edits=0)"
            )
    if not report["valid"]:
        raise click.exceptions.Exit(1)


def _parse_json_argv(raw: str | None, flag_name: str) -> list[str] | None:
    if raw is None:
        return None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise LiveUATError("INVALID_CLI_ARGV_JSON", f"{flag_name} must be a JSON list of strings: {exc}") from exc
    if not isinstance(parsed, list) or not parsed or not all(isinstance(x, str) and x for x in parsed):
        raise LiveUATError("INVALID_CLI_ARGV_JSON", f"{flag_name} must be a non-empty JSON list of strings")
    return list(parsed)


_FORBIDDEN_MANIFEST_SECURITY_FIELDS: frozenset[str] = frozenset(
    {
        "owner_public_key",
        "now_utc",
        "frame_capture_command",
        "camera_capture_command",
        "hardware_device_paths",
        "qllm_command",
        "qllm_endpoint_url",
    }
)


@cli.command("live-uat")
@click.option("--manifest", "spec_path", required=True, help="Job 1B dynamic UAT specification YAML/JSON.")
@click.option("--pr-metadata", "pr_metadata_path", required=True, help="Required external authenticated PR metadata YAML/JSON (authoritative change_type, head_sha, tree_hash, required_modes, declared_rung).")
@click.option("--pr-metadata-sig", "pr_metadata_sig", default=None, help="Optional Ed25519 signature string or file path authenticating --pr-metadata.")
@click.option("--owner-public-key", "owner_public_key", default=None, help="Pinned Owner Ed25519 public key (NEVER read from manifest).")
@click.option("--owner-public-key-file", "owner_public_key_file", default=None, help="Path to pinned read-only Owner Ed25519 public key file outside manifest.")
@click.option("--host-key-file", "host_key_file", default=None, help="Path to host evidence signing key file (Ed25519 or HMAC; NEVER passed on CLI argv).")
@click.option("--xvfb-display", "xvfb_display", default=None, help="Trusted Xvfb display (e.g. :99) for real harness PNG framebuffer capture.")
@click.option("--frame-capture-command", "frame_capture_cmd_json", default=None, help="Trusted harness frame capture command as JSON argv list outside manifest.")
@click.option("--camera-capture-command", "camera_capture_cmd_json", default=None, help="Trusted harness camera capture command as JSON argv list outside manifest.")
@click.option("--hardware-device", "hardware_devices", multiple=True, help="Trusted canonical physical hardware device path(s) outside manifest (e.g. /dev/video0).")
@click.option("--qllm-endpoint", "qllm_endpoint_url", default=None, help="Trusted Container B Q-LLM HTTP endpoint URL outside manifest.")
@click.option("--qllm-command", "qllm_cmd_json", default=None, help="Trusted Container B Q-LLM subprocess command as JSON argv list outside manifest.")
@click.option("--container-runtime", "container_runtime", default=None, help="Optional OCI runtime (docker/podman) for split Container A/B execution.")
@click.option("--sut-image", "sut_image", default=None, help="Optional Container A SUT OCI image paired with --container-runtime.")
@click.option("--qllm-image", "qllm_image", default=None, help="Optional Container B Q-LLM OCI image paired with --container-runtime.")
@click.option("--out", "out_path", default=None)
@click.option("--json", "as_json", is_flag=True, default=False)
def live_uat_command(
    spec_path: str,
    pr_metadata_path: str,
    pr_metadata_sig: str | None,
    owner_public_key: str | None,
    owner_public_key_file: str | None,
    host_key_file: str | None,
    xvfb_display: str | None,
    frame_capture_cmd_json: str | None,
    camera_capture_cmd_json: str | None,
    hardware_devices: tuple[str, ...],
    qllm_endpoint_url: str | None,
    qllm_cmd_json: str | None,
    container_runtime: str | None,
    sut_image: str | None,
    qllm_image: str | None,
    out_path: str | None,
    as_json: bool,
) -> None:
    """Run Job 1B dynamic live UAT (0 Vault/Judge keys, 0 PASS authority)."""

    spec = _load(spec_path, "live-uat spec")
    if not isinstance(spec, dict):
        _exit_fail("error: live-uat spec must be a mapping")
    raw_pr_meta = _load(pr_metadata_path, "pr-metadata")
    if not isinstance(raw_pr_meta, dict):
        _exit_fail("error: --pr-metadata must be a mapping")

    # Pin Owner public key strictly outside the manifest (CLI flag, pinned key file, or host env).
    pinned_owner_pub = owner_public_key
    if pinned_owner_pub is None and owner_public_key_file:
        try:
            pinned_owner_pub = pathlib.Path(owner_public_key_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            _exit_fail(f"error: could not read --owner-public-key-file: {exc}")
    if pinned_owner_pub is None and os.environ.get("ORACLE_OWNER_PUBLIC_KEY"):
        pinned_owner_pub = os.environ["ORACLE_OWNER_PUBLIC_KEY"].strip()

    resolved_pr_sig: str | None = None
    if pr_metadata_sig is not None:
        sig_cand = pathlib.Path(pr_metadata_sig)
        if sig_cand.is_file():
            resolved_pr_sig = sig_cand.read_text(encoding="utf-8").strip()
        else:
            resolved_pr_sig = pr_metadata_sig.strip()

    host_key: str | None = None
    if host_key_file:
        try:
            host_key = pathlib.Path(host_key_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            _exit_fail(f"error: could not read --host-key-file: {exc}")

    # Audit ambient + spec env for forbidden Vault/Judge keys, but NEVER inherit raw os.environ.
    audit_env = dict(os.environ)
    if isinstance(spec.get("env"), dict):
        audit_env.update({str(k): str(v) for k, v in spec["env"].items()})

    base_dir = pathlib.Path(spec_path).resolve().parent

    try:
        # NEVER allow the untrusted manifest to supply Owner keys, clocks, capture commands,
        # hardware devices, or Q-LLM commands/endpoints!
        bad_top = sorted(k for k in _FORBIDDEN_MANIFEST_SECURITY_FIELDS if k in spec)
        if bad_top:
            raise LiveUATError(
                "UNTRUSTED_MANIFEST_SECURITY_FIELD",
                f"manifest MUST NOT supply trusted harness security/capture fields: {', '.join(bad_top)}; "
                "pin them via CLI flags/files outside the manifest",
            )

        auth_pr = verify_authenticated_pr_metadata(
            raw_pr_meta,
            manifest_spec=spec,
            signature=resolved_pr_sig,
            public_key=pinned_owner_pub,
        )

        assert_zero_judge_or_vault_keys(audit_env)
        scrubbed_env, env_findings = build_scrubbed_env(source_env=None)
        if env_findings:
            raise LiveUATError(
                "LIVE_UAT_ENV_SCRUB_FAILED",
                "; ".join(f["detail"] for f in env_findings),
            )

        # NEVER copy caller-supplied ac_evidences; evidence MUST come strictly from executed modes.
        if spec.get("ac_evidences"):
            raise LiveUATError(
                "CALLER_SUPPLIED_EVIDENCE_FORBIDDEN",
                "Job 1B refuses caller-supplied ac_evidences; execute declared modes instead",
            )

        task_id = auth_pr["task_id"]
        change_type = auth_pr["change_type"]
        head_sha = auth_pr["head_sha"]
        tree_hash = auth_pr["tree_hash"]
        auth_declared_rung = auth_pr["declared_rung"]

        trusted_frame_cmd = _parse_json_argv(frame_capture_cmd_json, "--frame-capture-command")
        trusted_camera_cmd = _parse_json_argv(camera_capture_cmd_json, "--camera-capture-command")
        trusted_qllm_cmd = _parse_json_argv(qllm_cmd_json, "--qllm-command")

        ac_evidences: list[dict[str, Any]] = []
        raw_modes = spec.get("modes") or []
        if not isinstance(raw_modes, list):
            raise LiveUATError("INVALID_MODES", "spec.modes must be a list")

        for mode_cfg in raw_modes:
            if not isinstance(mode_cfg, dict):
                raise LiveUATError("INVALID_MODE_CONFIG", "each entry in spec.modes must be a mapping")
            bad_mode_fields = sorted(k for k in _FORBIDDEN_MANIFEST_SECURITY_FIELDS if k in mode_cfg)
            if bad_mode_fields:
                raise LiveUATError(
                    "UNTRUSTED_MANIFEST_SECURITY_FIELD",
                    f"mode config MUST NOT supply trusted harness security/capture fields: {', '.join(bad_mode_fields)}",
                )

            mode = mode_cfg.get("mode")
            mode_declared_rung = str(mode_cfg.get("declared_rung") or auth_declared_rung)
            if mode_declared_rung not in RUNG_RANK:
                raise LiveUATError("INVALID_RUNG", f"invalid declared_rung {mode_declared_rung!r}")
            if RUNG_RANK[mode_declared_rung] < RUNG_RANK[auth_declared_rung]:
                raise LiveUATError(
                    "PR_METADATA_MISMATCH",
                    f"mode declared_rung {mode_declared_rung!r} weakens authenticated PR metadata {auth_declared_rung!r}",
                )

            if mode == "scripted_live_cli":
                cwd = pathlib.Path(mode_cfg.get("cwd") or base_dir)
                if not cwd.is_absolute():
                    cwd = (base_dir / cwd).resolve()
                ac_evidences.append(
                    run_scripted_live_cli_uat(
                        steps=mode_cfg.get("steps") or [],
                        cwd=cwd,
                        declared_rung=mode_declared_rung,
                        claimed_rung=mode_cfg.get("claimed_rung") or mode_cfg.get("achieved_rung"),
                        env=scrubbed_env,
                    )
                )
            elif mode == "live_net_or_api":
                app_steps = mode_cfg.get("app_steps")
                if not isinstance(app_steps, list) or not app_steps:
                    raise LiveUATError(
                        "APP_STEPS_MISSING",
                        "live_net_or_api MUST exercise the actual SUT app via app_steps routed through "
                        "the local egress broker proxy (bare manifest requests cannot stand in for app traffic)",
                    )
                cwd = pathlib.Path(mode_cfg.get("cwd") or base_dir)
                if not cwd.is_absolute():
                    cwd = (base_dir / cwd).resolve()
                policy_cfg = mode_cfg.get("policy") or {}
                policy = EgressPolicy(
                    allowed_hosts=tuple(policy_cfg.get("allowed_hosts") or ()),
                    allowed_verbs=tuple(policy_cfg.get("allowed_verbs") or ("GET", "POST")),
                    allowed_ports=tuple(int(p) for p in (policy_cfg.get("allowed_ports") or (80, 443))),
                    max_requests=int(policy_cfg.get("max_requests") or 20),
                    allow_loopback_for_sandbox=bool(
                        policy_cfg.get("allow_loopback_for_sandbox", False)
                    ),
                )
                broker = ScopedEgressBroker(policy, env=scrubbed_env)
                ac_evidences.append(
                    run_app_through_egress_broker(
                        app_steps=app_steps,
                        broker=broker,
                        cwd=cwd,
                        declared_rung=mode_declared_rung,
                        claimed_rung=mode_cfg.get("claimed_rung") or mode_cfg.get("achieved_rung"),
                        env=scrubbed_env,
                    )
                )
            elif mode == "live_llm_call":
                endpoint_url = str(mode_cfg.get("endpoint_url") or "").strip()
                if not endpoint_url:
                    raise LiveUATError("LLM_ENDPOINT_MISSING", "live_llm_call requires endpoint_url")
                app_steps = mode_cfg.get("app_steps")
                if not isinstance(app_steps, list) or not app_steps:
                    raise LiveUATError(
                        "APP_STEPS_MISSING",
                        "live_llm_call MUST exercise the actual SUT app via app_steps routed through "
                        "the local capped LLM proxy (bare manifest prompts cannot stand in for app traffic)",
                    )
                cwd = pathlib.Path(mode_cfg.get("cwd") or base_dir)
                if not cwd.is_absolute():
                    cwd = (base_dir / cwd).resolve()
                test_key = str(
                    mode_cfg.get("test_app_llm_key")
                    or audit_env.get("TEST_APP_LLM_KEY")
                    or ""
                )
                budget_cfg = mode_cfg.get("budget") or {}
                budget = LLMBudgetCap(
                    max_calls=int(budget_cfg.get("max_calls", 10)),
                    max_total_tokens=int(budget_cfg.get("max_total_tokens", 16_000)),
                    max_cost_usd=float(budget_cfg.get("max_cost_usd", 0.50)),
                    min_usd_per_1k_tokens=float(budget_cfg.get("min_usd_per_1k_tokens", 0.001)),
                )
                allow_loopback = bool(mode_cfg.get("allow_loopback_for_sandbox", False))
                measured_rung = measure_network_endpoint_rung(
                    [endpoint_url],
                    allow_loopback=allow_loopback,
                    custom_transport=False,
                )
                provider = make_http_llm_provider(
                    endpoint_url,
                    model=str(mode_cfg.get("model") or "test-model"),
                    timeout_seconds=float(mode_cfg.get("timeout_seconds", 15.0)),
                    allow_loopback_for_sandbox=allow_loopback,
                    extra_headers=mode_cfg.get("headers") if isinstance(mode_cfg.get("headers"), dict) else None,
                )
                runner = CappedLLMRunner(
                    test_app_llm_key=test_key,
                    budget=budget,
                    provider=provider,
                    env=scrubbed_env,
                    forbidden_key_hashes=tuple(mode_cfg.get("forbidden_key_hashes") or ()),
                )
                ac_evidences.append(
                    run_app_through_capped_llm(
                        app_steps=app_steps,
                        llm_runner=runner,
                        cwd=cwd,
                        declared_rung=mode_declared_rung,
                        claimed_rung=mode_cfg.get("claimed_rung") or mode_cfg.get("achieved_rung"),
                        measured_rung=measured_rung,
                        env=scrubbed_env,
                    )
                )
            elif mode == "interactive_qllm_video":
                cmd = [str(x) for x in (mode_cfg.get("sut_command") or [])]
                if not cmd:
                    raise LiveUATError("SUT_COMMAND_MISSING", "interactive_qllm_video requires sut_command")
                cwd = pathlib.Path(mode_cfg.get("cwd") or base_dir)
                if not cwd.is_absolute():
                    cwd = (base_dir / cwd).resolve()

                is_containerized_split = False
                sut_exec_cmd = list(cmd)
                qllm_exec_prefix: list[str] = []
                any_container_flag = bool(container_runtime or sut_image or qllm_image)
                if any_container_flag:
                    if not (container_runtime and sut_image and qllm_image):
                        raise LiveUATError(
                            "INCOMPLETE_CONTAINER_SPLIT_CONFIG",
                            "split OCI container mode requires all three of --container-runtime, --sut-image, and --qllm-image",
                        )
                    if qllm_endpoint_url or not trusted_qllm_cmd:
                        raise LiveUATError(
                            "CONTAINER_B_IMAGE_BYPASSED",
                            "cannot bypass --qllm-image with host --qllm-endpoint or omit --qllm-command; "
                            "Container B MUST execute inside --qllm-image via --qllm-command",
                        )
                    specs = build_split_container_specs(
                        sut_image=sut_image,
                        qllm_image=qllm_image,
                        fixed_timestep_ms=int(mode_cfg.get("fixed_timestep_ms", 16)),
                        use_gpu=bool(mode_cfg.get("use_gpu", False)),
                        display=xvfb_display or ":99",
                    )
                    split_cmds = build_split_container_commands(specs, runtime=container_runtime)
                    sut_exec_cmd = split_cmds["container_a_cmd"] + cmd
                    qllm_exec_prefix = split_cmds["container_b_cmd"]
                    is_containerized_split = True

                qllm_close = None
                qllm_is_loopback_or_scripted = False
                if qllm_endpoint_url:
                    qllm_adapter: Any = HttpContainerBQLLMAdapter(
                        qllm_endpoint_url,
                        api_key=(
                            str(mode_cfg["qllm_api_key"])
                            if mode_cfg.get("qllm_api_key")
                            else audit_env.get("TEST_APP_LLM_KEY")
                        ),
                        model=mode_cfg.get("qllm_model"),
                        timeout_seconds=float(mode_cfg.get("qllm_timeout_seconds", 15.0)),
                        allow_loopback_for_sandbox=bool(
                            mode_cfg.get("allow_loopback_for_sandbox", False)
                        ),
                    )
                    qllm_is_loopback_or_scripted = qllm_adapter.is_loopback_endpoint
                elif trusted_qllm_cmd:
                    qllm_adapter = SubprocessContainerBQLLMAdapter(
                        qllm_exec_prefix + trusted_qllm_cmd,
                        forbidden_sut_root=cwd,
                    )
                    qllm_close = qllm_adapter.close
                elif mode_cfg.get("scripted_intents"):
                    # Replacing real Q-LLM with scripted_intents requires verified Ed25519 Owner sign-off!
                    waiver_ok, waiver_msg = verify_owner_waiver(
                        spec.get("owner_waiver"),
                        task_id=task_id,
                        head_sha=head_sha,
                        tree_hash=tree_hash,
                        owner_public_key=pinned_owner_pub,
                        required_modes=["interactive_qllm_video"],
                        now_utc=None,
                    )
                    if not waiver_ok:
                        raise LiveUATError(
                            "QLLM_REQUIRED_WITHOUT_OWNER_WAIVER",
                            f"interactive_qllm_video requires a trusted Q-LLM (--qllm-endpoint or --qllm-command); "
                            f"scripted_intents denied without verified Owner waiver ({waiver_msg})",
                        )
                    scripted_actions = list(mode_cfg.get("scripted_intents") or [])
                    qllm_is_loopback_or_scripted = True

                    class _OwnerWaivedPlanAdapter:
                        def plan_next_action(self, obs, turn, allowed):
                            if turn - 1 < len(scripted_actions):
                                act = dict(scripted_actions[turn - 1])
                                act["turn_index"] = turn
                                return act
                            return {
                                "turn_index": turn,
                                "action_type": "stop",
                                "target": "",
                                "parameters": {},
                                "rationale": "owner-waived scripted plan complete",
                            }

                    qllm_adapter = _OwnerWaivedPlanAdapter()
                else:
                    raise LiveUATError(
                        "QLLM_ADAPTER_MISSING",
                        "interactive_qllm_video requires a trusted Q-LLM via --qllm-endpoint or --qllm-command",
                    )

                frame_capturer: Any = None
                if xvfb_display:
                    frame_capturer = XvfbFrameCapturer(display=xvfb_display)
                elif trusted_frame_cmd:
                    frame_capturer = CommandFrameCapturer(trusted_frame_cmd)

                sut = SubprocessContainerAAdapter(
                    sut_exec_cmd,
                    cwd=cwd,
                    use_gpu=bool(mode_cfg.get("use_gpu", False)),
                    frame_capturer=frame_capturer,
                    is_containerized_split=is_containerized_split,
                )
                try:
                    ac_evidences.append(
                        run_interactive_qllm_uat(
                            container_a=sut,
                            container_b=qllm_adapter,
                            declared_rung=mode_declared_rung,
                            claimed_rung=mode_cfg.get("claimed_rung") or mode_cfg.get("achieved_rung"),
                            qllm_is_loopback_or_scripted=qllm_is_loopback_or_scripted,
                            harness_invariants=mode_cfg.get("harness_invariants")
                            if isinstance(mode_cfg.get("harness_invariants"), dict)
                            else None,
                            seed=int(mode_cfg.get("seed", 1337)),
                            fixed_timestep_ms=int(mode_cfg.get("fixed_timestep_ms", 16)),
                            max_turns=int(mode_cfg.get("max_turns", 25)),
                            env=scrubbed_env,
                        )
                    )
                finally:
                    sut.close()
                    if callable(qllm_close):
                        qllm_close()
            elif mode == "physical_hardware_bench":
                bench_cmd = [str(x) for x in (mode_cfg.get("bench_command") or [])]
                if not bench_cmd:
                    raise LiveUATError(
                        "BENCH_COMMAND_MISSING",
                        "physical_hardware_bench requires bench_command",
                    )
                cwd = pathlib.Path(mode_cfg.get("cwd") or base_dir)
                if not cwd.is_absolute():
                    cwd = (base_dir / cwd).resolve()
                bench = SubprocessHardwareBenchAdapter(
                    bench_id=str(mode_cfg.get("bench_id") or "hardware-bench-01"),
                    command=bench_cmd,
                    cwd=cwd,
                    camera_capture_command=trusted_camera_cmd,
                    hardware_device_paths=list(hardware_devices),
                    timeout_seconds=float(mode_cfg.get("timeout_seconds", 60.0)),
                )
                ac_evidences.append(
                    run_hardware_bench_uat(
                        bench=bench,
                        cycle_commands=mode_cfg.get("cycle_commands") or [],
                        min_cycles=int(mode_cfg.get("min_cycles", 1)),
                        declared_rung=mode_declared_rung,
                        claimed_rung=mode_cfg.get("claimed_rung") or mode_cfg.get("achieved_rung"),
                        env=scrubbed_env,
                    )
                )
            else:
                raise LiveUATError(
                    "UNSUPPORTED_JOB1B_MODE",
                    f"unsupported Job 1B mode {mode!r}; must be one of "
                    "live_net_or_api, live_llm_call, interactive_qllm_video, "
                    "physical_hardware_bench, scripted_live_cli",
                )

        required_modes = list(
            dict.fromkeys(
                list(auth_pr["required_modes"])
                + [str(m) for m in (spec.get("required_modes") or []) if str(m).strip()]
            )
        )
        if not required_modes and not bool(spec.get("skip_requested", False)):
            required_modes = [
                str(m.get("mode"))
                for m in raw_modes
                if isinstance(m, dict) and str(m.get("mode") or "").strip()
            ]
        manifest = build_job1b_manifest(
            task_id=task_id,
            change_type=change_type,
            head_sha=head_sha,
            tree_hash=tree_hash,
            ac_evidences=ac_evidences,
            env=scrubbed_env,
            skip_requested=bool(spec.get("skip_requested", False)),
            required_modes=required_modes,
            owner_waiver=spec.get("owner_waiver"),
            owner_public_key=pinned_owner_pub,
            now_utc=None,
            host_evidence_key=host_key,
            out_path=out_path,
        )
    except (LiveUATError, EStrictError, ValueError) as exc:
        if isinstance(exc, LiveUATError):
            _exit_fail(f"FAIL {exc.code}: {exc.message}")
        _exit_fail(f"FAIL {exc}")

    if as_json:
        click.echo(dump_json(manifest), nl=False)
    else:
        for item in manifest["violations"]:
            click.echo(f"FAIL {item['code']}: {item['message']}")
        if manifest["evidence_bundle_valid"] and not manifest.get("any_failure_discovered"):
            click.echo(
                f"OK Job 1B evidence recorded (pass_authority=False, "
                f"verified_at={manifest['verified_at']}, modes={len(manifest['ac_evidences'])})"
            )
        elif manifest.get("any_failure_discovered"):
            click.echo(
                f"FAIL Job 1B discovered failure(s) (pass_authority=False, "
                f"verified_at={manifest['verified_at']})"
            )
    if not manifest["evidence_bundle_valid"] or manifest.get("any_failure_discovered"):
        raise click.exceptions.Exit(1)


@cli.command("job1b-container-a")
@click.option("--case", "case_dir", required=True, help="Read-only Job 1B case directory.")
@click.option("--out", "out_dir", required=True, help="Writable Container A telemetry output directory.")
def job1b_container_a_command(case_dir: str, out_dir: str) -> None:
    """Job 1B Container A offline app runner (0 Vault/Judge keys; writes telemetry.json)."""

    try:
        assert_zero_judge_or_vault_keys(os.environ)
        telemetry = run_job1b_container_a(case_dir=case_dir, out_dir=out_dir, env=os.environ)
    except (OSError, LiveUATError, ValueError) as exc:
        _exit_fail(f"error: {exc}")
    click.echo(
        f"wrote {pathlib.Path(out_dir) / 'telemetry.json'} "
        f"(frames={len(telemetry.get('frames', []))}, env_secrets_seen={telemetry.get('env_secrets_seen', 0)})"
    )


@cli.command("job1b-container-b")
@click.option("--case", "case_dir", default=None, help="Optional read-only Job 1B case metadata directory (never accesses SUT app_dir).")
@click.option("--telemetry", "telemetry_path", required=True, help="Read-only Container A telemetry directory or file.")
@click.option("--out", "out_dir", required=True, help="Writable Container B report output directory.")
def job1b_container_b_command(case_dir: str | None, telemetry_path: str, out_dir: str) -> None:
    """Job 1B Container B CaMeL observer (0 Vault/Judge keys, 0 pass/signing authority; writes container_b_report.json)."""

    try:
        assert_zero_judge_or_vault_keys(os.environ)
        report = run_job1b_container_b(
            case_dir=case_dir,
            telemetry_path=telemetry_path,
            out_dir=out_dir,
            env=os.environ,
        )
    except (OSError, LiveUATError, ValueError) as exc:
        _exit_fail(f"error: {exc}")
    click.echo(
        f"wrote {pathlib.Path(out_dir) / 'container_b_report.json'} "
        f"(observation_status={report['observation_status']})"
    )


@cli.command("notary")
@click.option("--task-id", "task_id", required=True)
@click.option("--head", "head_sha", required=True)
@click.option("--key", "notary_key", required=True)
@click.option("--repo", "repo_dir", default=None)
@click.option("--tree-hash", "tree_hash", default=None)
@click.option("--artifact", "artifact_specs", multiple=True, required=True, help="name=path JSON/YAML artifact.")
@click.option("--out", "out_path", default=None)
@click.option("--json", "as_json", is_flag=True, default=False)
def notary_command(
    task_id: str,
    head_sha: str,
    notary_key: str,
    repo_dir: str | None,
    tree_hash: str | None,
    artifact_specs: tuple[str, ...],
    out_path: str | None,
    as_json: bool,
) -> None:
    """Job 3 deterministic tree-hash notary (signed attestation only; zero green badge)."""

    artifacts: dict[str, Any] = {}
    for spec in artifact_specs:
        if "=" not in spec:
            _exit_fail(f"error: --artifact expects name=path, got {spec!r}")
        name, path = spec.split("=", 1)
        loaded = _load(path, f"artifact {name}")
        if not isinstance(loaded, dict):
            _exit_fail(f"error: artifact {name!r} must be a mapping")
        artifacts[name] = loaded

    try:
        attestation = notarize_tree_hash(
            task_id=task_id,
            head_sha=head_sha,
            notary_secret_key=notary_key,
            artifacts=artifacts,
            repo_dir=repo_dir,
            expected_tree_hash=tree_hash,
            out_path=out_path,
        )
    except (RuntimeError, ValueError) as exc:
        _exit_fail(f"error: {exc}")
    if as_json:
        click.echo(dump_json(attestation), nl=False)
    else:
        for mismatch in attestation["mismatches"]:
            click.echo(f"FAIL {mismatch}")
        if attestation["valid"]:
            click.echo(
                f"OK notarized tree_hash={attestation['tree_hash']} green_badge=False"
            )
    if not attestation["valid"]:
        raise click.exceptions.Exit(1)


@cli.command("redteam-selftest", hidden=True)
@click.option("--cases", "cases_path", required=True)
@click.option("--out", "out_path", required=True)
def redteam_selftest_command(cases_path: str, out_path: str) -> None:
    """Run the private bootstrap harness cases through production gates."""

    result = run_redteam_selftest(cases_path, out_path)
    click.echo(
        f"wrote {pathlib.Path(out_path) / 'results.json'} "
        f"({len(result.get('cases', []))} cases)"
    )


def main(args: list[str] | None = None) -> None:
    cli.main(args=args, prog_name="oracle-gate", standalone_mode=True)


if __name__ == "__main__":
    main()
