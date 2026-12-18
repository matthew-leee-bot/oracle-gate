"""Post-merge deploy gate helpers (SPEC.md §5.3)."""

from __future__ import annotations

import datetime as _dt
import json
import pathlib
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from .locked_paths import is_ancestor, run_git
from .results import gate_result, violation
from .schemas import validate_schema
from .yaml_io import load_json_file

DEFAULT_API_BASE = "https://api.github.com"
RELEASE_CHECK_NAMES = ("oracle-release",)
BYPASS_CHECK_NAMES = ("oracle-owner-bypass",)


class GitHubAPIError(RuntimeError):
    def __init__(self, message: str, status: int | None = None):
        self.status = status
        super().__init__(message)


class GitHubClient:
    """Tiny GitHub REST client with an offline fixture mode for CI/tests."""

    def __init__(
        self,
        token: str | None = None,
        *,
        api_base: str = DEFAULT_API_BASE,
        fixture: dict[str, Any] | None = None,
        timeout: float = 20.0,
    ):
        self.token = token
        self.api_base = api_base.rstrip("/")
        self.fixture = fixture
        self.timeout = timeout

    @classmethod
    def from_fixture(
        cls, fixture_path: str | pathlib.Path | None
    ) -> "GitHubClient | None":
        if not fixture_path:
            return None
        data = load_json_file(fixture_path)
        if not isinstance(data, dict):
            raise GitHubAPIError("API fixture must be a JSON object")
        return cls(fixture=data)

    def _fixture_get(self, path: str) -> Any:
        assert self.fixture is not None
        if path in self.fixture:
            return self.fixture[path]
        bare = path.split("?", 1)[0]
        if bare in self.fixture:
            return self.fixture[bare]
        raise GitHubAPIError(f"offline API fixture has no response for {path}", status=404)

    def get(self, path: str) -> Any:
        if self.fixture is not None:
            return self._fixture_get(path)
        url = f"{self.api_base}{path}"
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                **(
                    {"Authorization": f"Bearer {self.token}"}
                    if self.token
                    else {}
                ),
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = response.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:400] if exc.fp else ""
            raise GitHubAPIError(
                f"GitHub API {path} returned HTTP {exc.code}: {detail}",
                status=exc.code,
            ) from exc
        except urllib.error.URLError as exc:
            raise GitHubAPIError(f"GitHub API {path} is unavailable: {exc.reason}") from exc
        try:
            return json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GitHubAPIError(f"GitHub API {path} returned non-JSON") from exc


def _check_runs(
    client: GitHubClient, repo: str, sha: str
) -> list[dict[str, Any]]:
    quoted_repo = urllib.parse.quote(repo, safe="/")
    payload = client.get(f"/repos/{quoted_repo}/commits/{sha}/check-runs?per_page=100")
    runs = payload.get("check_runs") if isinstance(payload, dict) else None
    return [run for run in runs or [] if isinstance(run, dict)]


def _app_id(check_run: dict[str, Any]) -> int | None:
    app = check_run.get("app")
    if isinstance(app, dict):
        value = app.get("id")
        if isinstance(value, int):
            return value
    value = check_run.get("app_id")
    return value if isinstance(value, int) else None


def _completed_success(run: dict[str, Any]) -> bool:
    return run.get("status") == "completed" and run.get("conclusion") == "success"


def _latest_completed(
    runs: list[dict[str, Any]], names: set[str], app_id: int
) -> dict[str, Any] | None:
    candidates = [
        (index, run)
        for index, run in enumerate(runs)
        if run.get("name") in names
        and _app_id(run) == app_id
        and run.get("status") == "completed"
    ]
    if not candidates:
        return None

    def sort_key(item: tuple[int, dict[str, Any]]):
        index, run = item
        stamp = run.get("completed_at") or run.get("started_at") or ""
        identifier = run.get("id")
        identifier = identifier if isinstance(identifier, int) else -1
        return (str(stamp), identifier, index)

    return max(candidates, key=sort_key)[1]


def _commit_tree(client: GitHubClient, repo: str, sha: str) -> str | None:
    quoted_repo = urllib.parse.quote(repo, safe="/")
    payload = client.get(f"/repos/{quoted_repo}/git/commits/{sha}")
    tree = payload.get("tree") if isinstance(payload, dict) else None
    value = tree.get("sha") if isinstance(tree, dict) else None
    return value if isinstance(value, str) else None


def _resolve_merged_pr(
    client: GitHubClient, repo: str, sha: str, state: dict[str, Any]
) -> dict[str, Any] | None:
    quoted_repo = urllib.parse.quote(repo, safe="/")
    pulls = client.get(f"/repos/{quoted_repo}/commits/{sha}/pulls")
    if not isinstance(pulls, list):
        return None
    bound_pr = state.get("bound_pr_number")
    for pr in pulls:
        if not isinstance(pr, dict):
            continue
        if str(pr.get("number")) != str(bound_pr):
            continue
        merged = (
            pr.get("merged_at") is not None
            or pr.get("merged") is True
            or pr.get("merge_commit_sha") == sha
        )
        if not merged:
            continue
        return pr
    return None


def run_deploy_check(
    repo: str,
    sha: str,
    token: str | None = None,
    app_id: int | None = None,
    integration_id: int | None = None,
    allow_owner_bypass: bool = False,
    verify: bool = False,
    state: dict[str, Any] | None = None,
    fixture: dict[str, Any] | None = None,
    fixture_path: str | pathlib.Path | None = None,
    api_base: str = DEFAULT_API_BASE,
    repo_dir: str | pathlib.Path | None = None,
    poll_seconds: float = 0.0,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Verify a deploy SHA before production swap.

    1. The SHA must be an ancestor of (or identical to) ``main``.
    2. A completed, success ``oracle-release`` (or explicitly permitted
       ``oracle-owner-bypass``) Check Run owned by the pinned Judge App.
    3. ``verify=True`` adds the lost-event fallback: merged PR -> state ->
       tree equality -> app-pinned ``oracle-grade`` ``external_id`` binding.
    """

    violations: list[dict[str, Any]] = []
    if app_id is None:
        app_id = integration_id
    if fixture is None and fixture_path is not None:
        client = GitHubClient.from_fixture(fixture_path)
        assert client is not None
    else:
        client = GitHubClient(token=token, api_base=api_base, fixture=fixture)

    quoted_repo = urllib.parse.quote(repo, safe="/")

    # Ancestor / HEAD of main.  A local repository is the most reliable check
    # in a deploy script; otherwise use the compare API.
    if repo_dir is not None:
        main_ref = "origin/main"
        ref_check = run_git(
            repo_dir, ["rev-parse", "--verify", "origin/main"], check=False
        )
        if ref_check.returncode != 0:
            main_ref = "main"
        if not is_ancestor(repo_dir, sha, main_ref):
            violations.append(
                violation(
                    "DEPLOY_SHA_NOT_ON_MAIN",
                    f"deploy SHA {sha} is not an ancestor/HEAD of {main_ref}",
                    sha,
                )
            )
    else:
        try:
            comparison = client.get(f"/repos/{quoted_repo}/compare/main...{sha}")
        except GitHubAPIError as exc:
            return gate_result(
                [violation("DEPLOY_CHECK_UNAVAILABLE", str(exc))],
                mode="ancestor",
            )
        status = comparison.get("status") if isinstance(comparison, dict) else None
        if status not in {"identical", "behind"}:
            violations.append(
                violation(
                    "DEPLOY_SHA_NOT_ON_MAIN",
                    f"deploy SHA {sha} is not an ancestor/HEAD of origin/main (compare status {status!r})",
                    sha,
                )
            )

    if app_id is None:
        violations.append(
            violation(
                "APP_ID_REQUIRED",
                "deploy-check requires the Judge App ID for check-run pinning",
            )
        )
        return gate_result(violations, mode="ancestor")

    release_names = set(RELEASE_CHECK_NAMES)
    if allow_owner_bypass:
        release_names |= set(BYPASS_CHECK_NAMES)

    deadline = time.monotonic() + max(0.0, poll_seconds)
    release_run: dict[str, Any] | None = None
    while True:
        try:
            runs = _check_runs(client, repo, sha)
        except GitHubAPIError as exc:
            violations.append(violation("DEPLOY_CHECK_UNAVAILABLE", str(exc)))
            return gate_result(violations, mode="check_run")
        release_run = _latest_completed(runs, release_names, app_id)
        if release_run is not None or time.monotonic() >= deadline:
            break
        sleep(min(2.0, max(0.0, deadline - time.monotonic())))

    if release_run is not None and _completed_success(release_run):
        return gate_result(
            violations,
            mode="check_run",
            check_name=release_run.get("name"),
            external_id=release_run.get("external_id"),
        )
    if release_run is not None:
        violations.append(
            violation(
                "ORACLE_RELEASE_FAILED",
                "the latest completed oracle-release/oracle-owner-bypass Check Run on the deploy SHA did not succeed",
                sha,
            )
        )

    if not verify:
        violations.append(
            violation(
                "MISSING_ORACLE_RELEASE",
                "no completed passing oracle-release (or permitted oracle-owner-bypass) Check Run on the deploy SHA",
                sha,
            )
        )
        return gate_result(violations, mode="check_run")

    # Lost-event fallback: resolve the merged PR and re-derive the grade binding.
    if not isinstance(state, dict):
        violations.append(
            violation(
                "STATE_NOT_FOUND",
                "deploy-check --verify requires the bound state ledger",
            )
        )
        return gate_result(violations, mode="verify")

    task_id = state.get("task_id")
    contract_sha256 = state.get("contract_sha256")
    if not isinstance(task_id, str) or not isinstance(contract_sha256, str):
        violations.append(
            violation(
                "STATE_NOT_FOUND",
                "state ledger is missing task_id or contract_sha256",
            )
        )
        return gate_result(violations, mode="verify")

    try:
        pr = _resolve_merged_pr(client, repo, sha, state)
    except GitHubAPIError as exc:
        violations.append(violation("DEPLOY_CHECK_UNAVAILABLE", str(exc)))
        return gate_result(violations, mode="verify")
    if pr is None:
        violations.append(
            violation(
                "MERGED_PR_MISMATCH",
                "no merged PR matching state.bound_pr_number resolves for the deploy SHA",
                sha,
            )
        )
        return gate_result(violations, mode="verify")

    merge_sha = pr.get("merge_commit_sha")
    if isinstance(merge_sha, str) and merge_sha and merge_sha != sha:
        violations.append(
            violation(
                "MERGED_PR_MISMATCH",
                "merged PR merge_commit_sha does not equal the deploy SHA",
                sha,
            )
        )

    head = pr.get("head") if isinstance(pr.get("head"), dict) else {}
    graded_head_sha = state.get("graded_head_sha") or head.get("sha")
    if not isinstance(graded_head_sha, str) or not graded_head_sha:
        violations.append(
            violation("MISSING_ORACLE_GRADE", "unable to resolve graded_head_sha")
        )
        return gate_result(violations, mode="verify")

    try:
        deploy_tree = _commit_tree(client, repo, sha)
        graded_tree = _commit_tree(client, repo, graded_head_sha)
    except GitHubAPIError as exc:
        violations.append(violation("DEPLOY_CHECK_UNAVAILABLE", str(exc)))
        return gate_result(violations, mode="verify")

    if not deploy_tree or not graded_tree or deploy_tree != graded_tree:
        violations.append(
            violation(
                "TREE_MISMATCH",
                "tree(deploy_sha) does not equal tree(graded_head_sha)",
                sha,
            )
        )
        return gate_result(violations, mode="verify")

    try:
        graded_runs = _check_runs(client, repo, graded_head_sha)
    except GitHubAPIError as exc:
        violations.append(violation("DEPLOY_CHECK_UNAVAILABLE", str(exc)))
        return gate_result(violations, mode="verify")

    expected_external_id = f"{task_id}:{contract_sha256}:{graded_head_sha}"
    grade = _latest_completed(graded_runs, {"oracle-grade"}, app_id)
    if grade is None:
        violations.append(
            violation(
                "MISSING_ORACLE_GRADE",
                "no app-pinned completed oracle-grade Check Run exists on graded_head_sha",
                graded_head_sha,
            )
        )
        return gate_result(
            violations,
            mode="verify",
            graded_head_sha=graded_head_sha,
            tree_sha=deploy_tree,
        )
    if not _completed_success(grade) or grade.get("external_id") != expected_external_id:
        violations.append(
            violation(
                "GRADE_CONTRACT_MISMATCH",
                "the latest oracle-grade Check Run is not a passing grade bound to external_id '<task_id>:<contract_sha256>:<graded_head_sha>'",
                graded_head_sha,
            )
        )
        return gate_result(
            violations,
            mode="verify",
            graded_head_sha=graded_head_sha,
            tree_sha=deploy_tree,
        )

    return gate_result(
        violations,
        mode="verify",
        graded_head_sha=graded_head_sha,
        tree_sha=deploy_tree,
        external_id=expected_external_id,
    )


def create_bless_deploy_attestation(
    target_repo: str,
    main_sha: str,
    reason: str,
    actor: str | None = None,
    tree_sha: str | None = None,
    task_id: str | None = None,
    contract_sha256: str | None = None,
    graded_head_sha: str | None = None,
    merged_pr_number: int | None = None,
    superseded_tasks: list[str] | None = None,
    stamped_at: str | None = None,
) -> dict[str, Any]:
    """Build and schema-validate an ``oracle-owner-bypass`` attestation."""

    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("bless-deploy requires a non-empty bypass reason")
    timestamp = stamped_at or _dt.datetime.now(_dt.timezone.utc).replace(
        microsecond=0
    ).isoformat().replace("+00:00", "Z")

    attestation = {
        "schema_version": "1.0",
        "check_name": "oracle-owner-bypass",
        "name": "oracle-owner-bypass",
        "target_repo": target_repo,
        "main_sha": main_sha,
        "tree_sha": tree_sha,
        "conclusion": "success",
        "external_id": f"owner-bypass:{main_sha}",
        "task_id": task_id,
        "contract_sha256": contract_sha256,
        "graded_head_sha": graded_head_sha,
        "merged_pr_number": merged_pr_number,
        "owner_bypass": True,
        "bypass_reason": reason,
        "actor": actor,
        "failure_reason": None,
        "regressions_promoted": False,
        "superseded_tasks": superseded_tasks or [],
        "stamped_at": timestamp,
    }
    result = validate_schema("oracle-release", attestation)
    if not result["valid"]:
        details = "; ".join(
            f"{error['path'] or '/'}: {error['message']}" for error in result["errors"]
        )
        raise ValueError(f"oracle-owner-bypass attestation is invalid: {details}")
    return attestation
