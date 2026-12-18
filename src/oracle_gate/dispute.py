"""Five-point authenticated ``ADVISORY_DISPUTED:`` validation (SPEC.md §6.3).

The comment body is treated strictly as untrusted data: it is parsed with
regular expressions only.  No shell, no eval, no command execution.
"""

from __future__ import annotations

import re
from typing import Any

DISPUTE_PREFIX = "ADVISORY_DISPUTED:"
_FINDING_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,95}")
_LABELED_ID_RE = re.compile(
    r"finding[_-]?id\s*[:=]\s*([A-Za-z0-9][A-Za-z0-9_.:/-]{0,95})",
    flags=re.IGNORECASE,
)
_ISSUE_URL_RE = re.compile(r"/(?:issues|pull)/([0-9]+)(?:$|#)")

_ALREADY_CONSUMED_AUDIT_STATES = {
    "ADVISORY_DISPUTED",
    "ADVISORY_ESCALATED",
    "STALE_AUDIT",
}


def _nested(obj: Any, *path: str) -> Any:
    current = obj
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _comment_body(comment: dict[str, Any]) -> str:
    body = comment.get("body")
    if not isinstance(body, str):
        body = _nested(comment, "comment", "body")
    return body if isinstance(body, str) else ""


def _comment_user(comment: dict[str, Any]) -> str:
    login = _nested(comment, "user", "login")
    if not isinstance(login, str):
        login = comment.get("user_login")
    return login if isinstance(login, str) else ""


def _comment_issue_number(comment: dict[str, Any]) -> int | None:
    for candidate in (
        comment.get("issue_number"),
        _nested(comment, "issue", "number"),
    ):
        number = _as_int(candidate)
        if number is not None:
            return number
    for url_key in ("issue_url", "html_url"):
        issue_url = comment.get(url_key)
        if isinstance(issue_url, str):
            match = _ISSUE_URL_RE.search(issue_url)
            if match:
                return int(match.group(1))
    return None


def _pr_number(pr: dict[str, Any]) -> int | None:
    return _as_int(pr.get("number"))


def _pr_author(pr: dict[str, Any]) -> str:
    login = _nested(pr, "user", "login")
    return login if isinstance(login, str) else ""


def _pr_head_sha(pr: dict[str, Any]) -> str | None:
    sha = _nested(pr, "head", "sha")
    return sha if isinstance(sha, str) and sha else None


def _finding_id(finding: dict[str, Any]) -> str:
    for key in ("id", "finding_id"):
        value = finding.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _finding_is_open(finding: dict[str, Any]) -> bool:
    status = finding.get("status")
    if not isinstance(status, str) or not status.strip():
        return True
    return status.strip().upper() in {"OPEN", "VERIFIED", "FINDINGS_OPEN"}


def _open_findings(audit: dict[str, Any]) -> list[dict[str, Any]]:
    findings = audit.get("verified_findings")
    if not isinstance(findings, list):
        return []
    return [
        finding
        for finding in findings
        if isinstance(finding, dict) and _finding_is_open(finding)
    ]


def _cited_finding_id(body: str, open_findings: list[dict[str, Any]]) -> str | None:
    known = {_finding_id(finding) for finding in open_findings if _finding_id(finding)}
    remainder = body.lstrip()
    if remainder.startswith(DISPUTE_PREFIX):
        remainder = remainder[len(DISPUTE_PREFIX) :]

    labeled = _LABELED_ID_RE.search(remainder)
    if labeled and labeled.group(1) in known:
        return labeled.group(1)

    for token in _FINDING_TOKEN_RE.findall(remainder):
        if token in known:
            return token
    return None


def validate_dispute(
    comment: dict[str, Any],
    pr: dict[str, Any],
    state: dict[str, Any],
    audit: dict[str, Any],
    owner_login: str | None = None,
) -> dict[str, str]:
    """Return ``{"decision": "ACCEPT"}`` only when all five rules hold."""

    if not all(isinstance(item, dict) for item in (comment, pr, state, audit)):
        return {"decision": "IGNORE"}
    if not pr:
        return {"decision": "IGNORE"}

    body = _comment_body(comment)
    if not body.lstrip().startswith(DISPUTE_PREFIX):
        return {"decision": "IGNORE"}

    # Rule 1 -- commenter is the bound PR author or the Owner.
    commenter = _comment_user(comment)
    if not commenter:
        return {"decision": "IGNORE"}
    authors = {_pr_author(pr), state.get("bound_pr_author")}
    owners = {
        owner_login,
        state.get("owner_login"),
        pr.get("owner_login"),
        _nested(pr, "base", "repo", "owner", "login"),
    }
    authors = {author for author in authors if isinstance(author, str) and author}
    owners = {owner for owner in owners if isinstance(owner, str) and owner}
    if commenter not in authors and commenter not in owners:
        return {"decision": "IGNORE"}

    # Rule 2 -- issue number is the bound PR.
    issue_number = _comment_issue_number(comment)
    bound_pr = _as_int(state.get("bound_pr_number"))
    if issue_number is None or bound_pr is None or issue_number != bound_pr:
        return {"decision": "IGNORE"}
    pr_number = _pr_number(pr)
    if pr_number is not None and pr_number != issue_number:
        return {"decision": "IGNORE"}

    # Rule 3 -- the current audit is FINDINGS_OPEN, not already terminal.
    if audit.get("status") != "FINDINGS_OPEN":
        return {"decision": "IGNORE"}
    last_status = state.get("last_audit_status")
    if isinstance(last_status, str) and last_status in _ALREADY_CONSUMED_AUDIT_STATES:
        return {"decision": "IGNORE"}

    # Rule 4 -- cited finding is open and verified at the audited head SHA.
    audited_head_sha = audit.get("audited_head_sha")
    if not isinstance(audited_head_sha, str) or not audited_head_sha:
        return {"decision": "IGNORE"}
    head_sha = _pr_head_sha(pr)
    if head_sha is not None and head_sha != audited_head_sha:
        return {"decision": "IGNORE"}

    open_findings = _open_findings(audit)
    cited = _cited_finding_id(body, open_findings)
    if cited is None:
        return {"decision": "IGNORE"}
    cited_finding = next(
        (finding for finding in open_findings if _finding_id(finding) == cited),
        None,
    )
    if cited_finding is None:
        return {"decision": "IGNORE"}
    finding_sha = cited_finding.get("audited_head_sha")
    if isinstance(finding_sha, str) and finding_sha and finding_sha != audited_head_sha:
        return {"decision": "IGNORE"}

    # Rule 5 -- the once-only dispute has not already been consumed.
    if state.get("dispute_consumed") is True:
        return {"decision": "IGNORE"}
    if audit.get("dispute") is not None:
        return {"decision": "IGNORE"}

    return {"decision": "ACCEPT"}
