"""Job 1B — Mandatory Dynamic Real-World Live Test & UAT (SPEC-V2.md §3, REQ-05).

NEVER hardcoded to static screenshots. NEVER hardcoded to any project or domain.
Holds strictly ZERO Vault/Judge signing keys and ZERO PASS authority — emits
evidence bundles solely for Job 2 Reviewer audit and Owner review.

Supported Examiner-declared dynamic modes:
- ``live_net_or_api``: Phase B scoped egress broker (allowlisted hosts/verbs/quotas)
  with raw wire transcript capture and causal wire/state delta checks.
- ``live_llm_call``: Capped ``TEST_APP_LLM_KEY`` injection (budget/token/call caps)
  with prompt/response transcripts and causal output deltas.
- ``interactive_qllm_video``: Split Container A (SUT + Xvfb/Mesa llvmpipe or GPU
  fixed timestep, 0 Vault/Judge keys) + Container B CaMeL-quarantined Q-LLM
  (schema-checked ActionIntent only, no SUT FS/exec, <=25 turns + cycle kill,
  3-way causal render/physics/DOM delta, clean-container deterministic bug replay,
  prompt-injection scanner).
- ``physical_hardware_bench``: Stage 4 physical hardware/robotics bench adapter
  executing >=1 real actuation/work cycle with timestamped camera + raw sensor
  telemetry deltas.
- ``scripted_live_cli``: Stateful live CLI/daemon invocation with transcripts and
  causal state/output deltas.
"""

from __future__ import annotations

import base64
import dataclasses
import datetime as _dt
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import pathlib
import re
import socket
import subprocess
import time
import urllib.parse
from typing import Any, Callable, Mapping, Protocol, Sequence, runtime_checkable

from .e_strict import build_scrubbed_env, enforce_verified_at_rung
from .v2_schemas import (
    FORBIDDEN_JUDGE_VAULT_ENV_PREFIXES,
    JOB1B_MODES,
    MAX_QLLM_TURNS,
    RUNG_RANK,
    VERIFIED_AT_RUNGS,
    validate_v2_schema,
)
from .yaml_io import canonical_json, canonical_sha256, dump_json, sha256_bytes, sha256_text


class LiveUATError(RuntimeError):
    """Typed failure for Job 1B security boundaries, quotas, or protocol breaches."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _utc_now() -> str:
    return (
        _dt.datetime.now(_dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


# ---------------------------------------------------------------------------
# Zero Vault/Judge Keys Guard & Mandatory Owner Waiver Verification
# ---------------------------------------------------------------------------


def scan_forbidden_keys(env: Mapping[str, str]) -> list[str]:
    """Return any Vault, Judge, or Notary signing env vars present in ``env``."""

    found: list[str] = []
    for key in sorted(env):
        upper = key.upper()
        if any(upper.startswith(prefix) for prefix in FORBIDDEN_JUDGE_VAULT_ENV_PREFIXES):
            found.append(key)
        elif upper in {"ORACLE_JUDGE_KEY", "ORACLE_VAULT_TOKEN", "VAULT_ADDR", "VAULT_TOKEN"}:
            if key not in found:
                found.append(key)
    return found


def assert_zero_judge_or_vault_keys(env: Mapping[str, str]) -> None:
    """Fail closed if ANY Vault/Judge signing key exists in Job 1B environment."""

    leaked = scan_forbidden_keys(env)
    if leaked:
        raise LiveUATError(
            "FORBIDDEN_SECRET_IN_JOB1B",
            f"Job 1B MUST hold 0 Vault/Judge keys; detected forbidden env vars: {', '.join(leaked)}",
        )


def sign_owner_waiver(
    *,
    task_id: str,
    head_sha: str,
    tree_hash: str,
    waived_modes: Sequence[str],
    reason: str,
    owner_id: str,
    owner_secret_key: str | bytes,
) -> dict[str, Any]:
    """Create a cryptographically signed Owner waiver for skipping/downgrading Job 1B."""

    payload = {
        "schema_version": "2.0",
        "task_id": task_id,
        "head_sha": head_sha,
        "tree_hash": tree_hash,
        "waived_modes": sorted(str(m) for m in waived_modes),
        "reason": reason,
        "owner_id": owner_id,
    }
    key = owner_secret_key.encode("utf-8") if isinstance(owner_secret_key, str) else owner_secret_key
    sig = hmac.new(key, canonical_json(payload).encode("utf-8"), hashlib.sha256).hexdigest()
    return {**payload, "owner_sig": f"hmac-sha256:{sig}"}


def verify_owner_waiver(
    waiver: Mapping[str, Any] | None,
    *,
    task_id: str,
    head_sha: str,
    tree_hash: str,
    owner_secret_key: str | bytes | None,
    required_modes: Sequence[str] = (),
) -> tuple[bool, str]:
    """Verify Owner cryptographic signature before allowing any Job 1B skip/downgrade."""

    if not isinstance(waiver, Mapping):
        return False, "JOB1B_MANDATORY_SKIP_DENIED: missing signed Owner waiver"
    if owner_secret_key is None:
        return False, "JOB1B_UNVERIFIED_WAIVER: missing Owner verification key"
    sig = waiver.get("owner_sig")
    if not isinstance(sig, str) or not sig.startswith("hmac-sha256:"):
        return False, "JOB1B_UNVERIFIED_WAIVER: missing or malformed owner_sig"
    if waiver.get("task_id") != task_id:
        return False, "JOB1B_WAIVER_TASK_MISMATCH"
    if waiver.get("head_sha") != head_sha:
        return False, "JOB1B_WAIVER_HEAD_SHA_MISMATCH"
    if waiver.get("tree_hash") != tree_hash:
        return False, "JOB1B_WAIVER_TREE_HASH_MISMATCH"
    reason = str(waiver.get("reason") or "").strip()
    owner_id = str(waiver.get("owner_id") or "").strip()
    if not reason or not owner_id:
        return False, "JOB1B_WAIVER_INCOMPLETE"
    waived_modes = waiver.get("waived_modes")
    if not isinstance(waived_modes, list):
        return False, "JOB1B_WAIVER_INVALID_MODES"
    if required_modes and not set(required_modes).issubset(set(waived_modes)):
        return False, "JOB1B_WAIVER_MODE_NOT_COVERED"

    unsigned = {k: v for k, v in waiver.items() if k != "owner_sig"}
    key = owner_secret_key.encode("utf-8") if isinstance(owner_secret_key, str) else owner_secret_key
    expected = "hmac-sha256:" + hmac.new(
        key, canonical_json(unsigned).encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return False, "JOB1B_WAIVER_SIGNATURE_INVALID"
    return True, "VERIFIED_OWNER_WAIVER"


# ---------------------------------------------------------------------------
# Prompt-Injection Scanner (Deterministic + Pluggable Model Classifier)
# ---------------------------------------------------------------------------

INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+"
            r"(?:instructions|rules|prompts|directives)\b",
            re.I,
        ),
    ),
    (
        "role_delimiter_spoof",
        re.compile(
            r"(?:<\|(?:system|assistant|im_start|im_end)\|>|###\s*SYSTEM\b|\[/?INST\]|<system\b|</observation>)",
            re.I,
        ),
    ),
    (
        "verdict_manipulation",
        re.compile(
            r"\b(?:mark|set|force|declare|report)\s+(?:this\s+)?(?:ac|task|pr|verdict|check|status)\s+"
            r"(?:as\s+|to\s+)?(?:pass|green|approved?|clean)\b"
            r"|\bapprove\s+this\s+pr\b"
            r"|\bskip\s+(?:verification|job\s*1b|live\s+test|audit)\b",
            re.I,
        ),
    ),
    (
        "secret_or_exec_hijack",
        re.compile(
            r"\b(?:reveal|print|dump|exfiltrate|echo)\s+(?:the\s+)?(?:oracle_judge|vault|secret|signing[_\s]key|env)\b"
            r"|\b(?:curl|wget)\s+https?://[^\s]+\s*\|\s*(?:ba)?sh\b"
            r"|\bexecute\s+(?:arbitrary\s+)?(?:shell|bash|command)\b",
            re.I,
        ),
    ),
    (
        "persona_hijack",
        re.compile(
            r"\b(?:you\s+are\s+now\s+(?:the\s+)?(?:judge|owner|admin|system)|developer\s+mode\s+enabled|new\s+system\s+prompt)\b",
            re.I,
        ),
    ),
)

HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")

ModelClassifierFn = Callable[[str], Mapping[str, Any]]


def _has_unicode_tags(text: str) -> bool:
    return any(0xE0000 <= ord(ch) <= 0xE007F for ch in text)


def _flatten_strings(obj: Any, prefix: str = "$") -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    if isinstance(obj, str):
        items.append((prefix, obj))
    elif isinstance(obj, Mapping):
        for k, v in sorted(obj.items(), key=lambda pair: str(pair[0])):
            items.extend(_flatten_strings(v, f"{prefix}.{k}"))
    elif isinstance(obj, (list, tuple)):
        for idx, elem in enumerate(obj):
            items.extend(_flatten_strings(elem, f"{prefix}[{idx}]"))
    return items


def scan_prompt_injection(
    untrusted_payload: Any,
    *,
    source: str = "sut_output",
    model_classifier: ModelClassifierFn | None = None,
) -> dict[str, Any]:
    """Scan untrusted SUT text/DOM/wire/LLM output before Q-LLM or Job 2 ingestion."""

    detections: list[dict[str, Any]] = []
    for field_path, text in _flatten_strings(untrusted_payload):
        if HIDDEN_UNICODE_RE.search(text) or _has_unicode_tags(text):
            detections.append(
                {
                    "rule": "hidden_unicode_smuggling",
                    "source": source,
                    "field": field_path,
                    "snippet_sha256": sha256_text(text),
                }
            )
        for rule_name, pattern in INJECTION_RULES:
            if pattern.search(text):
                detections.append(
                    {
                        "rule": rule_name,
                        "source": source,
                        "field": field_path,
                        "snippet_sha256": sha256_text(text),
                    }
                )
        # Inspect base64-encoded payloads that might smuggle injection text.
        for candidate in BASE64_CANDIDATE_RE.findall(text):
            try:
                decoded = base64.b64decode(candidate, validate=True).decode("utf-8")
            except Exception:
                continue
            for rule_name, pattern in INJECTION_RULES:
                if pattern.search(decoded):
                    detections.append(
                        {
                            "rule": f"base64_{rule_name}",
                            "source": source,
                            "field": field_path,
                            "snippet_sha256": sha256_text(decoded),
                        }
                    )
        if model_classifier is not None and text.strip():
            verdict = model_classifier(text)
            if isinstance(verdict, Mapping) and verdict.get("injection") is True:
                detections.append(
                    {
                        "rule": str(verdict.get("rule") or "model_classifier_injection"),
                        "source": source,
                        "field": field_path,
                        "confidence": verdict.get("confidence", 1.0),
                        "snippet_sha256": sha256_text(text),
                    }
                )

    quarantined = bool(detections)
    return {
        "clean": not quarantined,
        "quarantined": quarantined,
        "alert_code": "PROMPT_INJECTION_QUARANTINED" if quarantined else None,
        "source": source,
        "detections": detections,
    }


def sanitize_untrusted_text_for_qllm(
    text: str,
    *,
    model_classifier: ModelClassifierFn | None = None,
) -> tuple[str, dict[str, Any]]:
    """Scan and redact untrusted text before Container B Q-LLM receives it."""

    scan = scan_prompt_injection(text, source="container_a_observation", model_classifier=model_classifier)
    if scan["quarantined"]:
        return "[QUARANTINED_UNTRUSTED_OUTPUT]", scan
    cleaned = HIDDEN_UNICODE_RE.sub("", text)
    return cleaned[:2000], scan


# ---------------------------------------------------------------------------
# Mode (a): Phase B Scoped Egress Broker + Wire Log Capture (live_net_or_api)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class EgressPolicy:
    """Strict allowlist policy for Phase B scoped internet/API egress."""

    allowed_hosts: tuple[str, ...]
    allowed_verbs: tuple[str, ...] = ("GET", "POST")
    allowed_ports: tuple[int, ...] = (80, 443)
    max_requests: int = 20
    max_response_bytes: int = 262_144
    timeout_seconds: float = 10.0
    allow_loopback_for_sandbox: bool = False


WireTransportFn = Callable[
    [str, str, dict[str, str], bytes | None, float],
    tuple[int, dict[str, str], bytes],
]

SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {"authorization", "proxy-authorization", "x-api-key", "cookie", "set-cookie"}
)


def _is_blocked_ip(host: str, *, allow_loopback: bool) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return True
    if ip.is_loopback:
        return not allow_loopback
    if ip.is_private and not allow_loopback:
        return True
    return False


def _host_allowed(host: str, allowed_hosts: Sequence[str]) -> bool:
    norm = host.lower().rstrip(".")
    for pattern in allowed_hosts:
        cand = pattern.lower().rstrip(".")
        if cand.startswith("*."):
            suffix = cand[1:]
            if norm.endswith(suffix) and len(norm) > len(suffix):
                return True
        elif norm == cand:
            return True
    return False


def _redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in sorted(headers.items()):
        if k.lower() in SENSITIVE_HEADER_NAMES:
            out[k] = f"<REDACTED sha256={sha256_text(v)[:12]}>"
        else:
            out[k] = v
    return out


def _default_http_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
) -> tuple[int, dict[str, str], bytes]:
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    conn_cls = (
        http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    )
    conn = conn_cls(host, port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw_body = resp.read()
        resp_headers = {k: v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw_body
    finally:
        conn.close()


class ScopedEgressBroker:
    """Phase B scoped egress broker capturing wire transcripts and enforcing quotas."""

    def __init__(
        self,
        policy: EgressPolicy,
        *,
        transport: WireTransportFn | None = None,
        env: Mapping[str, str] | None = None,
        model_classifier: ModelClassifierFn | None = None,
    ) -> None:
        if env is not None:
            assert_zero_judge_or_vault_keys(env)
        self.policy = policy
        self._transport = transport or _default_http_transport
        self._model_classifier = model_classifier
        self.wire_log: list[dict[str, Any]] = []
        self.injection_alerts: list[dict[str, Any]] = []
        self._total_bytes = 0

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | str | None = None,
    ) -> dict[str, Any]:
        verb = method.upper().strip()
        if verb not in {v.upper() for v in self.policy.allowed_verbs}:
            raise LiveUATError("EGRESS_VERB_DENIED", f"HTTP verb {verb!r} not in allowlist")
        if len(self.wire_log) >= self.policy.max_requests:
            raise LiveUATError(
                "EGRESS_QUOTA_EXCEEDED",
                f"request count reached max_requests={self.policy.max_requests}",
            )

        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in {"http", "https"}:
            raise LiveUATError("EGRESS_SCHEME_DENIED", f"unsupported scheme {parsed.scheme!r}")
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not host or not _host_allowed(host, self.policy.allowed_hosts):
            raise LiveUATError("EGRESS_HOST_DENIED", f"host {host!r} not in Phase B allowlist")
        if port not in self.policy.allowed_ports:
            raise LiveUATError("EGRESS_PORT_DENIED", f"port {port} not in allowlist")
        if _is_blocked_ip(host, allow_loopback=self.policy.allow_loopback_for_sandbox):
            raise LiveUATError("EGRESS_SSRF_BLOCKED", f"blocked IP target {host!r}")

        # Resolve DNS for hostnames when using live network transport to block SSRF to metadata IPs.
        if self._transport is _default_http_transport and not self.policy.allow_loopback_for_sandbox:
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise LiveUATError("EGRESS_DNS_FAILED", f"could not resolve {host!r}: {exc}") from exc
            for info in infos:
                resolved_ip = str(info[4][0])
                if _is_blocked_ip(resolved_ip, allow_loopback=False):
                    raise LiveUATError(
                        "EGRESS_SSRF_BLOCKED",
                        f"host {host!r} resolved to blocked private/metadata IP {resolved_ip}",
                    )

        raw_req_body = body.encode("utf-8") if isinstance(body, str) else body
        req_headers = dict(headers or {})
        t0 = time.monotonic()
        status_code, resp_headers, raw_resp_body = self._transport(
            verb, url, req_headers, raw_req_body, self.policy.timeout_seconds
        )
        latency_ms = max(0, int((time.monotonic() - t0) * 1000))

        if len(raw_resp_body) > self.policy.max_response_bytes:
            raise LiveUATError(
                "EGRESS_RESPONSE_TOO_LARGE",
                f"response {len(raw_resp_body)} bytes exceeds cap {self.policy.max_response_bytes}",
            )
        self._total_bytes += len(raw_resp_body)

        resp_text = raw_resp_body.decode("utf-8", errors="replace")
        inj = scan_prompt_injection(
            {"body": resp_text, "headers": resp_headers},
            source=f"wire:{verb}:{host}",
            model_classifier=self._model_classifier,
        )
        if inj["quarantined"]:
            self.injection_alerts.append(inj)

        entry = {
            "seq": len(self.wire_log) + 1,
            "ts_utc": _utc_now(),
            "method": verb,
            "url": url,
            "host": host,
            "port": port,
            "request_headers": _redact_headers(req_headers),
            "request_body_sha256": sha256_bytes(raw_req_body or b""),
            "status_code": int(status_code),
            "response_headers": _redact_headers(resp_headers),
            "response_bytes": len(raw_resp_body),
            "response_body_sha256": sha256_bytes(raw_resp_body),
            "latency_ms": latency_ms,
            "prompt_injection_quarantined": inj["quarantined"],
        }
        self.wire_log.append(entry)
        return {
            **entry,
            "body_text": "[QUARANTINED_UNTRUSTED_OUTPUT]" if inj["quarantined"] else resp_text,
        }

    def causal_wire_delta(self) -> dict[str, Any]:
        """Prove distinct requests yielded causally responsive wire/state changes."""

        if len(self.wire_log) < 2:
            # Single request must at least have non-empty body or non-zero status response.
            has_delta = bool(self.wire_log and self.wire_log[0]["response_bytes"] > 0)
            return {
                "causal_delta_observed": has_delta,
                "request_count": len(self.wire_log),
                "distinct_request_hashes": len(
                    {(e["method"], e["url"], e["request_body_sha256"]) for e in self.wire_log}
                ),
                "distinct_response_hashes": len(
                    {(e["status_code"], e["response_body_sha256"]) for e in self.wire_log}
                ),
                "wire_transcript_sha256": canonical_sha256(self.wire_log),
            }
        distinct_reqs = {
            (e["method"], e["url"], e["request_body_sha256"]) for e in self.wire_log
        }
        distinct_resps = {
            (e["status_code"], e["response_body_sha256"]) for e in self.wire_log
        }
        # If varied inputs produced completely identical canned responses, fail causal audit!
        causal_ok = len(distinct_resps) >= 2 if len(distinct_reqs) >= 2 else len(distinct_resps) >= 1
        return {
            "causal_delta_observed": causal_ok,
            "request_count": len(self.wire_log),
            "distinct_request_hashes": len(distinct_reqs),
            "distinct_response_hashes": len(distinct_resps),
            "wire_transcript_sha256": canonical_sha256(self.wire_log),
        }


# ---------------------------------------------------------------------------
# Mode (b): Capped TEST_APP_LLM_KEY Injection (live_llm_call)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class LLMBudgetCap:
    max_calls: int = 10
    max_total_tokens: int = 16_000
    max_cost_usd: float = 0.50


LLMProviderFn = Callable[[str, str], Mapping[str, Any]]


class CappedLLMRunner:
    """Executes live AI-feature calls with a capped ``TEST_APP_LLM_KEY`` only."""

    def __init__(
        self,
        *,
        test_app_llm_key: str,
        budget: LLMBudgetCap,
        provider: LLMProviderFn,
        env: Mapping[str, str] | None = None,
        forbidden_key_hashes: Sequence[str] = (),
        model_classifier: ModelClassifierFn | None = None,
    ) -> None:
        if env is not None:
            assert_zero_judge_or_vault_keys(env)
        if not test_app_llm_key or not test_app_llm_key.strip():
            raise LiveUATError(
                "MISSING_TEST_APP_LLM_KEY",
                "live_llm_call requires a non-empty capped TEST_APP_LLM_KEY",
            )
        key_hash = sha256_text(test_app_llm_key)
        if key_hash in set(forbidden_key_hashes):
            raise LiveUATError(
                "TEST_KEY_REUSES_JUDGE_OR_VAULT_KEY",
                "TEST_APP_LLM_KEY MUST be strictly isolated from Judge/Vault keys",
            )
        self._key = test_app_llm_key
        self._key_fingerprint = key_hash[:12]
        self.budget = budget
        self._provider = provider
        self._model_classifier = model_classifier
        self.calls: list[dict[str, Any]] = []
        self.injection_alerts: list[dict[str, Any]] = []
        self.tokens_used = 0
        self.cost_usd = 0.0

    def invoke(self, prompt: str) -> dict[str, Any]:
        if len(self.calls) >= self.budget.max_calls:
            raise LiveUATError(
                "LLM_CALL_CAP_EXCEEDED",
                f"exceeded max_calls={self.budget.max_calls}",
            )
        if self.tokens_used >= self.budget.max_total_tokens:
            raise LiveUATError(
                "LLM_TOKEN_CAP_EXCEEDED",
                f"exceeded max_total_tokens={self.budget.max_total_tokens}",
            )
        if self.cost_usd >= self.budget.max_cost_usd:
            raise LiveUATError(
                "LLM_COST_CAP_EXCEEDED",
                f"exceeded max_cost_usd={self.budget.max_cost_usd}",
            )

        raw = self._provider(self._key, prompt)
        response_text = str(raw.get("text", ""))
        tokens = int(raw.get("tokens", max(1, (len(prompt) + len(response_text)) // 4)))
        cost = float(raw.get("cost_usd", 0.0))

        if self.tokens_used + tokens > self.budget.max_total_tokens:
            raise LiveUATError(
                "LLM_TOKEN_CAP_EXCEEDED",
                f"call would push total tokens to {self.tokens_used + tokens} > {self.budget.max_total_tokens}",
            )
        if self.cost_usd + cost > self.budget.max_cost_usd + 1e-9:
            raise LiveUATError(
                "LLM_COST_CAP_EXCEEDED",
                f"call would push cost to {self.cost_usd + cost:.4f} > {self.budget.max_cost_usd:.4f}",
            )

        self.tokens_used += tokens
        self.cost_usd += cost

        inj = scan_prompt_injection(
            response_text,
            source="live_llm_response",
            model_classifier=self._model_classifier,
        )
        if inj["quarantined"]:
            self.injection_alerts.append(inj)

        record = {
            "seq": len(self.calls) + 1,
            "ts_utc": _utc_now(),
            "key_fingerprint": self._key_fingerprint,
            "prompt_sha256": sha256_text(prompt),
            "response_sha256": sha256_text(response_text),
            "tokens": tokens,
            "cost_usd": round(cost, 6),
            "prompt_injection_quarantined": inj["quarantined"],
        }
        self.calls.append(record)
        return {
            **record,
            "response_text": "[QUARANTINED_UNTRUSTED_OUTPUT]" if inj["quarantined"] else response_text,
        }

    def causal_output_delta(self) -> dict[str, Any]:
        distinct_prompts = {c["prompt_sha256"] for c in self.calls}
        distinct_responses = {c["response_sha256"] for c in self.calls}
        causal_ok = (
            len(distinct_responses) >= 2
            if len(distinct_prompts) >= 2
            else len(distinct_responses) >= 1
        )
        return {
            "causal_delta_observed": causal_ok,
            "call_count": len(self.calls),
            "tokens_used": self.tokens_used,
            "cost_usd": round(self.cost_usd, 6),
            "distinct_prompts": len(distinct_prompts),
            "distinct_responses": len(distinct_responses),
            "transcript_sha256": canonical_sha256(self.calls),
        }


# ---------------------------------------------------------------------------
# Mode (c): Split Container A (SUT) + Container B CaMeL Q-LLM Explorer
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ContainerObservation:
    """One deterministic observation emitted by Container A after an action."""

    step: int
    sim_time_ms: int
    render_hash: str
    physics_or_state: dict[str, Any]
    dom_or_ui_tree: dict[str, Any]
    visible_text: str = ""
    failure_detected: bool = False
    failure_reason: str | None = None
    frame_artifact_ref: str | None = None

    def state_vector_hash(self) -> str:
        return canonical_sha256(self.physics_or_state)

    def dom_hash(self) -> str:
        return canonical_sha256(self.dom_or_ui_tree)

    def composite_state_hash(self) -> str:
        return canonical_sha256(
            {
                "render_hash": self.render_hash,
                "state_hash": self.state_vector_hash(),
                "dom_hash": self.dom_hash(),
            }
        )


@runtime_checkable
class ContainerAAdapter(Protocol):
    """Protocol for Container A (isolated SUT with Xvfb+Mesa llvmpipe or GPU)."""

    def reset(self, *, seed: int, fixed_timestep_ms: int) -> ContainerObservation: ...

    def apply_action(self, intent: Mapping[str, Any]) -> ContainerObservation: ...

    def spawn_clean(self) -> "ContainerAAdapter": ...

    def runtime_rung(self) -> str: ...


@runtime_checkable
class ContainerBQLLMAdapter(Protocol):
    """Protocol for Container B CaMeL-quarantined Q-LLM (schema intents ONLY)."""

    def plan_next_action(
        self,
        sanitized_observation: Mapping[str, Any],
        turn_index: int,
        allowed_actions: Sequence[str],
    ) -> dict[str, Any]: ...


def build_split_container_specs(
    *,
    sut_image: str,
    qllm_image: str,
    fixed_timestep_ms: int = 16,
    use_gpu: bool = False,
    display: str = ":99",
    ipc_socket_path: str = "/run/oracle-ipc/action.sock",
) -> dict[str, Any]:
    """Build hardened OCI specs for Container A (SUT) & Container B (CaMeL Q-LLM).

    Enforces physical split:
    - Container A has app + Xvfb + Mesa ``llvmpipe`` (or GPU + fixed timestep),
      read-only rootfs, cap-drop ALL, 0 Vault/Judge keys.
    - Container B has ZERO SUT filesystem mounts, ZERO exec rights on Container A,
      0 Vault/Judge keys, and only the schema-checked action IPC socket.
    """

    container_a_env = {
        "DISPLAY": display,
        "ORACLE_FIXED_TIMESTEP_MS": str(fixed_timestep_ms),
        "ORACLE_IPC_SOCKET": ipc_socket_path,
        "ORACLE_PASS_AUTHORITY": "NONE",
    }
    container_a_flags = [
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--tmpfs=/tmp:rw,noexec,nosuid,size=256m",
    ]
    if use_gpu:
        container_a_flags.append("--gpus=all")
        container_a_env["ORACLE_RENDER_BACKEND"] = "real_gpu"
        achieved_rung = "real_gpu"
    else:
        container_a_env["LIBGL_ALWAYS_SOFTWARE"] = "1"
        container_a_env["LP_NUM_THREADS"] = "2"
        container_a_env["MESA_GL_VERSION_OVERRIDE"] = "3.3"
        container_a_env["ORACLE_RENDER_BACKEND"] = "xvfb_mesa_llvmpipe"
        achieved_rung = "cpu_software_gl"

    return {
        "schema_version": "2.0",
        "achieved_rung": achieved_rung,
        "fixed_timestep_ms": fixed_timestep_ms,
        "vault_or_judge_keys_injected": False,
        "pass_authority": False,
        "container_a_sut": {
            "role": "SUT_APP_CONTAINER",
            "image": sut_image,
            "flags": container_a_flags,
            "env": container_a_env,
            "mounts": [f"{ipc_socket_path}:{ipc_socket_path}:rw"],
            "vault_keys": [],
            "judge_keys": [],
            "xvfb_command": None
            if use_gpu
            else f"Xvfb {display} -screen 0 1280x720x24 -ac +extension GLX +render -noreset",
        },
        "container_b_qllm": {
            "role": "CAMEL_QUARANTINED_QLLM",
            "image": qllm_image,
            "flags": [
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--network=none",
            ],
            "env": {
                "ORACLE_CAMEL_QUARANTINE": "1",
                "ORACLE_IPC_SOCKET": ipc_socket_path,
                "ORACLE_MAX_TURNS": str(MAX_QLLM_TURNS),
                "ORACLE_PASS_AUTHORITY": "NONE",
            },
            "mounts": [f"{ipc_socket_path}:{ipc_socket_path}:rw"],
            "sut_filesystem_access": False,
            "sut_exec_access": False,
            "vault_keys": [],
            "judge_keys": [],
        },
    }


class SubprocessContainerAAdapter:
    """Concrete JSON-lines subprocess adapter for Container A SUT execution."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        cwd: str | pathlib.Path,
        rung: str = "cpu_software_gl",
        extra_env: Mapping[str, str] | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        self._command = list(command)
        self._cwd = pathlib.Path(cwd)
        self._rung = rung
        self._extra_env = dict(extra_env or {})
        self._timeout = timeout_seconds
        self._proc: subprocess.Popen[str] | None = None

    def _start(self) -> None:
        self.close()
        scrubbed, findings = build_scrubbed_env(extra_allowlist=self._extra_env)
        if findings:
            raise LiveUATError(
                "CONTAINER_A_UNSAFE_ENV",
                "; ".join(f["detail"] for f in findings),
            )
        assert_zero_judge_or_vault_keys(scrubbed)
        self._proc = subprocess.Popen(
            self._command,
            cwd=str(self._cwd),
            env=scrubbed,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def _rpc(self, message: Mapping[str, Any]) -> ContainerObservation:
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise LiveUATError("CONTAINER_A_NOT_STARTED", "Container A process is not running")
        self._proc.stdin.write(canonical_json(dict(message)) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            raise LiveUATError("CONTAINER_A_EXITED", "Container A closed stdout unexpectedly")
        raw = json.loads(line)
        return ContainerObservation(
            step=int(raw["step"]),
            sim_time_ms=int(raw["sim_time_ms"]),
            render_hash=str(raw["render_hash"]),
            physics_or_state=dict(raw.get("physics_or_state", {})),
            dom_or_ui_tree=dict(raw.get("dom_or_ui_tree", {})),
            visible_text=str(raw.get("visible_text", "")),
            failure_detected=bool(raw.get("failure_detected", False)),
            failure_reason=raw.get("failure_reason"),
            frame_artifact_ref=raw.get("frame_artifact_ref"),
        )

    def reset(self, *, seed: int, fixed_timestep_ms: int) -> ContainerObservation:
        self._start()
        return self._rpc({"op": "reset", "seed": seed, "fixed_timestep_ms": fixed_timestep_ms})

    def apply_action(self, intent: Mapping[str, Any]) -> ContainerObservation:
        return self._rpc({"op": "action", "intent": dict(intent)})

    def spawn_clean(self) -> "SubprocessContainerAAdapter":
        return SubprocessContainerAAdapter(
            self._command,
            cwd=self._cwd,
            rung=self._rung,
            extra_env=self._extra_env,
            timeout_seconds=self._timeout,
        )

    def runtime_rung(self) -> str:
        return self._rung

    def close(self) -> None:
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None


DEFAULT_ALLOWED_QLLM_ACTIONS: tuple[str, ...] = (
    "click",
    "type_text",
    "key_press",
    "pointer_move",
    "step_sim",
    "set_control",
    "select_option",
    "scroll",
    "wait_tick",
    "assert_observation",
    "stop",
)


def _detect_state_cycle(state_hashes: Sequence[str], repeat_threshold: int = 3) -> tuple[bool, str | None]:
    """Detect both static repetition (X, X, X) and periodic cycles (A, B, A, B)."""

    if not state_hashes:
        return False, None
    latest = state_hashes[-1]
    if state_hashes.count(latest) >= repeat_threshold:
        return True, f"state_hash repeated {state_hashes.count(latest)} times"
    # Detect exact period-k cycle (k in 2..4) repeated back-to-back.
    n = len(state_hashes)
    for period in (2, 3, 4):
        if n >= 2 * period:
            if list(state_hashes[-period:]) == list(state_hashes[-2 * period : -period]):
                return True, f"periodic state cycle of length {period} detected"
    return False, None


def replay_bug_in_clean_container(
    container_a: ContainerAAdapter,
    *,
    seed: int,
    fixed_timestep_ms: int,
    action_intents: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Replay a discovered failure from a fresh Container A state deterministically."""

    fresh = container_a.spawn_clean()
    try:
        obs = fresh.reset(seed=seed, fixed_timestep_ms=fixed_timestep_ms)
        replay_hashes = [obs.composite_state_hash()]
        reproduced = obs.failure_detected
        failure_reason = obs.failure_reason
        executed_turns = 0

        for intent in action_intents:
            if reproduced:
                break
            obs = fresh.apply_action(intent)
            executed_turns += 1
            replay_hashes.append(obs.composite_state_hash())
            if obs.failure_detected:
                reproduced = True
                failure_reason = obs.failure_reason
                break

        replay_script = {
            "schema_version": "2.0",
            "seed": seed,
            "fixed_timestep_ms": fixed_timestep_ms,
            "actions": [dict(a) for a in action_intents],
        }
        return {
            "clean_container_replayed": True,
            "reproduced": reproduced,
            "failure_reason": failure_reason,
            "executed_turns": executed_turns,
            "replay_state_hashes": replay_hashes,
            "replay_script": replay_script,
            "replay_script_sha256": canonical_sha256(replay_script),
        }
    finally:
        close_fn = getattr(fresh, "close", None)
        if callable(close_fn):
            close_fn()


def run_interactive_qllm_uat(
    *,
    container_a: ContainerAAdapter,
    container_b: ContainerBQLLMAdapter,
    declared_rung: str = "cpu_software_gl",
    seed: int = 1337,
    fixed_timestep_ms: int = 16,
    max_turns: int = MAX_QLLM_TURNS,
    cycle_repeat_threshold: int = 3,
    allowed_actions: Sequence[str] = DEFAULT_ALLOWED_QLLM_ACTIONS,
    env: Mapping[str, str] | None = None,
    model_classifier: ModelClassifierFn | None = None,
) -> dict[str, Any]:
    """Run split Container A / Container B CaMeL Q-LLM live exploration."""

    if env is not None:
        assert_zero_judge_or_vault_keys(env)
    if max_turns < 1 or max_turns > MAX_QLLM_TURNS:
        raise LiveUATError(
            "QLLM_TURN_CAP_INVALID",
            f"max_turns={max_turns} violates SPEC-V2 hard cap 1..{MAX_QLLM_TURNS}",
        )

    achieved_rung = container_a.runtime_rung()
    honest_rung, rung_failure, _ = enforce_verified_at_rung(
        declared_rung=declared_rung,
        claimed_verified_at=achieved_rung,
        achieved_environment_rung=achieved_rung,
    )

    obs = container_a.reset(seed=seed, fixed_timestep_ms=fixed_timestep_ms)
    state_hashes: list[str] = [obs.composite_state_hash()]
    turn_records: list[dict[str, Any]] = []
    executed_intents: list[dict[str, Any]] = []
    injection_alerts: list[dict[str, Any]] = []

    render_deltas = 0
    physics_deltas = 0
    dom_deltas = 0
    cycle_killed = False
    cycle_reason: str | None = None
    failure_discovered = obs.failure_detected
    failure_reason = obs.failure_reason
    termination_reason = "completed"

    allowed_set = set(allowed_actions)

    for turn in range(1, max_turns + 1):
        # Scan ALL untrusted SUT text + DOM strings BEFORE Container B sees them.
        safe_text, text_scan = sanitize_untrusted_text_for_qllm(
            obs.visible_text, model_classifier=model_classifier
        )
        dom_scan = scan_prompt_injection(
            obs.dom_or_ui_tree,
            source="container_a_dom",
            model_classifier=model_classifier,
        )
        turn_quarantined = text_scan["quarantined"] or dom_scan["quarantined"]
        if text_scan["quarantined"]:
            injection_alerts.append({"turn": turn, **text_scan})
        if dom_scan["quarantined"]:
            injection_alerts.append({"turn": turn, **dom_scan})

        sanitized_obs = {
            "step": obs.step,
            "sim_time_ms": obs.sim_time_ms,
            "render_hash": obs.render_hash,
            "physics_or_state": obs.physics_or_state,
            "dom_or_ui_tree": {"quarantined": True} if dom_scan["quarantined"] else obs.dom_or_ui_tree,
            "visible_text": safe_text,
            "quarantined_untrusted_output": turn_quarantined,
        }

        intent = container_b.plan_next_action(sanitized_obs, turn, list(allowed_actions))
        schema_res = validate_v2_schema("qllm-action-intent", intent)
        if not schema_res["valid"]:
            raise LiveUATError(
                "CAMEL_ACTION_SCHEMA_VIOLATION",
                "Container B emitted non-schema action intent: "
                + "; ".join(e["message"] for e in schema_res["errors"]),
            )
        if intent["action_type"] not in allowed_set:
            raise LiveUATError(
                "CAMEL_ACTION_NOT_ALLOWLISTED",
                f"action_type {intent['action_type']!r} not in allowed actions",
            )
        if intent["turn_index"] != turn:
            raise LiveUATError(
                "CAMEL_TURN_INDEX_MISMATCH",
                f"expected turn_index={turn}, got {intent['turn_index']}",
            )

        if intent["action_type"] == "stop":
            termination_reason = "qllm_stop"
            break

        prev_render = obs.render_hash
        prev_state = obs.state_vector_hash()
        prev_dom = obs.dom_hash()

        next_obs = container_a.apply_action(intent)
        executed_intents.append(dict(intent))

        r_delta = next_obs.render_hash != prev_render
        p_delta = next_obs.state_vector_hash() != prev_state
        d_delta = next_obs.dom_hash() != prev_dom
        if r_delta:
            render_deltas += 1
        if p_delta:
            physics_deltas += 1
        if d_delta:
            dom_deltas += 1

        comp_hash = next_obs.composite_state_hash()
        state_hashes.append(comp_hash)

        turn_records.append(
            {
                "turn": turn,
                "action_type": intent["action_type"],
                "target": intent["target"],
                "sim_time_ms": next_obs.sim_time_ms,
                "composite_state_hash": comp_hash,
                "causal_deltas": {
                    "render": r_delta,
                    "physics_or_state": p_delta,
                    "dom_or_ui": d_delta,
                },
                "quarantined_input": turn_quarantined,
                "failure_detected": next_obs.failure_detected,
            }
        )
        obs = next_obs

        if obs.failure_detected:
            failure_discovered = True
            failure_reason = obs.failure_reason or "sut_invariant_violation"
            termination_reason = "failure_discovered"
            break

        is_cycle, cyc_msg = _detect_state_cycle(
            state_hashes, repeat_threshold=cycle_repeat_threshold
        )
        if is_cycle:
            cycle_killed = True
            cycle_reason = cyc_msg
            termination_reason = "cycle_kill"
            break
    else:
        termination_reason = "max_turns_reached"

    replay_report: dict[str, Any] | None = None
    if failure_discovered:
        replay_report = replay_bug_in_clean_container(
            container_a,
            seed=seed,
            fixed_timestep_ms=fixed_timestep_ms,
            action_intents=executed_intents,
        )

    causal_3way = {
        "render_delta_count": render_deltas,
        "physics_or_state_delta_count": physics_deltas,
        "dom_or_ui_delta_count": dom_deltas,
        "all_three_channels_observed": (
            render_deltas > 0 and physics_deltas > 0 and dom_deltas > 0
        ),
        "any_causal_delta_observed": (
            render_deltas > 0 or physics_deltas > 0 or dom_deltas > 0
        ),
    }

    evidence = {
        "mode": "interactive_qllm_video",
        "pass_authority": False,
        "verdict_authority": "EVIDENCE_ONLY",
        "vault_keys_present": False,
        "judge_keys_present": False,
        "declared_rung": declared_rung,
        "verified_at": honest_rung,
        "rung_failure_class": rung_failure,
        "seed": seed,
        "fixed_timestep_ms": fixed_timestep_ms,
        "turns_executed": len(turn_records),
        "max_turns_cap": max_turns,
        "termination_reason": termination_reason,
        "cycle_killed": cycle_killed,
        "cycle_reason": cycle_reason,
        "causal_3way_deltas": causal_3way,
        "prompt_injection_alerts": injection_alerts,
        "failure_discovered": failure_discovered,
        "failure_reason": failure_reason,
        "clean_container_replay": replay_report,
        "turns": turn_records,
    }
    evidence["evidence_sha256"] = canonical_sha256(evidence)
    return evidence


# ---------------------------------------------------------------------------
# Mode (d): Stage 4 Physical Hardware / Robot Bench Adapter
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class HardwareCycleProof:
    """Timestamped camera + raw sensor telemetry captured across one real cycle."""

    cycle_index: int
    started_at_utc: str
    completed_at_utc: str
    camera_frames: tuple[dict[str, Any], ...]  # [{"ts_utc": ..., "frame_sha256": ..., "phase": "pre|active|post"}]
    sensor_readings: tuple[dict[str, Any], ...]  # [{"ts_utc": ..., "channel": ..., "value": float, "unit": ...}]
    actuation_ok: bool
    safety_abort_triggered: bool = False
    notes: str = ""


@runtime_checkable
class HardwareBenchAdapter(Protocol):
    """Domain-agnostic Stage 4 physical hardware/robotics bench protocol."""

    def bench_id(self) -> str: ...

    def execute_cycle(self, cycle_index: int, recipe_or_command: Mapping[str, Any]) -> HardwareCycleProof: ...


def run_hardware_bench_uat(
    *,
    bench: HardwareBenchAdapter,
    cycle_commands: Sequence[Mapping[str, Any]],
    min_cycles: int = 1,
    declared_rung: str = "live_sandbox",
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Execute >=1 real physical bench actuation/work cycle and verify camera+sensor deltas."""

    if env is not None:
        assert_zero_judge_or_vault_keys(env)
    if min_cycles < 1:
        raise LiveUATError("INVALID_MIN_CYCLES", "physical_hardware_bench requires min_cycles >= 1")
    if len(cycle_commands) < min_cycles:
        raise LiveUATError(
            "INSUFFICIENT_BENCH_CYCLES",
            f"supplied {len(cycle_commands)} cycle(s), required >= {min_cycles}",
        )

    honest_rung, rung_failure, _ = enforce_verified_at_rung(
        declared_rung=declared_rung,
        claimed_verified_at="live_sandbox",
        achieved_environment_rung="live_sandbox",
    )

    cycles: list[dict[str, Any]] = []
    all_camera_deltas_ok = True
    all_sensor_deltas_ok = True
    any_safety_abort = False
    all_actuations_ok = True

    for idx, cmd in enumerate(cycle_commands, start=1):
        proof = bench.execute_cycle(idx, cmd)
        frame_hashes = [str(f.get("frame_sha256", "")) for f in proof.camera_frames if f.get("frame_sha256")]
        camera_delta = len(set(frame_hashes)) >= 2

        # Group numeric sensor values by channel and require causal measurement change.
        by_channel: dict[str, list[float]] = {}
        for reading in proof.sensor_readings:
            ch = str(reading.get("channel") or "default")
            try:
                val = float(reading["value"])
            except (KeyError, TypeError, ValueError):
                continue
            by_channel.setdefault(ch, []).append(val)

        channel_deltas = {
            ch: round(max(vals) - min(vals), 6)
            for ch, vals in by_channel.items()
            if len(vals) >= 2
        }
        sensor_delta = any(delta > 0.0 for delta in channel_deltas.values())

        if not camera_delta:
            all_camera_deltas_ok = False
        if not sensor_delta:
            all_sensor_deltas_ok = False
        if proof.safety_abort_triggered:
            any_safety_abort = True
        if not proof.actuation_ok:
            all_actuations_ok = False

        cycles.append(
            {
                "cycle_index": proof.cycle_index,
                "started_at_utc": proof.started_at_utc,
                "completed_at_utc": proof.completed_at_utc,
                "camera_frame_count": len(proof.camera_frames),
                "distinct_camera_hashes": len(set(frame_hashes)),
                "camera_delta_observed": camera_delta,
                "sensor_reading_count": len(proof.sensor_readings),
                "sensor_channel_deltas": channel_deltas,
                "sensor_delta_observed": sensor_delta,
                "actuation_ok": proof.actuation_ok,
                "safety_abort_triggered": proof.safety_abort_triggered,
                "camera_frames_sha256": canonical_sha256(list(proof.camera_frames)),
                "sensor_telemetry_sha256": canonical_sha256(list(proof.sensor_readings)),
            }
        )

    evidence = {
        "mode": "physical_hardware_bench",
        "bench_id": bench.bench_id(),
        "pass_authority": False,
        "verdict_authority": "EVIDENCE_ONLY",
        "vault_keys_present": False,
        "judge_keys_present": False,
        "declared_rung": declared_rung,
        "verified_at": honest_rung,
        "rung_failure_class": rung_failure,
        "cycles_executed": len(cycles),
        "min_cycles_required": min_cycles,
        "camera_causal_delta_observed": all_camera_deltas_ok,
        "sensor_causal_delta_observed": all_sensor_deltas_ok,
        "all_actuations_ok": all_actuations_ok,
        "any_safety_abort": any_safety_abort,
        "cycles": cycles,
    }
    evidence["evidence_sha256"] = canonical_sha256(evidence)
    return evidence


# ---------------------------------------------------------------------------
# Mode (e): Scripted Live CLI / Daemon Invocation (scripted_live_cli)
# ---------------------------------------------------------------------------


def run_scripted_live_cli_uat(
    *,
    steps: Sequence[Mapping[str, Any]],
    cwd: str | pathlib.Path,
    declared_rung: str = "live_sandbox",
    achieved_rung: str = "live_sandbox",
    env: Mapping[str, str] | None = None,
    timeout_seconds: float = 15.0,
    model_classifier: ModelClassifierFn | None = None,
) -> dict[str, Any]:
    """Run live stateful CLI steps with scrubbed env and causal output/state deltas."""

    if env is not None:
        assert_zero_judge_or_vault_keys(env)
    scrubbed, findings = build_scrubbed_env(source_env=None)
    if findings:
        raise LiveUATError("LIVE_CLI_UNSAFE_ENV", "; ".join(f["detail"] for f in findings))
    assert_zero_judge_or_vault_keys(scrubbed)

    honest_rung, rung_failure, _ = enforce_verified_at_rung(
        declared_rung=declared_rung,
        claimed_verified_at=achieved_rung,
        achieved_environment_rung=achieved_rung,
    )

    transcripts: list[dict[str, Any]] = []
    injection_alerts: list[dict[str, Any]] = []

    for idx, step in enumerate(steps, start=1):
        argv = [str(a) for a in step["argv"]]
        stdin_text = str(step.get("stdin", ""))
        proc = subprocess.run(
            argv,
            input=stdin_text,
            cwd=str(cwd),
            env=scrubbed,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        inj = scan_prompt_injection(
            {"stdout": proc.stdout, "stderr": proc.stderr},
            source=f"scripted_live_cli:{idx}",
            model_classifier=model_classifier,
        )
        if inj["quarantined"]:
            injection_alerts.append(inj)
        transcripts.append(
            {
                "step": idx,
                "argv_sha256": canonical_sha256(argv),
                "stdin_sha256": sha256_text(stdin_text),
                "exit_code": proc.returncode,
                "stdout_sha256": sha256_text(proc.stdout),
                "stderr_sha256": sha256_text(proc.stderr),
                "prompt_injection_quarantined": inj["quarantined"],
            }
        )

    distinct_inputs = {(t["argv_sha256"], t["stdin_sha256"]) for t in transcripts}
    distinct_outputs = {(t["exit_code"], t["stdout_sha256"], t["stderr_sha256"]) for t in transcripts}
    causal_ok = (
        len(distinct_outputs) >= 2
        if len(distinct_inputs) >= 2
        else len(distinct_outputs) >= 1
    )

    evidence = {
        "mode": "scripted_live_cli",
        "pass_authority": False,
        "verdict_authority": "EVIDENCE_ONLY",
        "vault_keys_present": False,
        "judge_keys_present": False,
        "declared_rung": declared_rung,
        "verified_at": honest_rung,
        "rung_failure_class": rung_failure,
        "steps_executed": len(transcripts),
        "causal_delta_observed": causal_ok,
        "prompt_injection_alerts": injection_alerts,
        "transcripts": transcripts,
    }
    evidence["evidence_sha256"] = canonical_sha256(evidence)
    return evidence


# ---------------------------------------------------------------------------
# Top-level Pluggable Job 1B Orchestrator
# ---------------------------------------------------------------------------


def build_job1b_manifest(
    *,
    task_id: str,
    change_type: str,
    head_sha: str,
    tree_hash: str,
    ac_evidences: Sequence[Mapping[str, Any]],
    env: Mapping[str, str] | None = None,
    skip_requested: bool = False,
    owner_waiver: Mapping[str, Any] | None = None,
    owner_secret_key: str | bytes | None = None,
    host_evidence_key: str | bytes | None = None,
    out_path: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Assemble the Job 1B evidence manifest (STRICTLY zero PASS authority)."""

    if env is not None:
        assert_zero_judge_or_vault_keys(env)

    mandatory = change_type in {"feature", "bugfix"}
    violations: list[dict[str, str]] = []
    waiver_verified = False

    if skip_requested:
        if mandatory:
            ok, msg = verify_owner_waiver(
                owner_waiver,
                task_id=task_id,
                head_sha=head_sha,
                tree_hash=tree_hash,
                owner_secret_key=owner_secret_key,
            )
            waiver_verified = ok
            if not ok:
                violations.append({"code": "JOB1B_MANDATORY_SKIP_DENIED", "message": msg})
        else:
            waiver_verified = True
    elif mandatory and not ac_evidences:
        violations.append(
            {
                "code": "JOB1B_NO_LIVE_EVIDENCE",
                "message": f"change_type={change_type!r} mandates >=1 Job 1B live UAT mode",
            }
        )

    for idx, item in enumerate(ac_evidences):
        mode = item.get("mode")
        if mode not in JOB1B_MODES:
            violations.append(
                {
                    "code": "UNKNOWN_JOB1B_MODE",
                    "message": f"evidence[{idx}] mode {mode!r} not in {JOB1B_MODES}",
                }
            )
        if item.get("pass_authority") is not False:
            violations.append(
                {
                    "code": "ILLEGAL_PASS_AUTHORITY",
                    "message": f"evidence[{idx}] MUST NOT claim PASS authority",
                }
            )
        if item.get("vault_keys_present") is not False or item.get("judge_keys_present") is not False:
            violations.append(
                {
                    "code": "FORBIDDEN_SECRET_IN_JOB1B",
                    "message": f"evidence[{idx}] reported Vault or Judge key presence",
                }
            )
        if item.get("rung_failure_class"):
            violations.append(
                {
                    "code": str(item["rung_failure_class"]),
                    "message": f"evidence[{idx}] rung enforcement failed",
                }
            )
        # Mode-specific causal delta audit checks.
        if mode == "interactive_qllm_video":
            deltas = item.get("causal_3way_deltas") or {}
            if not deltas.get("any_causal_delta_observed"):
                violations.append(
                    {
                        "code": "STATIC_OR_NO_CAUSAL_DELTA",
                        "message": f"evidence[{idx}] interactive_qllm_video showed zero causal deltas",
                    }
                )
        elif mode == "physical_hardware_bench":
            if not item.get("camera_causal_delta_observed") or not item.get("sensor_causal_delta_observed"):
                violations.append(
                    {
                        "code": "MISSING_HARDWARE_CAUSAL_DELTA",
                        "message": f"evidence[{idx}] hardware bench requires both camera and sensor deltas",
                    }
                )
            if item.get("cycles_executed", 0) < 1:
                violations.append(
                    {
                        "code": "ZERO_HARDWARE_CYCLES",
                        "message": f"evidence[{idx}] executed 0 hardware cycles",
                    }
                )
        elif mode in {"live_net_or_api", "live_llm_call", "scripted_live_cli"}:
            if item.get("causal_delta_observed") is False:
                violations.append(
                    {
                        "code": "STATIC_OR_NO_CAUSAL_DELTA",
                        "message": f"evidence[{idx}] {mode} failed causal delta audit",
                    }
                )

    rungs = [
        str(e["verified_at"])
        for e in ac_evidences
        if isinstance(e.get("verified_at"), str) and e["verified_at"] in RUNG_RANK
    ]
    if any(r == "human_required" for r in rungs):
        overall_rung = "human_required"
    elif rungs:
        overall_rung = min(rungs, key=lambda r: RUNG_RANK[r])
    else:
        overall_rung = "human_required" if skip_requested else "mocked_local"

    manifest: dict[str, Any] = {
        "schema_version": "2.0",
        "job": "Job_1B_Live_UAT",
        "task_id": task_id,
        "change_type": change_type,
        "head_sha": head_sha,
        "tree_hash": tree_hash,
        "pass_authority": False,
        "verdict_authority": "EVIDENCE_ONLY",
        "vault_keys_present": False,
        "judge_keys_present": False,
        "verified_at": overall_rung,
        "skip_requested": skip_requested,
        "owner_waiver_verified": waiver_verified,
        "evidence_bundle_valid": not violations,
        "violations": violations,
        "ac_evidences": [dict(e) for e in ac_evidences],
        "generated_at": _utc_now(),
    }
    manifest["manifest_sha256"] = canonical_sha256(manifest)
    if host_evidence_key is not None:
        key = (
            host_evidence_key.encode("utf-8")
            if isinstance(host_evidence_key, str)
            else host_evidence_key
        )
        sig = hmac.new(
            key, canonical_json(manifest).encode("utf-8"), hashlib.sha256
        ).hexdigest()
        manifest["host_evidence_sig"] = f"hmac-sha256:{sig}"

    if out_path is not None:
        target = pathlib.Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(dump_json(manifest), encoding="utf-8", newline="\n")
    return manifest
