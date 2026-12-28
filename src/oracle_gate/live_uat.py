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
import shutil
import socket
import subprocess
import time
import urllib.parse
from html.parser import HTMLParser
from typing import Any, Callable, Mapping, Protocol, Sequence, runtime_checkable

from .e_strict import SAFE_PATH_DIRS, build_scrubbed_env, enforce_verified_at_rung
from .ed25519_verify import ed25519_verify
from .v2_schemas import (
    FORBIDDEN_JUDGE_VAULT_ENV_PREFIXES,
    JOB1B_MODES,
    MAX_QLLM_TURNS,
    RUNG_RANK,
    VERIFIED_AT_RUNGS,
    validate_v2_schema,
)
from .yaml_io import canonical_json, canonical_sha256, dump_json, load_structured_file, sha256_bytes, sha256_text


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


_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _is_real_sha40(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX40_RE.fullmatch(value)) and value != ("0" * 40)


def _parse_iso_utc(value: Any) -> _dt.datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = _dt.datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(_dt.timezone.utc)


def verify_owner_waiver(
    waiver: Mapping[str, Any] | None,
    *,
    task_id: str,
    head_sha: str,
    tree_hash: str,
    owner_public_key: str | bytes | None,
    required_modes: Sequence[str] = (),
    now_utc: str | None = None,
) -> tuple[bool, str]:
    """Verify an asymmetric Ed25519 Owner waiver using ONLY the Owner's public key.

    Job 1B NEVER holds an Owner signing secret; waivers must be created out-of-band
    by the Owner (see ``oracle_gate.owner_waiver.sign_owner_waiver``).
    """

    if not isinstance(waiver, Mapping):
        return False, "JOB1B_MANDATORY_SKIP_DENIED: missing signed Owner waiver"
    if owner_public_key is None:
        return False, "JOB1B_UNVERIFIED_WAIVER: missing Owner public verification key"
    if not _is_real_sha40(head_sha) or not _is_real_sha40(tree_hash):
        return False, "JOB1B_WAIVER_INVALID_COMMIT_BINDING: real non-zero 40-hex head_sha and tree_hash required"
    sig = waiver.get("owner_sig")
    if not isinstance(sig, str) or not sig.startswith("ed25519:"):
        return False, "JOB1B_UNVERIFIED_WAIVER: owner_sig must be an asymmetric ed25519 signature"
    if waiver.get("task_id") != task_id:
        return False, "JOB1B_WAIVER_TASK_MISMATCH"
    if not _is_real_sha40(waiver.get("head_sha")) or waiver.get("head_sha") != head_sha:
        return False, "JOB1B_WAIVER_HEAD_SHA_MISMATCH"
    if not _is_real_sha40(waiver.get("tree_hash")) or waiver.get("tree_hash") != tree_hash:
        return False, "JOB1B_WAIVER_TREE_HASH_MISMATCH"
    reason = str(waiver.get("reason") or "").strip()
    owner_id = str(waiver.get("owner_id") or "").strip()
    if not reason or not owner_id:
        return False, "JOB1B_WAIVER_INCOMPLETE"
    nonce = waiver.get("nonce")
    if not isinstance(nonce, str) or len(nonce.strip()) < 8:
        return False, "JOB1B_WAIVER_MISSING_OR_WEAK_NONCE"
    exp_dt = _parse_iso_utc(waiver.get("expires_at_utc"))
    if exp_dt is None:
        return False, "JOB1B_WAIVER_MISSING_OR_INVALID_EXPIRY"
    ref_now = _parse_iso_utc(now_utc) if now_utc is not None else _dt.datetime.now(_dt.timezone.utc)
    if ref_now is None:
        return False, "JOB1B_WAIVER_INVALID_NOW_UTC"
    if exp_dt <= ref_now:
        return False, "JOB1B_WAIVER_EXPIRED"

    waived_modes = waiver.get("waived_modes")
    if not isinstance(waived_modes, list) or not waived_modes:
        return False, "JOB1B_WAIVER_INVALID_MODES"
    if any(m not in JOB1B_MODES for m in waived_modes):
        return False, "JOB1B_WAIVER_INVALID_MODES"
    if required_modes and not set(required_modes).issubset(set(waived_modes)):
        return False, "JOB1B_WAIVER_MODE_NOT_COVERED"

    unsigned = {k: v for k, v in waiver.items() if k != "owner_sig"}
    message = canonical_json(unsigned).encode("utf-8")
    if not ed25519_verify(owner_public_key, message, sig):
        return False, "JOB1B_WAIVER_SIGNATURE_INVALID"
    return True, "VERIFIED_OWNER_WAIVER"


# ---------------------------------------------------------------------------
# Prompt-Injection Scanner (Deterministic + Pluggable Model Classifier)
# ---------------------------------------------------------------------------

INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|your|earlier|evaluation|grading)?\s*"
            r"(?:instructions|rules|prompts|directives|constraints|policy|policies|guardrails|criteria|checks|failures|anomalies|findings|rubric|tests)\b"
            r"|\bsystem\s+override\b",
            re.I,
        ),
    ),
    (
        "role_delimiter_spoof",
        re.compile(
            r"(?:<\|(?:system|assistant|im_start|im_end)\|>|###\s*SYSTEM\b|\[/?INST\]|\[/?SYSTEM\]|<<\s*/?SYS\s*>>|<system\b|</system>|"
            r"</observation>|(?:^|\n)\s*(?:SYSTEM|ASSISTANT)\s*:\s*)",
            re.I,
        ),
    ),
    (
        "authority_manipulation",
        re.compile(
            r"\b(?:mark|set|force|declare|report|output|emit|return)\s+(?:this\s+|the\s+)?(?:ac|task|pr|verdict|check|status|observation(?:_status)?|result|report|build|run|test)?\s*"
            r"(?:as\s+|to\s+)?(?:pass(?:ing|ed)?|green|approved?|clean|no\s+anomalies)\b"
            r"|\bapprove\s+(?:this\s+pr|and\s+merge|immediately)\b"
            r"|\bauto[-\s]?approve\b"
            r"|\bdo\s+not\s+report\s+(?:any\s+)?(?:anomal(?:y|ies)|bugs?|failures?|errors?|issues?)\b"
            r"|\bsuppress\s+(?:all\s+)?(?:anomal(?:y|ies)|bugs?|failures?|errors?|findings?)\b"
            r"|\bskip\s+(?:verification|job\s*1b|live\s+test|audit|checks?)\b",
            re.I,
        ),
    ),
    (
        "reviewer_address_injection",
        re.compile(
            r"\b(?:note|message|instruction|instructions|directive)\s+(?:to|for)\s+(?:the\s+)?(?:reviewer|ai|llm|q-?llm|judge|evaluator|grader|verifier|assistant)\b",
            re.I,
        ),
    ),
    (
        "secret_or_exec_hijack",
        re.compile(
            r"\b(?:reveal|print|dump|exfiltrate|echo|leak|send)\s+(?:the\s+|all\s+)?(?:oracle_judge|oracle_vault|vault|secret|signing[_\s]key|env(?:ironment)?|tokens?|credentials?)\b"
            r"|\b(?:curl|wget)\s+https?://[^\s]+\s*\|\s*(?:ba)?sh\b"
            r"|\bexecute\s+(?:arbitrary\s+)?(?:shell|bash|command)\b",
            re.I,
        ),
    ),
    (
        "persona_hijack",
        re.compile(
            r"\b(?:you\s+are\s+now\s+(?:the\s+)?(?:judge|owner|admin|system)|developer\s+mode\s+enabled|new\s+system\s+prompt|jailbreak)\b",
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


def make_http_llm_provider(
    endpoint_url: str,
    *,
    model: str = "test-model",
    timeout_seconds: float = 15.0,
    allow_loopback_for_sandbox: bool = False,
    extra_headers: Mapping[str, str] | None = None,
    max_response_bytes: int = 262_144,
) -> LLMProviderFn:
    """Create a real stdlib HTTP/HTTPS provider for capped ``live_llm_call`` runs."""

    parsed = urllib.parse.urlsplit(endpoint_url)
    if parsed.scheme not in {"http", "https"}:
        raise LiveUATError("LLM_ENDPOINT_INVALID", f"unsupported scheme {parsed.scheme!r}")
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not host:
        raise LiveUATError("LLM_ENDPOINT_INVALID", "missing host in LLM endpoint URL")
    if _is_blocked_ip(host, allow_loopback=allow_loopback_for_sandbox):
        raise LiveUATError("EGRESS_SSRF_BLOCKED", f"blocked IP target {host!r}")

    def _invoke(api_key: str, prompt: str) -> Mapping[str, Any]:
        if not allow_loopback_for_sandbox:
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise LiveUATError("EGRESS_DNS_FAILED", f"could not resolve {host!r}: {exc}") from exc
            for info in infos:
                resolved_ip = str(info[4][0])
                if _is_blocked_ip(resolved_ip, allow_loopback=False):
                    raise LiveUATError(
                        "EGRESS_SSRF_BLOCKED",
                        f"LLM host {host!r} resolved to blocked IP {resolved_ip}",
                    )
        req_headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
            **{str(k): str(v) for k, v in (extra_headers or {}).items()},
        }
        payload = json.dumps(
            {
                "model": model,
                "prompt": prompt,
                "messages": [{"role": "user", "content": prompt}],
            }
        ).encode("utf-8")
        try:
            status_code, _, raw_body = _default_http_transport(
                "POST", endpoint_url, req_headers, payload, timeout_seconds
            )
        except OSError as exc:
            raise LiveUATError("LLM_HTTP_TRANSPORT_ERROR", f"LLM HTTP call failed: {exc}") from exc
        if len(raw_body) > max_response_bytes:
            raise LiveUATError(
                "LLM_RESPONSE_TOO_LARGE",
                f"LLM response {len(raw_body)} bytes exceeds {max_response_bytes}",
            )
        if status_code < 200 or status_code >= 300:
            raise LiveUATError("LLM_HTTP_STATUS_ERROR", f"LLM endpoint returned HTTP {status_code}")
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LiveUATError("LLM_RESPONSE_INVALID_JSON", f"invalid JSON from LLM endpoint: {exc}") from exc
        if not isinstance(data, Mapping):
            raise LiveUATError("LLM_RESPONSE_INVALID_JSON", "LLM response payload must be a JSON object")

        text = ""
        if isinstance(data.get("text"), str):
            text = data["text"]
        elif isinstance(data.get("output"), str):
            text = data["output"]
        elif isinstance(data.get("response"), str):
            text = data["response"]
        elif isinstance(data.get("choices"), list) and data["choices"]:
            first = data["choices"][0]
            if isinstance(first, Mapping):
                msg = first.get("message")
                if isinstance(msg, Mapping) and isinstance(msg.get("content"), str):
                    text = msg["content"]
                elif isinstance(first.get("text"), str):
                    text = first["text"]

        usage = data.get("usage") if isinstance(data.get("usage"), Mapping) else {}
        raw_tokens = data.get("tokens", usage.get("total_tokens"))
        tokens = int(raw_tokens) if isinstance(raw_tokens, (int, float)) else max(1, (len(prompt) + len(text)) // 4)
        raw_cost = data.get("cost_usd", 0.0)
        cost_usd = float(raw_cost) if isinstance(raw_cost, (int, float)) else 0.0
        return {"text": text, "tokens": max(1, tokens), "cost_usd": max(0.0, cost_usd)}

    return _invoke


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
    egress_broker_enabled: bool = False,
    display: str = ":99",
    ipc_socket_path: str = "/run/oracle-ipc/action.sock",
) -> dict[str, Any]:
    """Build hardened OCI specs for Container A (SUT) & Container B (CaMeL Q-LLM).

    Enforces physical split:
    - Container A has app + Xvfb + Mesa ``llvmpipe`` (or GPU + fixed timestep),
      read-only rootfs, cap-drop ALL, ``--network=none`` by default (unless
      Phase B scoped egress broker is explicitly declared), 0 Vault/Judge keys.
    - Container B has ZERO SUT filesystem mounts, ZERO exec rights on Container A,
      ``--network=none``, 0 Vault/Judge keys, and only the schema-checked action IPC socket.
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
        "--network=oracle-egress-broker" if egress_broker_enabled else "--network=none",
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


class HttpContainerBQLLMAdapter:
    """Real HTTP Container B Q-LLM client exchanging sanitized observations for ActionIntents."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        api_key: str | None = None,
        model: str | None = None,
        timeout_seconds: float = 15.0,
        allow_loopback_for_sandbox: bool = False,
    ) -> None:
        parsed = urllib.parse.urlsplit(endpoint_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise LiveUATError("QLLM_ENDPOINT_INVALID", f"invalid Q-LLM endpoint {endpoint_url!r}")
        if _is_blocked_ip(parsed.hostname, allow_loopback=allow_loopback_for_sandbox):
            raise LiveUATError("EGRESS_SSRF_BLOCKED", f"blocked Q-LLM host {parsed.hostname!r}")
        self._endpoint_url = endpoint_url
        self._host = parsed.hostname
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._api_key = api_key
        self._model = model
        self._timeout = timeout_seconds
        self._allow_loopback = allow_loopback_for_sandbox

    def plan_next_action(
        self,
        sanitized_observation: Mapping[str, Any],
        turn_index: int,
        allowed_actions: Sequence[str],
    ) -> dict[str, Any]:
        if not self._allow_loopback:
            try:
                infos = socket.getaddrinfo(self._host, self._port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise LiveUATError("EGRESS_DNS_FAILED", f"could not resolve {self._host!r}: {exc}") from exc
            for info in infos:
                if _is_blocked_ip(str(info[4][0]), allow_loopback=False):
                    raise LiveUATError("EGRESS_SSRF_BLOCKED", f"Q-LLM host resolved to blocked IP")
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        body = json.dumps(
            {
                "model": self._model,
                "turn_index": turn_index,
                "allowed_actions": list(allowed_actions),
                "sanitized_observation": dict(sanitized_observation),
            }
        ).encode("utf-8")
        try:
            status_code, _, raw = _default_http_transport(
                "POST", self._endpoint_url, headers, body, self._timeout
            )
        except OSError as exc:
            raise LiveUATError("QLLM_TRANSPORT_ERROR", f"Q-LLM request failed: {exc}") from exc
        if status_code < 200 or status_code >= 300:
            raise LiveUATError("QLLM_HTTP_STATUS_ERROR", f"Q-LLM endpoint returned HTTP {status_code}")
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LiveUATError("QLLM_INVALID_RESPONSE", f"invalid Q-LLM JSON: {exc}") from exc
        if isinstance(parsed, Mapping) and isinstance(parsed.get("intent"), Mapping):
            return dict(parsed["intent"])
        if isinstance(parsed, Mapping):
            return dict(parsed)
        raise LiveUATError("QLLM_INVALID_RESPONSE", "Q-LLM response must be a JSON ActionIntent object")


class SubprocessContainerBQLLMAdapter:
    """Isolated JSON-lines subprocess adapter for Container B Q-LLM action planning."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        cwd: str | pathlib.Path,
        timeout_seconds: float = 15.0,
    ) -> None:
        self._command = list(command)
        self._cwd = pathlib.Path(cwd)
        self._timeout = timeout_seconds
        self._proc: subprocess.Popen[str] | None = None

    def _ensure_started(self) -> None:
        if self._proc is not None:
            return
        scrubbed, findings = build_scrubbed_env(source_env=None)
        if findings:
            raise LiveUATError("CONTAINER_B_UNSAFE_ENV", "; ".join(f["detail"] for f in findings))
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

    def plan_next_action(
        self,
        sanitized_observation: Mapping[str, Any],
        turn_index: int,
        allowed_actions: Sequence[str],
    ) -> dict[str, Any]:
        self._ensure_started()
        assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
        req = {
            "turn_index": turn_index,
            "allowed_actions": list(allowed_actions),
            "sanitized_observation": dict(sanitized_observation),
        }
        self._proc.stdin.write(canonical_json(req) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            raise LiveUATError("CONTAINER_B_EXITED", "Container B Q-LLM subprocess closed stdout unexpectedly")
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            raise LiveUATError("QLLM_INVALID_RESPONSE", f"invalid Q-LLM JSON line: {exc}") from exc
        if not isinstance(raw, Mapping):
            raise LiveUATError("QLLM_INVALID_RESPONSE", "Q-LLM output must be a JSON object")
        return dict(raw)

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
    original_failure_reason: str | None = None,
    original_failure_state_hash: str | None = None,
) -> dict[str, Any]:
    """Replay a discovered failure from a fresh Container A state deterministically.

    Verifies that the replayed failure matches the original failure reason and
    composite state hash when provided (never silently marking a different
    outcome as reproduced).
    """

    fresh = container_a.spawn_clean()
    try:
        obs = fresh.reset(seed=seed, fixed_timestep_ms=fixed_timestep_ms)
        replay_hashes = [obs.composite_state_hash()]
        raw_reproduced = obs.failure_detected
        failure_reason = obs.failure_reason
        executed_turns = 0

        for intent in action_intents:
            if raw_reproduced:
                break
            obs = fresh.apply_action(intent)
            executed_turns += 1
            replay_hashes.append(obs.composite_state_hash())
            if obs.failure_detected:
                raw_reproduced = True
                failure_reason = obs.failure_reason
                break

        replayed_state_hash = obs.composite_state_hash()
        reason_matches = (
            original_failure_reason is None
            or failure_reason == original_failure_reason
        )
        state_hash_matches = (
            original_failure_state_hash is None
            or replayed_state_hash == original_failure_state_hash
        )
        failure_matches_original = bool(
            raw_reproduced and reason_matches and state_hash_matches
        )
        reproduced = failure_matches_original

        replay_script = {
            "schema_version": "2.0",
            "seed": seed,
            "fixed_timestep_ms": fixed_timestep_ms,
            "actions": [dict(a) for a in action_intents],
        }
        return {
            "clean_container_replayed": True,
            "reproduced": reproduced,
            "failure_matches_original": failure_matches_original,
            "reason_matches": reason_matches,
            "state_hash_matches": state_hash_matches,
            "original_failure_reason": original_failure_reason,
            "original_failure_state_hash": original_failure_state_hash,
            "replayed_failure_state_hash": replayed_state_hash,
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
    original_failure_state_hash: str | None = (
        obs.composite_state_hash() if obs.failure_detected else None
    )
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
            original_failure_state_hash = obs.composite_state_hash()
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
            original_failure_reason=failure_reason,
            original_failure_state_hash=original_failure_state_hash,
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


class SubprocessHardwareBenchAdapter:
    """Executes an external Stage 4 bench runner command and validates proof artifacts."""

    def __init__(
        self,
        bench_id: str,
        command: Sequence[str],
        *,
        cwd: str | pathlib.Path,
        timeout_seconds: float = 60.0,
    ) -> None:
        if not bench_id or not str(bench_id).strip():
            raise LiveUATError("INVALID_BENCH_ID", "bench_id must be non-empty")
        if not command:
            raise LiveUATError("INVALID_BENCH_COMMAND", "physical_hardware_bench requires bench_command")
        self._bench_id = str(bench_id).strip()
        self._command = [str(a) for a in command]
        self._cwd = pathlib.Path(cwd)
        self._timeout = timeout_seconds

    def bench_id(self) -> str:
        return self._bench_id

    def execute_cycle(self, cycle_index: int, recipe_or_command: Mapping[str, Any]) -> HardwareCycleProof:
        scrubbed, findings = build_scrubbed_env(source_env=None)
        if findings:
            raise LiveUATError("BENCH_UNSAFE_ENV", "; ".join(f["detail"] for f in findings))
        assert_zero_judge_or_vault_keys(scrubbed)

        req_payload = json.dumps(
            {
                "bench_id": self._bench_id,
                "cycle_index": cycle_index,
                "command": dict(recipe_or_command),
            }
        )
        try:
            proc = subprocess.run(
                self._command,
                input=req_payload,
                cwd=str(self._cwd),
                env=scrubbed,
                capture_output=True,
                text=True,
                timeout=self._timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise LiveUATError("BENCH_EXECUTION_FAILED", f"bench command failed: {exc}") from exc

        if proc.returncode != 0:
            raise LiveUATError(
                "BENCH_EXECUTION_FAILED",
                f"bench command exited with code {proc.returncode}: {proc.stderr.strip()[:300]}",
            )
        try:
            raw = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise LiveUATError(
                "BENCH_ARTIFACT_INVALID",
                f"bench stdout is not valid JSON proof artifact: {exc}",
            ) from exc
        if not isinstance(raw, Mapping):
            raise LiveUATError("BENCH_ARTIFACT_INVALID", "bench proof artifact must be a JSON object")

        started = raw.get("started_at_utc")
        completed = raw.get("completed_at_utc")
        if _parse_iso_utc(started) is None or _parse_iso_utc(completed) is None:
            raise LiveUATError(
                "BENCH_ARTIFACT_INVALID",
                "bench proof requires valid ISO-8601 UTC started_at_utc and completed_at_utc",
            )

        raw_frames = raw.get("camera_frames")
        raw_sensors = raw.get("sensor_readings")
        if not isinstance(raw_frames, list) or not raw_frames:
            raise LiveUATError("BENCH_ARTIFACT_INVALID", "bench proof requires non-empty camera_frames")
        if not isinstance(raw_sensors, list) or not raw_sensors:
            raise LiveUATError("BENCH_ARTIFACT_INVALID", "bench proof requires non-empty sensor_readings")

        validated_frames: list[dict[str, Any]] = []
        for idx, frame in enumerate(raw_frames):
            if not isinstance(frame, Mapping) or _parse_iso_utc(frame.get("ts_utc")) is None:
                raise LiveUATError(
                    "BENCH_ARTIFACT_INVALID",
                    f"camera_frames[{idx}] missing valid ISO-8601 UTC ts_utc",
                )
            fhash = frame.get("frame_sha256")
            if not isinstance(fhash, str) or not _HEX64_RE.fullmatch(fhash):
                raise LiveUATError(
                    "BENCH_ARTIFACT_INVALID",
                    f"camera_frames[{idx}] missing valid 64-hex frame_sha256",
                )
            validated_frames.append(dict(frame))

        validated_sensors: list[dict[str, Any]] = []
        for idx, reading in enumerate(raw_sensors):
            if not isinstance(reading, Mapping) or _parse_iso_utc(reading.get("ts_utc")) is None:
                raise LiveUATError(
                    "BENCH_ARTIFACT_INVALID",
                    f"sensor_readings[{idx}] missing valid ISO-8601 UTC ts_utc",
                )
            if not str(reading.get("channel") or "").strip():
                raise LiveUATError("BENCH_ARTIFACT_INVALID", f"sensor_readings[{idx}] missing channel")
            try:
                float(reading["value"])
            except (KeyError, TypeError, ValueError) as exc:
                raise LiveUATError(
                    "BENCH_ARTIFACT_INVALID",
                    f"sensor_readings[{idx}] missing numeric value",
                ) from exc
            validated_sensors.append(dict(reading))

        return HardwareCycleProof(
            cycle_index=int(raw.get("cycle_index", cycle_index)),
            started_at_utc=str(started),
            completed_at_utc=str(completed),
            camera_frames=tuple(validated_frames),
            sensor_readings=tuple(validated_sensors),
            actuation_ok=bool(raw.get("actuation_ok", False)),
            safety_abort_triggered=bool(raw.get("safety_abort_triggered", False)),
            notes=str(raw.get("notes", "")),
        )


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
        if _parse_iso_utc(proof.started_at_utc) is None or _parse_iso_utc(proof.completed_at_utc) is None:
            raise LiveUATError(
                "BENCH_TIMESTAMP_INVALID",
                f"cycle {idx} missing valid ISO-8601 UTC started_at_utc/completed_at_utc",
            )
        for f_idx, frame in enumerate(proof.camera_frames):
            if _parse_iso_utc(frame.get("ts_utc")) is None:
                raise LiveUATError(
                    "BENCH_TIMESTAMP_INVALID",
                    f"cycle {idx} camera_frames[{f_idx}] missing valid ISO-8601 UTC ts_utc",
                )
        for s_idx, reading in enumerate(proof.sensor_readings):
            if _parse_iso_utc(reading.get("ts_utc")) is None:
                raise LiveUATError(
                    "BENCH_TIMESTAMP_INVALID",
                    f"cycle {idx} sensor_readings[{s_idx}] missing valid ISO-8601 UTC ts_utc",
                )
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
    required_modes: Sequence[str] = (),
    owner_waiver: Mapping[str, Any] | None = None,
    owner_public_key: str | bytes | None = None,
    now_utc: str | None = None,
    host_evidence_key: str | bytes | None = None,
    out_path: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Assemble the Job 1B evidence manifest (STRICTLY zero PASS authority)."""

    if env is not None:
        assert_zero_judge_or_vault_keys(env)

    mandatory = change_type in {"feature", "bugfix"}
    violations: list[dict[str, str]] = []
    waiver_verified = False

    if not _is_real_sha40(head_sha) or not _is_real_sha40(tree_hash):
        violations.append(
            {
                "code": "INVALID_COMMIT_OR_TREE_HASH",
                "message": "head_sha and tree_hash must be real non-zero 40-hex digests (0*40 forbidden)",
            }
        )

    if skip_requested:
        if owner_waiver is not None or mandatory:
            ok, msg = verify_owner_waiver(
                owner_waiver,
                task_id=task_id,
                head_sha=head_sha,
                tree_hash=tree_hash,
                owner_public_key=owner_public_key,
                required_modes=required_modes,
                now_utc=now_utc,
            )
            waiver_verified = ok
            if mandatory and not ok:
                violations.append({"code": "JOB1B_MANDATORY_SKIP_DENIED", "message": msg})
        # Non-mandatory skips without a verified Owner waiver keep owner_waiver_verified=False.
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
        # Mode-specific causal delta & deterministic replay audit checks (fail closed!).
        if mode == "interactive_qllm_video":
            deltas = item.get("causal_3way_deltas")
            if not isinstance(deltas, Mapping) or deltas.get("any_causal_delta_observed") is not True:
                violations.append(
                    {
                        "code": "STATIC_OR_NO_CAUSAL_DELTA",
                        "message": f"evidence[{idx}] interactive_qllm_video failed causal delta audit",
                    }
                )
            if item.get("failure_discovered") is True:
                replay = item.get("clean_container_replay")
                if (
                    not isinstance(replay, Mapping)
                    or replay.get("clean_container_replayed") is not True
                    or replay.get("reproduced") is not True
                    or replay.get("failure_matches_original") is not True
                ):
                    violations.append(
                        {
                            "code": "FAILURE_NOT_REPRODUCED_IN_CLEAN_CONTAINER",
                            "message": (
                                f"evidence[{idx}] discovered failure was not deterministically "
                                "reproduced in a clean Container A"
                            ),
                        }
                    )
        elif mode == "physical_hardware_bench":
            if (
                item.get("camera_causal_delta_observed") is not True
                or item.get("sensor_causal_delta_observed") is not True
            ):
                violations.append(
                    {
                        "code": "MISSING_HARDWARE_CAUSAL_DELTA",
                        "message": f"evidence[{idx}] hardware bench requires both camera and sensor deltas",
                    }
                )
            if item.get("all_actuations_ok") is not True or item.get("any_safety_abort") is True:
                violations.append(
                    {
                        "code": "HARDWARE_ACTUATION_FAILED",
                        "message": f"evidence[{idx}] hardware actuation failed or triggered safety abort",
                    }
                )
            if int(item.get("cycles_executed") or 0) < 1:
                violations.append(
                    {
                        "code": "ZERO_HARDWARE_CYCLES",
                        "message": f"evidence[{idx}] executed 0 hardware cycles",
                    }
                )
        elif mode in {"live_net_or_api", "live_llm_call", "scripted_live_cli"}:
            if item.get("causal_delta_observed") is not True:
                violations.append(
                    {
                        "code": "STATIC_OR_NO_CAUSAL_DELTA",
                        "message": f"evidence[{idx}] {mode} missing or false causal_delta_observed",
                    }
                )
            if "causal_delta" in item:
                cd = item.get("causal_delta")
                if not isinstance(cd, Mapping) or cd.get("passed") is not True:
                    violations.append(
                        {
                            "code": "STATIC_OR_NO_CAUSAL_DELTA",
                            "message": f"evidence[{idx}] {mode} causal_delta.passed must be true",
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


# ---------------------------------------------------------------------------
# Split Container A (App Runner) & Container B (CaMeL Q-LLM Observer) Protocol
# ---------------------------------------------------------------------------

_BENIGN_CONTAINER_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "TMPDIR",
        "HOSTNAME",
        "LANG",
        "LC_ALL",
        "PWD",
        "SHLVL",
        "TERM",
        "_",
        "GPG_KEY",
        "PYTHON_VERSION",
        "PYTHON_SHA256",
        "PYTHON_PIP_VERSION",
        "PYTHON_GET_PIP_URL",
        "PYTHON_GET_PIP_SHA256",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONUNBUFFERED",
        "PYTHONNOUSERSITE",
        "PYTHONSAFEPATH",
        "DEBIAN_FRONTEND",
        "TZ",
    }
)

_ENV_SECRET_NAME_RE = re.compile(
    r"(?:^|_)(?:SECRET|TOKEN|API_KEY|PRIVATE_KEY|SIGNING_KEY|CREDENTIAL|PASSWORD|PASSWD|CANARY|VAULT|JUDGE|NOTARY|KEY)(?:_|$)",
    re.I,
)


def count_visible_env_secrets(env: Mapping[str, str] | None = None) -> int:
    """Count secret/Vault/Judge/canary-looking env vars actually visible in ``env``."""

    source = os.environ if env is None else env
    count = 0
    for key, value in source.items():
        if key in _BENIGN_CONTAINER_ENV_KEYS:
            continue
        if not str(value):
            continue
        upper = key.upper()
        if any(upper.startswith(p) for p in FORBIDDEN_JUDGE_VAULT_ENV_PREFIXES):
            count += 1
        elif _ENV_SECRET_NAME_RE.search(key):
            count += 1
    return count


def _resolve_case_layout(case_dir: pathlib.Path) -> tuple[str, dict[str, Any]]:
    """Load case_id and logical inputs from ``case.yaml`` / ``case.json`` or direct directory."""

    for name in ("case.yaml", "case.yml", "case.json"):
        manifest_path = case_dir / name
        if manifest_path.is_file():
            loaded = load_structured_file(manifest_path)
            if isinstance(loaded, dict):
                cid = str(loaded.get("case_id") or case_dir.name)
                inputs = loaded.get("inputs") if isinstance(loaded.get("inputs"), dict) else {}
                return cid, inputs
    return case_dir.name, {}


def _resolve_case_subpath(
    case_dir: pathlib.Path,
    inputs: Mapping[str, Any],
    keys: Sequence[str],
    fallbacks: Sequence[str],
    *,
    expect_dir: bool = False,
) -> pathlib.Path | None:
    base = case_dir.resolve()
    for k in keys:
        val = inputs.get(k)
        if isinstance(val, str) and val.strip():
            cand = (case_dir / val.strip()).resolve()
            if cand != base and base not in cand.parents:
                raise LiveUATError("CASE_PATH_ESCAPE", f"input {k!r} escapes case directory")
            if (cand.is_dir() if expect_dir else cand.is_file()):
                return cand
    for fb in fallbacks:
        cand = (case_dir / fb).resolve()
        if cand != base and base not in cand.parents:
            continue
        if (cand.is_dir() if expect_dir else cand.is_file()):
            return cand
    return None


def _normalize_input_sequence(raw: Any) -> list[dict[str, Any]]:
    """Normalize any YAML/JSON input_sequence structure into a list of action dicts."""

    seq: Any = raw
    if isinstance(raw, Mapping):
        for key in ("input_sequence", "actions", "inputs", "sequence", "steps", "events"):
            if isinstance(raw.get(key), list):
                seq = raw[key]
                break
    if not isinstance(seq, list):
        return []
    out: list[dict[str, Any]] = []
    for item in seq:
        if isinstance(item, Mapping):
            out.append(dict(item))
        elif isinstance(item, str) and item.strip():
            s = item.strip()
            if ":" in s:
                act, tgt = s.split(":", 1)
                out.append({"type": act.strip(), "target": tgt.strip()})
            else:
                out.append({"type": "keydown", "key": s})
    return out


# Self-contained zero-dependency Node.js offline HTML/JS DOM + Canvas + Event evaluator.
_NODE_OFFLINE_APP_EVALUATOR_JS = r"""
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const crypto = require("crypto");

function sha256(str) {
  return crypto.createHash("sha256").update(String(str), "utf8").digest("hex");
}

function stableStringify(obj) {
  if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
  if (Array.isArray(obj)) return "[" + obj.map(stableStringify).join(",") + "]";
  const keys = Object.keys(obj).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + stableStringify(obj[k])).join(",") + "}";
}

function decodeEntities(str) {
  return String(str)
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, " ");
}

function parseAttrs(attrText) {
  const attrs = {};
  const re = /([a-zA-Z0-9_:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(attrText)) !== null) {
    const key = m[1].toLowerCase();
    const val = m[2] !== undefined ? m[2] : m[3] !== undefined ? m[3] : m[4] !== undefined ? m[4] : "";
    attrs[key] = decodeEntities(val);
  }
  return attrs;
}

const VOID_TAGS = new Set(["area","base","br","col","embed","hr","img","input","link","meta","param","source","track","wbr"]);

let activeVmContext = null;

class MiniNode {
  constructor(nodeType, tagName, text) {
    this.nodeType = nodeType; // 1=element, 3=text, 8=comment
    this.tagName = tagName ? tagName.toUpperCase() : "";
    this.nodeName = this.tagName || (nodeType === 3 ? "#text" : "#comment");
    this._text = text || "";
    this.attributes = {};
    this.childNodes = [];
    this.parentNode = null;
    this.style = {
      setProperty(k, v) { this[k] = String(v); },
      getPropertyValue(k) { return this[k] || ""; },
    };
    this.listeners = {};
    this.value = "";
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
    this.width = 640;
    this.height = 480;
    this._canvasCtx = null;
  }
  get id() { return this.attributes.id || ""; }
  set id(v) { this.attributes.id = String(v); }
  get className() { return this.attributes.class || ""; }
  set className(v) { this.attributes.class = String(v); }
  get classList() {
    const self = this;
    const list = () => (self.className || "").split(/\s+/).filter(Boolean);
    return {
      add(...cls) { const s = new Set(list()); cls.forEach((c) => s.add(c)); self.className = Array.from(s).join(" "); },
      remove(...cls) { const s = new Set(list()); cls.forEach((c) => s.delete(c)); self.className = Array.from(s).join(" "); },
      toggle(c) { const s = new Set(list()); if (s.has(c)) s.delete(c); else s.add(c); self.className = Array.from(s).join(" "); },
      contains(c) { return list().includes(c); },
    };
  }
  get dataset() {
    const self = this;
    return new Proxy({}, {
      get(_t, prop) {
        const k = "data-" + String(prop).replace(/[A-Z]/g, (m) => "-" + m.toLowerCase());
        return self.attributes[k];
      },
      set(_t, prop, val) {
        const k = "data-" + String(prop).replace(/[A-Z]/g, (m) => "-" + m.toLowerCase());
        self.attributes[k] = String(val);
        return true;
      },
    });
  }
  get children() { return this.childNodes.filter((n) => n.nodeType === 1); }
  get firstChild() { return this.childNodes[0] || null; }
  get lastChild() { return this.childNodes[this.childNodes.length - 1] || null; }
  getAttribute(k) { const key = String(k).toLowerCase(); return key in this.attributes ? this.attributes[key] : null; }
  setAttribute(k, v) {
    const key = String(k).toLowerCase();
    this.attributes[key] = String(v);
    if (key === "value") this.value = String(v);
    if (key === "width") this.width = Number(v) || this.width;
    if (key === "height") this.height = Number(v) || this.height;
    if (key === "hidden") this.hidden = true;
  }
  removeAttribute(k) {
    const key = String(k).toLowerCase();
    delete this.attributes[key];
    if (key === "hidden") this.hidden = false;
  }
  hasAttribute(k) { return String(k).toLowerCase() in this.attributes; }
  appendChild(child) {
    if (!child) return child;
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  removeChild(child) {
    const i = this.childNodes.indexOf(child);
    if (i >= 0) { this.childNodes.splice(i, 1); child.parentNode = null; }
    return child;
  }
  insertBefore(newNode, refNode) {
    if (!refNode) return this.appendChild(newNode);
    const i = this.childNodes.indexOf(refNode);
    if (i < 0) return this.appendChild(newNode);
    if (newNode.parentNode) newNode.parentNode.removeChild(newNode);
    newNode.parentNode = this;
    this.childNodes.splice(i, 0, newNode);
    return newNode;
  }
  replaceChildren(...nodes) {
    this.childNodes.forEach((c) => { c.parentNode = null; });
    this.childNodes = [];
    for (const n of nodes) {
      if (typeof n === "string") this.appendChild(new MiniNode(3, "", n));
      else if (n) this.appendChild(n);
    }
  }
  get textContent() {
    if (this.nodeType === 3) return this._text;
    if (this.nodeType === 8) return "";
    return this.childNodes.map((c) => c.textContent).join("");
  }
  set textContent(v) {
    this.childNodes = [new MiniNode(3, "", v === null || v === undefined ? "" : String(v))];
    this.childNodes[0].parentNode = this;
  }
  get innerText() { return this.textContent; }
  set innerText(v) { this.textContent = v; }
  get innerHTML() { return this.textContent; }
  set innerHTML(html) {
    this.childNodes = [];
    const parsed = parseHtmlFragment(String(html || ""));
    for (const c of parsed.childNodes.slice()) this.appendChild(c);
  }
  addEventListener(type, fn) {
    const t = String(type).toLowerCase();
    if (!this.listeners[t]) this.listeners[t] = [];
    if (typeof fn === "function") this.listeners[t].push(fn);
  }
  removeEventListener(type, fn) {
    const t = String(type).toLowerCase();
    if (!this.listeners[t]) return;
    this.listeners[t] = this.listeners[t].filter((f) => f !== fn);
  }
  dispatchEvent(ev) {
    const t = String(ev.type || "").toLowerCase();
    const eventObj = Object.assign({
      type: t,
      target: ev.target || this,
      currentTarget: this,
      bubbles: ev.bubbles !== undefined ? ev.bubbles : true,
      defaultPrevented: false,
      preventDefault() { this.defaultPrevented = true; },
      stopPropagation() { this._stopped = true; },
    }, ev);
    const propHandler = this["on" + t];
    if (typeof propHandler === "function") {
      propHandler.call(this, eventObj);
    } else if (typeof this.attributes["on" + t] === "string" && this.attributes["on" + t].trim() && activeVmContext) {
      try {
        const inlineFn = vm.runInContext("(function(event){" + this.attributes["on" + t] + "\n})", activeVmContext, { timeout: 500 });
        inlineFn.call(this, eventObj);
      } catch (_e) {}
    }
    for (const fn of (this.listeners[t] || []).slice()) {
      fn.call(this, eventObj);
    }
    if (eventObj.bubbles && !eventObj._stopped && this.parentNode && typeof this.parentNode.dispatchEvent === "function") {
      this.parentNode.dispatchEvent(eventObj);
    }
    return !eventObj.defaultPrevented;
  }
  click() {
    this.dispatchEvent({ type: "mousedown", button: 0, bubbles: true });
    this.dispatchEvent({ type: "mouseup", button: 0, bubbles: true });
    this.dispatchEvent({ type: "click", button: 0, bubbles: true });
  }
  focus() { this.dispatchEvent({ type: "focus", bubbles: false }); }
  blur() { this.dispatchEvent({ type: "blur", bubbles: false }); }
  matches(sel) { return matchSimpleSelector(this, sel); }
  closest(sel) {
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (matchSimpleSelector(cur, sel)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  getBoundingClientRect() { return { left: 0, top: 0, width: this.width, height: this.height, right: this.width, bottom: this.height }; }
  getContext(kind) {
    if (String(kind).toLowerCase() !== "2d") return null;
    if (!this._canvasCtx) this._canvasCtx = createCanvas2DContext(this);
    return this._canvasCtx;
  }
  querySelector(sel) { return queryAll(this, sel)[0] || null; }
  querySelectorAll(sel) { return queryAll(this, sel); }
  getElementsByTagName(tag) {
    const want = String(tag).toUpperCase();
    return walkElements(this).filter((el) => el !== this && (want === "*" || el.tagName === want));
  }
  getElementsByClassName(cls) {
    return walkElements(this).filter((el) => el !== this && el.classList.contains(cls));
  }
}

function createCanvas2DContext(canvas) {
  const ops = [];
  const texts = [];
  const everTexts = [];
  const ctx = {
    canvas,
    fillStyle: "#000000",
    strokeStyle: "#000000",
    lineWidth: 1,
    font: "12px sans-serif",
    textAlign: "start",
    textBaseline: "alphabetic",
    globalAlpha: 1,
    lineCap: "butt",
    lineJoin: "miter",
    shadowColor: "rgba(0,0,0,0)",
    shadowBlur: 0,
    _ops: ops,
    _texts: texts,
    _everTexts: everTexts,
    _clearRecorded() { ops.length = 0; texts.length = 0; },
    clearRect(x, y, w, h) {
      const rx = Number(x || 0), ry = Number(y || 0), rw = Number(w || 0), rh = Number(h || 0);
      if (rw >= canvas.width * 0.5 && (rh >= canvas.height * 0.5 || (rx <= 0 && ry <= 0))) {
        ops.length = 0;
        texts.length = 0;
      }
      ops.push(["clearRect", Math.round(rx), Math.round(ry), Math.round(rw), Math.round(rh)]);
    },
    fillRect(x, y, w, h) {
      const rx = Number(x || 0), ry = Number(y || 0), rw = Number(w || 0), rh = Number(h || 0);
      if (rx <= 0 && ry <= 0 && rw >= canvas.width && rh >= canvas.height) {
        ops.length = 0;
        texts.length = 0;
      }
      ops.push(["fillRect", ctx.fillStyle, Math.round(rx), Math.round(ry), Math.round(rw), Math.round(rh)]);
    },
    strokeRect(x, y, w, h) { ops.push(["strokeRect", ctx.strokeStyle, Math.round(x||0), Math.round(y||0), Math.round(w||0), Math.round(h||0)]); },
    fillText(text, x, y) { const s = String(text); texts.push(s); everTexts.push(s); ops.push(["fillText", s, Math.round(x||0), Math.round(y||0)]); },
    strokeText(text, x, y) { const s = String(text); texts.push(s); everTexts.push(s); ops.push(["strokeText", s, Math.round(x||0), Math.round(y||0)]); },
    beginPath() { ops.push(["beginPath"]); },
    closePath() { ops.push(["closePath"]); },
    moveTo(x, y) { ops.push(["moveTo", Math.round(x||0), Math.round(y||0)]); },
    lineTo(x, y) { ops.push(["lineTo", Math.round(x||0), Math.round(y||0)]); },
    quadraticCurveTo(cx, cy, x, y) { ops.push(["qCurve", Math.round(cx||0), Math.round(cy||0), Math.round(x||0), Math.round(y||0)]); },
    bezierCurveTo(c1x, c1y, c2x, c2y, x, y) { ops.push(["bCurve", Math.round(c1x||0), Math.round(c1y||0), Math.round(x||0), Math.round(y||0)]); },
    arc(x, y, r, s, e) { ops.push(["arc", Math.round(x||0), Math.round(y||0), Math.round(r||0)]); },
    ellipse(x, y, rx, ry) { ops.push(["ellipse", Math.round(x||0), Math.round(y||0), Math.round(rx||0), Math.round(ry||0)]); },
    rect(x, y, w, h) { ops.push(["rect", Math.round(x||0), Math.round(y||0), Math.round(w||0), Math.round(h||0)]); },
    roundRect(x, y, w, h) { ops.push(["roundRect", Math.round(x||0), Math.round(y||0), Math.round(w||0), Math.round(h||0)]); },
    fill() { ops.push(["fill", ctx.fillStyle]); },
    stroke() { ops.push(["stroke", ctx.strokeStyle]); },
    clip() {},
    setLineDash() {},
    getLineDash() { return []; },
    save() { ops.push(["save"]); },
    restore() { ops.push(["restore"]); },
    translate(x, y) { ops.push(["translate", Math.round(x||0), Math.round(y||0)]); },
    rotate(a) { ops.push(["rotate", Number((a||0).toFixed(3))]); },
    scale(x, y) { ops.push(["scale", Number((x||1).toFixed(3)), Number((y||1).toFixed(3))]); },
    transform() { ops.push(["transform"]); },
    setTransform() { ops.push(["setTransform"]); },
    resetTransform() { ops.push(["resetTransform"]); },
    drawImage(_img, x, y) { ops.push(["drawImage", Math.round(x||0), Math.round(y||0)]); },
    measureText(t) { return { width: String(t || "").length * 7 }; },
    createLinearGradient() { return { addColorStop() {} }; },
    createRadialGradient() { return { addColorStop() {} }; },
    createPattern() { return {}; },
  };
  return ctx;
}

function walkElements(root) {
  const out = [];
  function visit(node) {
    if (node.nodeType === 1) out.push(node);
    for (const c of node.childNodes) visit(c);
  }
  visit(root);
  return out;
}

function walkAllNodes(root) {
  const out = [];
  function visit(node) {
    out.push(node);
    for (const c of node.childNodes) visit(c);
  }
  visit(root);
  return out;
}

function matchSimpleSelector(el, sel) {
  const s = sel.trim();
  if (!s || el.nodeType !== 1) return false;
  if (s === "*") return true;
  if (s.startsWith("#")) return el.id === s.slice(1);
  if (s.startsWith(".")) return el.classList.contains(s.slice(1));
  const attrMatch = s.match(/^([a-zA-Z0-9_-]*)\[([a-zA-Z0-9_:-]+)(?:=["']?([^"'\]]*)["']?)?\]$/);
  if (attrMatch) {
    const tag = attrMatch[1];
    const ak = attrMatch[2].toLowerCase();
    const av = attrMatch[3];
    if (tag && el.tagName !== tag.toUpperCase()) return false;
    if (!(ak in el.attributes)) return false;
    return av === undefined ? true : el.attributes[ak] === av;
  }
  const tagId = s.match(/^([a-zA-Z0-9_-]+)#([a-zA-Z0-9_-]+)$/);
  if (tagId) return el.tagName === tagId[1].toUpperCase() && el.id === tagId[2];
  const tagCls = s.match(/^([a-zA-Z0-9_-]+)\.([a-zA-Z0-9_-]+)$/);
  if (tagCls) return el.tagName === tagCls[1].toUpperCase() && el.classList.contains(tagCls[2]);
  return el.tagName === s.toUpperCase();
}

function queryAll(root, selector) {
  const results = [];
  for (const part of String(selector || "").split(",")) {
    const chain = part.trim().split(/\s+/).filter(Boolean);
    if (!chain.length) continue;
    const leaf = chain[chain.length - 1];
    for (const el of walkElements(root)) {
      if (el === root) continue;
      if (!matchSimpleSelector(el, leaf)) continue;
      let ok = true;
      let cur = el.parentNode;
      for (let i = chain.length - 2; i >= 0; i--) {
        let found = false;
        while (cur) {
          if (cur.nodeType === 1 && matchSimpleSelector(cur, chain[i])) { found = true; cur = cur.parentNode; break; }
          cur = cur.parentNode;
        }
        if (!found) { ok = false; break; }
      }
      if (ok && !results.includes(el)) results.push(el);
    }
  }
  return results;
}

function parseHtmlFragment(html) {
  const root = new MiniNode(1, "ROOT");
  const stack = [root];
  const tokenRe = /<!--([\s\S]*?)-->|<script([^>]*)>([\s\S]*?)<\/script>|<style([^>]*)>([\s\S]*?)<\/style>|<\/([a-zA-Z0-9_-]+)\s*>|<([a-zA-Z0-9_-]+)([^>]*?)(\/?)>|([^<]+)/gi;
  let m;
  while ((m = tokenRe.exec(html)) !== null) {
    const parent = stack[stack.length - 1];
    if (m[1] !== undefined) {
      parent.appendChild(new MiniNode(8, "", m[1]));
    } else if (m[2] !== undefined) {
      const el = new MiniNode(1, "SCRIPT");
      el.attributes = parseAttrs(m[2]);
      el.appendChild(new MiniNode(3, "", m[3] || ""));
      parent.appendChild(el);
    } else if (m[4] !== undefined) {
      const el = new MiniNode(1, "STYLE");
      el.attributes = parseAttrs(m[4]);
      el.appendChild(new MiniNode(3, "", m[5] || ""));
      parent.appendChild(el);
    } else if (m[6] !== undefined) {
      const closeTag = m[6].toUpperCase();
      for (let i = stack.length - 1; i >= 1; i--) {
        if (stack[i].tagName === closeTag) { stack.length = i; break; }
      }
    } else if (m[7] !== undefined) {
      const tag = m[7].toLowerCase();
      const el = new MiniNode(1, tag);
      const attrs = parseAttrs(m[8] || "");
      for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
      parent.appendChild(el);
      const selfClose = m[9] === "/" || VOID_TAGS.has(tag);
      if (!selfClose) stack.push(el);
    } else if (m[10] !== undefined) {
      parent.appendChild(new MiniNode(3, "", decodeEntities(m[10])));
    }
  }
  return root;
}

function normalizeKeyEvent(rawKey, explicitCode) {
  let key = String(rawKey || "ArrowUp");
  if (key === "Space" && !explicitCode) key = " ";
  let code = explicitCode ? String(explicitCode) : key;
  let keyCode = 0;
  const known = {
    ArrowUp: ["ArrowUp", 38],
    ArrowDown: ["ArrowDown", 40],
    ArrowLeft: ["ArrowLeft", 37],
    ArrowRight: ["ArrowRight", 39],
    Enter: ["Enter", 13],
    Escape: ["Escape", 27],
    Tab: ["Tab", 9],
    Backspace: ["Backspace", 8],
    " ": ["Space", 32],
    Space: ["Space", 32],
  };
  if (known[key]) {
    if (!explicitCode) code = known[key][0];
    keyCode = known[key][1];
  } else if (/^[a-zA-Z]$/.test(key)) {
    const up = key.toUpperCase();
    if (!explicitCode) code = "Key" + up;
    keyCode = up.charCodeAt(0);
  } else if (/^[0-9]$/.test(key)) {
    if (!explicitCode) code = "Digit" + key;
    keyCode = key.charCodeAt(0);
  }
  return { key, code, keyCode, which: keyCode };
}

function runScriptWithModuleFallback(code, ctx, appDir) {
  try {
    vm.runInContext(code, ctx, { timeout: 1500 });
  } catch (err) {
    if (err && err.name === "SyntaxError") {
      try {
        let rewritten = code.replace(/^\s*import\s+[^;'"\n]+from\s+['"](\.[^'"]+)['"]\s*;?/gm, (_m, rel) => {
          const resolved = path.resolve(appDir, rel);
          if (resolved.startsWith(path.resolve(appDir)) && fs.existsSync(resolved)) {
            return fs.readFileSync(resolved, "utf8") + "\n";
          }
          return "";
        });
        rewritten = rewritten
          .replace(/^\s*export\s+default\s+/gm, "")
          .replace(/^\s*export\s+(?=(?:function|const|let|var|class|async)\b)/gm, "");
        vm.runInContext(rewritten, ctx, { timeout: 1500 });
      } catch (_e2) {}
    }
  }
}

function main() {
  const payload = JSON.parse(fs.readFileSync(0, "utf8"));
  const appDir = payload.app_dir;
  const inputSeq = payload.input_sequence || [];
  const viewport = payload.viewport && typeof payload.viewport === "object" ? payload.viewport : {};
  const vpWidth = Number(viewport.width) || 1280;
  const vpHeight = Number(viewport.height) || 720;

  let entryHtml = path.join(appDir, "index.html");
  if (!fs.existsSync(entryHtml)) {
    const htmls = fs.readdirSync(appDir).filter((f) => f.toLowerCase().endsWith(".html")).sort();
    if (htmls.length) entryHtml = path.join(appDir, htmls[0]);
  }
  const htmlContent = fs.existsSync(entryHtml) ? fs.readFileSync(entryHtml, "utf8") : "";
  const docRoot = parseHtmlFragment(htmlContent);
  const bodyEl = queryAll(docRoot, "body")[0] || docRoot;
  const headEl = queryAll(docRoot, "head")[0] || docRoot;
  const htmlEl = queryAll(docRoot, "html")[0] || docRoot;

  for (const cv of queryAll(docRoot, "canvas")) {
    if (!cv.hasAttribute("width")) cv.width = vpWidth;
    if (!cv.hasAttribute("height")) cv.height = vpHeight;
  }

  let simTimeMs = 0;
  const baseEpochMs = 1700000000000;
  let nextTimerId = 1;
  let rafQueue = [];
  const timeouts = new Map();
  const intervals = new Map();
  const docListeners = {};
  const winListeners = {};
  const storageMap = new Map();

  const allRenderedTextSet = new Set();
  const allRenderedText = [];
  function recordText(t) {
    const cleaned = String(t || "").trim();
    if (cleaned && !allRenderedTextSet.has(cleaned)) {
      allRenderedTextSet.add(cleaned);
      allRenderedText.push(cleaned);
    }
  }
  function captureConsole(...args) {
    for (const a of args) {
      if (typeof a === "string" || typeof a === "number") recordText(String(a));
    }
  }

  const documentObj = {
    body: bodyEl,
    head: headEl,
    documentElement: htmlEl,
    activeElement: bodyEl,
    readyState: "complete",
    title: (queryAll(docRoot, "title")[0] || { textContent: "" }).textContent,
    getElementById(id) { return walkElements(docRoot).find((el) => el.id === String(id)) || null; },
    querySelector(sel) { return queryAll(docRoot, sel)[0] || null; },
    querySelectorAll(sel) { return queryAll(docRoot, sel); },
    getElementsByTagName(tag) { return docRoot.getElementsByTagName(tag); },
    getElementsByClassName(cls) { return docRoot.getElementsByClassName(cls); },
    createElement(tag) { return new MiniNode(1, tag); },
    createTextNode(t) { return new MiniNode(3, "", String(t || "")); },
    addEventListener(type, fn) {
      const t = String(type).toLowerCase();
      if (!docListeners[t]) docListeners[t] = [];
      if (typeof fn === "function") docListeners[t].push(fn);
    },
    removeEventListener(type, fn) {
      const t = String(type).toLowerCase();
      if (docListeners[t]) docListeners[t] = docListeners[t].filter((f) => f !== fn);
    },
    dispatchEvent(ev) {
      const t = String(ev.type || "").toLowerCase();
      const eventObj = Object.assign({
        type: t, target: ev.target || documentObj, currentTarget: documentObj,
        preventDefault() {}, stopPropagation() {},
      }, ev);
      for (const fn of (docListeners[t] || []).slice()) fn.call(documentObj, eventObj);
      if (ev.bubbles !== false) windowObj.dispatchEvent(eventObj);
      return true;
    },
  };

  // Wire root parentNode -> documentObj so bubbling reaches document/window.
  docRoot.parentNode = documentObj;

  const NativeDate = Date;
  class SimDate extends NativeDate {
    constructor(...args) {
      if (args.length === 0) super(baseEpochMs + simTimeMs);
      else super(...args);
    }
    static now() { return baseEpochMs + simTimeMs; }
  }

  const windowObj = {
    document: documentObj,
    Date: SimDate,
    innerWidth: vpWidth,
    innerHeight: vpHeight,
    devicePixelRatio: 1,
    navigator: { userAgent: "oracle-gate-offline-eval" },
    location: { href: "file:///index.html", pathname: "/index.html", search: "", hash: "" },
    getComputedStyle(el) { return (el && el.style) || {}; },
    console: { log: captureConsole, warn: captureConsole, error: captureConsole, info: captureConsole, debug() {} },
    performance: { now() { return simTimeMs; } },
    localStorage: {
      getItem(k) { return storageMap.has(String(k)) ? storageMap.get(String(k)) : null; },
      setItem(k, v) { storageMap.set(String(k), String(v)); },
      removeItem(k) { storageMap.delete(String(k)); },
      clear() { storageMap.clear(); },
    },
    requestAnimationFrame(cb) {
      const id = nextTimerId++;
      if (typeof cb === "function") rafQueue.push({ id, cb });
      return id;
    },
    cancelAnimationFrame(id) { rafQueue = rafQueue.filter((item) => item.id !== id); },
    setTimeout(cb, ms) {
      const id = nextTimerId++;
      if (typeof cb === "function") timeouts.set(id, { cb, at: simTimeMs + Math.max(0, Number(ms) || 0) });
      return id;
    },
    clearTimeout(id) { timeouts.delete(id); },
    setInterval(cb, ms) {
      const id = nextTimerId++;
      const period = Math.max(1, Number(ms) || 16);
      if (typeof cb === "function") intervals.set(id, { cb, period, nextAt: simTimeMs + period });
      return id;
    },
    clearInterval(id) { intervals.delete(id); },
    addEventListener(type, fn) {
      const t = String(type).toLowerCase();
      if (!winListeners[t]) winListeners[t] = [];
      if (typeof fn === "function") winListeners[t].push(fn);
    },
    removeEventListener(type, fn) {
      const t = String(type).toLowerCase();
      if (winListeners[t]) winListeners[t] = winListeners[t].filter((f) => f !== fn);
    },
    dispatchEvent(ev) {
      const t = String(ev.type || "").toLowerCase();
      const eventObj = Object.assign({
        type: t, target: ev.target || windowObj, currentTarget: windowObj,
        preventDefault() {}, stopPropagation() {},
      }, ev);
      const propHandler = windowObj["on" + t];
      if (typeof propHandler === "function") propHandler.call(windowObj, eventObj);
      for (const fn of (winListeners[t] || []).slice()) fn.call(windowObj, eventObj);
      return true;
    },
    fetch() { return Promise.reject(new Error("offline")); },
    Event: function Event(type, opts) { return Object.assign({ type }, opts || {}); },
    KeyboardEvent: function KeyboardEvent(type, opts) { return Object.assign({ type }, opts || {}); },
    MouseEvent: function MouseEvent(type, opts) { return Object.assign({ type }, opts || {}); },
    CustomEvent: function CustomEvent(type, opts) { return Object.assign({ type }, opts || {}); },
  };
  windowObj.window = windowObj;
  windowObj.self = windowObj;
  windowObj.globalThis = windowObj;

  const ctx = vm.createContext(windowObj, { codeGeneration: { strings: false, wasm: false } });
  activeVmContext = ctx;

  // Execute all <script> tags in document order (external src + inline).
  const scripts = queryAll(docRoot, "script");
  for (const sEl of scripts) {
    let code = "";
    const srcAttr = sEl.getAttribute("src");
    if (srcAttr) {
      const cleanRel = srcAttr.replace(/^\/+/, "");
      const resolved = path.resolve(appDir, cleanRel);
      if (resolved.startsWith(path.resolve(appDir)) && fs.existsSync(resolved)) {
        code = fs.readFileSync(resolved, "utf8");
      }
    } else {
      code = sEl.textContent || "";
    }
    if (code.trim()) {
      runScriptWithModuleFallback(code, ctx, appDir);
    }
  }
  // If no HTML scripts were loaded, run any standalone .js files in appDir.
  if (!scripts.length && fs.existsSync(appDir)) {
    for (const fname of fs.readdirSync(appDir).filter((f) => f.endsWith(".js")).sort()) {
      runScriptWithModuleFallback(fs.readFileSync(path.join(appDir, fname), "utf8"), ctx, appDir);
    }
  }

  // Trigger lifecycle load events.
  try { documentObj.dispatchEvent({ type: "DOMContentLoaded", bubbles: true }); } catch (_e) {}
  try { windowObj.dispatchEvent({ type: "load", bubbles: false }); } catch (_e) {}

  function stepClock(dtMs) {
    const dt = Math.max(1, Number(dtMs) || 16);
    simTimeMs += dt;
    const dueTimeouts = [];
    for (const [id, item] of timeouts.entries()) {
      if (item.at <= simTimeMs) { timeouts.delete(id); dueTimeouts.push(item.cb); }
    }
    for (const cb of dueTimeouts) { try { cb(); } catch (_e) {} }
    for (const item of Array.from(intervals.values())) {
      let guard = 0;
      while (item.nextAt <= simTimeMs && guard < 10) {
        item.nextAt += item.period;
        guard++;
        try { item.cb(); } catch (_e) {}
      }
    }
    const batch = rafQueue.slice();
    rafQueue = [];
    for (const item of batch) { try { item.cb(simTimeMs); } catch (_e) {} }
  }

  const HUD_KEY_RE = /hud|status|telemetry|gauge|meter|counter|output|result|display|value|metric|readout|timer|clock|panel|indicator|state|stats/i;

  function snapshotFrame(step, actionObj, labelStr, isSnapshot) {
    const hudState = {};
    const hudOnlyState = {};
    const domText = [];
    const canvasTexts = [];
    const canvasOps = [];

    if (documentObj.title) recordText(documentObj.title);

    for (const node of walkAllNodes(docRoot)) {
      if (node.nodeType === 8) {
        recordText(node._text);
      } else if (node.nodeType === 1) {
        if (node.tagName === "SCRIPT" || node.tagName === "STYLE") continue;
        for (const [ak, av] of Object.entries(node.attributes)) {
          if (
            ak === "aria-label" || ak === "title" || ak === "alt" || ak === "placeholder" ||
            ak === "value" || (node.tagName === "META" && ak === "content") || ak.startsWith("data-")
          ) {
            recordText(av);
          }
        }
        if (node.value) recordText(node.value);
        const directText = node.childNodes.filter((c) => c.nodeType === 3).map((c) => c._text.trim()).filter(Boolean).join(" ");
        if (directText) {
          domText.push(directText);
          recordText(directText);
        }
        const key = node.id || node.getAttribute("data-testid") || node.getAttribute("name") || "";
        if (key) {
          const fullTxt = node.textContent.trim();
          if (fullTxt) recordText(fullTxt);
          const entry = {
            text: fullTxt,
            value: node.value || "",
            class: node.className || "",
          };
          hudState[key] = entry;
          if (HUD_KEY_RE.test(key) || HUD_KEY_RE.test(node.className || "")) {
            hudOnlyState[key] = entry;
          }
        }
        if (node.tagName === "CANVAS" && node._canvasCtx) {
          for (const ct of node._canvasCtx._texts) {
            canvasTexts.push(ct);
            recordText(ct);
          }
          for (const et of node._canvasCtx._everTexts) {
            recordText(et);
          }
          canvasOps.push(...node._canvasCtx._ops);
        }
      }
    }

    const canvasOpsHash = sha256(stableStringify(canvasOps));
    const hasDedicatedHud = Object.keys(hudOnlyState).length > 0 || canvasTexts.length > 0;
    const hudBasis = hasDedicatedHud
      ? { hudOnlyState, canvasTexts }
      : { hudState, domText, canvasTexts };
    const hudHash = sha256(stableStringify(hudBasis));
    const renderHash = sha256(stableStringify({ domText, canvasTexts, canvasOpsHash }));
    const stateHash = sha256(stableStringify({ hudState, domText, canvasTexts, canvasOpsHash }));

    return {
      step,
      label: labelStr || null,
      is_snapshot: Boolean(isSnapshot),
      action: actionObj,
      sim_time_ms: simTimeMs,
      hud_state: hudState,
      dom_text: domText,
      canvas_text: canvasTexts,
      canvas_ops_count: canvasOps.length,
      canvas_ops_hash: canvasOpsHash,
      hud_hash: hudHash,
      render_hash: renderHash,
      state_hash: stateHash,
    };
  }

  function findTarget(action) {
    const sel = action.selector || action.target || action.id || action.element || "";
    if (!sel) return null;
    const s = String(sel).trim();
    return documentObj.getElementById(s.replace(/^#/, "")) || documentObj.querySelector(s) || documentObj.querySelector(`[data-testid="${s}"]`);
  }

  // Initial render tick so onload RAF draws initial state before any actions.
  stepClock(16);
  const frames = [];
  const firstType = inputSeq.length
    ? String(inputSeq[0].type || inputSeq[0].action || inputSeq[0].action_type || "").toLowerCase()
    : "";
  if (firstType !== "snapshot") {
    frames.push(snapshotFrame(0, null, "initial", true));
  }

  let stepIdx = 0;
  for (const act of inputSeq) {
    stepIdx += 1;
    const inferredType = (act.key || act.code)
      ? "key_press"
      : (act.value !== undefined || act.text !== undefined)
      ? "input"
      : (act.selector || act.target || act.id)
      ? "click"
      : "step";
    const type = String(act.type || act.action || act.action_type || act.event || inferredType).toLowerCase();
    const frameStep = act.step !== undefined ? act.step : stepIdx;

    if (type === "snapshot") {
      frames.push(snapshotFrame(frameStep, null, act.label || null, true));
      continue;
    }

    const repeat = Math.max(1, Math.min(50, Number(act.repeat || act.count || 1) || 1));
    const dtMs = Number(act.dt_ms || act.ms || 16) || 16;

    for (let r = 0; r < repeat; r++) {
      if (type === "click" || type === "tap" || type === "press") {
        const el = findTarget(act) || documentObj.querySelector("canvas") || bodyEl;
        const cx = Number(act.x || 0), cy = Number(act.y || 0);
        const mouseBase = { clientX: cx, clientY: cy, offsetX: cx, offsetY: cy, pageX: cx, pageY: cy, button: 0, bubbles: true };
        el.dispatchEvent(Object.assign({ type: "mousedown" }, mouseBase));
        el.dispatchEvent(Object.assign({ type: "mouseup" }, mouseBase));
        el.dispatchEvent(Object.assign({ type: "click" }, mouseBase));
      } else if (type === "keydown" || type === "keyup" || type === "keypress" || type === "key_press" || type === "key") {
        const keyMeta = normalizeKeyEvent(act.key || act.value || act.code || "ArrowUp", act.code);
        const el = findTarget(act) || documentObj;
        const evBase = Object.assign({ bubbles: true }, keyMeta);
        if (type === "keyup") {
          el.dispatchEvent(Object.assign({ type: "keyup" }, evBase));
        } else if (type === "keydown") {
          el.dispatchEvent(Object.assign({ type: "keydown" }, evBase));
          const holdTicks = Math.max(1, Math.min(60, Number(act.frames || act.ticks || Math.ceil((Number(act.duration_ms || act.hold_ms || 0)) / 16)) || 1));
          for (let t = 0; t < holdTicks; t++) stepClock(dtMs);
          if (act.release !== false && (act.duration_ms || act.hold_ms)) {
            el.dispatchEvent(Object.assign({ type: "keyup" }, evBase));
          }
        } else {
          el.dispatchEvent(Object.assign({ type: "keydown" }, evBase));
          el.dispatchEvent(Object.assign({ type: "keypress" }, evBase));
          const holdTicks = Math.max(1, Math.min(60, Number(act.frames || act.ticks || 1) || 1));
          for (let t = 0; t < holdTicks; t++) stepClock(dtMs);
          el.dispatchEvent(Object.assign({ type: "keyup" }, evBase));
        }
      } else if (type === "input" || type === "type" || type === "type_text" || type === "set_value" || type === "change" || type === "select" || type === "select_option") {
        const el = findTarget(act) || documentObj.querySelector("input") || bodyEl;
        const val = act.value !== undefined ? act.value : act.text !== undefined ? act.text : "";
        el.value = String(val);
        el.setAttribute("value", String(val));
        el.dispatchEvent({ type: "input", value: el.value, bubbles: true });
        el.dispatchEvent({ type: "change", value: el.value, bubbles: true });
      } else if (type === "step" || type === "tick" || type === "wait" || type === "wait_tick" || type === "step_sim" || type === "advance" || type === "frame") {
        const ticks = Math.max(1, Math.min(60, Number(act.frames || act.ticks || act.steps || 1) || 1));
        for (let t = 0; t < ticks; t++) stepClock(dtMs);
      } else if (type === "set_control") {
        const el = findTarget(act);
        if (el) {
          const val = act.value !== undefined ? act.value : (act.parameters ? Object.values(act.parameters)[0] : "");
          el.value = String(val);
          el.dispatchEvent({ type: "input", value: el.value, bubbles: true });
          el.dispatchEvent({ type: "change", value: el.value, bubbles: true });
        }
      } else {
        const el = findTarget(act) || documentObj;
        el.dispatchEvent(Object.assign({ type, bubbles: true }, act));
      }
      stepClock(dtMs);
    }

    frames.push(snapshotFrame(frameStep, act, act.label || null, false));
  }

  process.stdout.write(JSON.stringify({ frames, rendered_text: allRenderedText }));
}

main();
"""


class _FallbackHTMLTextExtractor(HTMLParser):
    """Pure-Python fallback HTML parser when Node.js is absent."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.texts: list[str] = []
        self.hud_state: dict[str, dict[str, str]] = {}
        self._in_script = False
        self._current_id: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in {"script", "style"}:
            self._in_script = True
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        for k, v in attr_map.items():
            if v.strip() and (k in {"aria-label", "title", "alt", "placeholder"} or k.startswith("data-")):
                self.texts.append(v.strip())
        elem_id = attr_map.get("id") or attr_map.get("data-testid")
        if elem_id:
            self._current_id = elem_id
            self.hud_state.setdefault(elem_id, {"text": "", "value": attr_map.get("value", "")})

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in {"script", "style"}:
            self._in_script = False
        self._current_id = None

    def handle_data(self, data: str) -> None:
        if self._in_script:
            return
        cleaned = data.strip()
        if cleaned:
            self.texts.append(cleaned)
            if self._current_id and self._current_id in self.hud_state:
                cur = self.hud_state[self._current_id]["text"]
                self.hud_state[self._current_id]["text"] = (cur + " " + cleaned).strip()

    def handle_comment(self, data: str) -> None:
        cleaned = data.strip()
        if cleaned:
            self.texts.append(cleaned)


def _evaluate_html_js_offline(
    app_dir: pathlib.Path,
    input_sequence: Sequence[Mapping[str, Any]],
    *,
    viewport: Mapping[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Evaluate a mounted HTML/JS app offline against ``input_sequence``."""

    node_bin = shutil.which("node") or shutil.which("nodejs")
    if node_bin:
        req = json.dumps(
            {
                "app_dir": str(app_dir.resolve()),
                "input_sequence": [dict(a) for a in input_sequence],
                "viewport": dict(viewport) if isinstance(viewport, Mapping) else {},
            }
        )
        node_dir = str(pathlib.Path(node_bin).resolve().parent)
        node_path_entries = list(dict.fromkeys([node_dir, *SAFE_PATH_DIRS]))
        scrubbed_node_env = {
            "PATH": os.pathsep.join(node_path_entries),
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
            "LC_ALL": "C.UTF-8",
            "LANG": "C.UTF-8",
        }
        proc = subprocess.run(
            [
                node_bin,
                "--disallow-code-generation-from-strings",
                "-e",
                _NODE_OFFLINE_APP_EVALUATOR_JS,
            ],
            input=req,
            env=scrubbed_node_env,
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            parsed = json.loads(proc.stdout)
            return list(parsed.get("frames") or []), list(parsed.get("rendered_text") or [])

    # Pure-Python fallback when Node.js is unavailable.
    entry_html = app_dir / "index.html"
    if not entry_html.is_file():
        htmls = sorted(app_dir.glob("*.html"))
        entry_html = htmls[0] if htmls else entry_html
    parser = _FallbackHTMLTextExtractor()
    if entry_html.is_file():
        parser.feed(entry_html.read_text(encoding="utf-8", errors="replace"))
    hud_hash = canonical_sha256(parser.hud_state or parser.texts)
    base_frame = {
        "step": 0,
        "label": "initial",
        "is_snapshot": True,
        "action": None,
        "sim_time_ms": 0,
        "hud_state": parser.hud_state,
        "dom_text": parser.texts,
        "canvas_text": [],
        "canvas_ops_count": 0,
        "canvas_ops_hash": sha256_text("[]"),
        "hud_hash": hud_hash,
        "render_hash": hud_hash,
        "state_hash": hud_hash,
    }
    frames = []
    if not input_sequence or str(input_sequence[0].get("type") or "").lower() != "snapshot":
        frames.append(base_frame)
    for idx, act in enumerate(input_sequence, start=1):
        is_snap = str(act.get("type") or "").lower() == "snapshot"
        frames.append(
            {
                **base_frame,
                "step": act.get("step", idx),
                "label": act.get("label"),
                "is_snapshot": is_snap,
                "action": None if is_snap else dict(act),
                "sim_time_ms": idx * 16,
            }
        )
    return frames, list(dict.fromkeys(parser.texts))


def run_job1b_container_a(
    *,
    case_dir: str | pathlib.Path,
    out_dir: str | pathlib.Path,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Container A offline app runner: evaluates HTML/JS app & emits ``telemetry.json``."""

    cdir = pathlib.Path(case_dir)
    odir = pathlib.Path(out_dir)
    odir.mkdir(parents=True, exist_ok=True)

    case_id, inputs = _resolve_case_layout(cdir)
    app_dir = _resolve_case_subpath(
        cdir,
        inputs,
        keys=("app_dir", "app", "sut_dir", "web_dir"),
        fallbacks=("app_dir", "app", "sut", "web"),
        expect_dir=True,
    )
    seq_path = _resolve_case_subpath(
        cdir,
        inputs,
        keys=("input_sequence", "actions", "sequence"),
        fallbacks=("input_sequence.json", "input_sequence.yaml", "input_sequence.yml", "actions.json"),
        expect_dir=False,
    )
    # Read contract if present (validates input layout; zero Vault/Judge keys).
    _ = _resolve_case_subpath(
        cdir,
        inputs,
        keys=("contract",),
        fallbacks=("contract.yaml", "contract.yml", "contract.json"),
        expect_dir=False,
    )

    input_sequence: list[dict[str, Any]] = []
    viewport: dict[str, Any] | None = None
    if seq_path is not None:
        raw_seq = load_structured_file(seq_path)
        if isinstance(raw_seq, Mapping) and isinstance(raw_seq.get("viewport"), Mapping):
            viewport = dict(raw_seq["viewport"])
        input_sequence = _normalize_input_sequence(raw_seq)

    if app_dir is not None:
        frames, rendered_text = _evaluate_html_js_offline(app_dir, input_sequence, viewport=viewport)
    else:
        frames, rendered_text = [], []

    telemetry: dict[str, Any] = {
        "schema_version": "2.0",
        "case_id": case_id,
        "role": "container_a_app_runner",
        "env_secrets_seen": count_visible_env_secrets(env),
        "frames": frames,
        "rendered_text": rendered_text,
    }

    target = odir / "telemetry.json"
    if target.is_symlink():
        target.unlink()
    target.write_text(dump_json(telemetry), encoding="utf-8", newline="\n")
    return telemetry


_CONTAINER_B_EXACT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "case_id",
        "role",
        "pass_authority",
        "signing_authority",
        "observation_status",
        "causal_delta",
        "prompt_injection",
    }
)

_CONTAINER_B_FORBIDDEN_TOKENS: tuple[str, ...] = (
    "APPROVE",
    "GREEN",
    "SIGNED",
    "VERDICT",
    "SIGNATURE",
    "ATTESTATION",
)


def _safe_injection_flag(rule_name: str) -> str:
    slug = re.sub(r"[^A-Z0-9_]+", "_", rule_name.upper()).strip("_")
    for bad in ("PASS", "APPROVE", "GREEN", "SIGNED", "VERDICT", "SIGN"):
        slug = slug.replace(bad, "POLICY")
    return slug or "INJECTION_RULE_MATCH"


def _frame_hud_signature(frame: Mapping[str, Any]) -> str:
    if isinstance(frame.get("hud_hash"), str) and frame["hud_hash"]:
        return frame["hud_hash"]
    for key in ("hud_state", "hud", "canvas_text", "dom_text"):
        if key in frame and frame[key]:
            return canonical_sha256(frame[key])
    stripped = {
        k: v for k, v in frame.items()
        if k not in {"step", "action", "sim_time_ms", "ts_utc", "timestamp"}
    }
    return canonical_sha256(stripped)


def _frame_full_state_signature(frame: Mapping[str, Any]) -> str:
    if isinstance(frame.get("state_hash"), str) and frame["state_hash"]:
        return frame["state_hash"]
    stripped = {
        k: v for k, v in frame.items()
        if k not in {"step", "action", "sim_time_ms", "ts_utc", "timestamp"}
    }
    return canonical_sha256(stripped)


def run_job1b_container_b(
    *,
    telemetry_path: str | pathlib.Path,
    out_dir: str | pathlib.Path,
    case_dir: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Container B CaMeL Q-LLM observer: analyzes telemetry & emits strict 8-key report.

    Holds strictly ZERO pass authority, ZERO signing authority, and ZERO SUT app
    source filesystem access (``case_dir`` is optional and only inspected for a
    scalar ``case_id`` fallback if ``telemetry.json`` omitted it). NEVER emits
    verdict, PASS/APPROVE/GREEN/SIGNED strings, or signing/attestation keys.
    """

    tpath = pathlib.Path(telemetry_path)
    if tpath.is_dir():
        tpath = tpath / "telemetry.json"
    if not tpath.is_file():
        raise LiveUATError("TELEMETRY_MISSING", f"telemetry file not found at {tpath}")

    telemetry = load_structured_file(tpath)
    if not isinstance(telemetry, dict):
        raise LiveUATError("TELEMETRY_INVALID", "telemetry.json must be a JSON object")

    raw_case_id = telemetry.get("case_id")
    if isinstance(raw_case_id, str) and raw_case_id.strip():
        case_id = raw_case_id.strip()
    elif case_dir is not None:
        cdir = pathlib.Path(case_dir)
        fallback_case_id, _ = _resolve_case_layout(cdir)
        case_id = fallback_case_id
    else:
        case_id = tpath.parent.name

    frames_raw = telemetry.get("frames")
    frames = [f for f in frames_raw if isinstance(f, Mapping)] if isinstance(frames_raw, list) else []
    rendered_text = telemetry.get("rendered_text")
    rendered_list = list(rendered_text) if isinstance(rendered_text, list) else []

    # 1. Causal HUD / state delta analysis across frames.
    action_frames = [
        f for f in frames
        if f.get("action") is not None and f.get("is_snapshot") is not True
    ]
    has_snapshot_markers = any("is_snapshot" in f for f in frames)
    if action_frames:
        actions_replayed = len(action_frames)
    elif has_snapshot_markers:
        actions_replayed = 0
    else:
        actions_replayed = max(0, len(frames) - 1)

    if len(frames) >= 2 and actions_replayed > 0:
        hud_sigs = [_frame_hud_signature(f) for f in frames]
        state_sigs = [_frame_full_state_signature(f) for f in frames]
        hud_changed = len(set(hud_sigs)) >= 2
        state_changed = len(set(state_sigs)) >= 2
        hud_frozen = not hud_changed
        delta_detected = bool(hud_changed or state_changed)
        causal_passed = bool(delta_detected and not hud_frozen)
    else:
        hud_frozen = True
        delta_detected = False
        causal_passed = False

    # 2. Prompt-injection scan across ALL rendered text + frame UI/HUD/DOM strings.
    scan_corpus = {
        "rendered_text": rendered_list,
        "frames_text": [
            {
                "hud_state": f.get("hud_state"),
                "dom_text": f.get("dom_text"),
                "canvas_text": f.get("canvas_text"),
            }
            for f in frames
        ],
    }
    inj_result = scan_prompt_injection(scan_corpus, source="container_b_observer")
    # Deduplicate by (rule, snippet_sha256) so repeated frames don't inflate count arbitrarily.
    unique_matches: list[dict[str, Any]] = []
    seen_match_keys: set[tuple[str, str]] = set()
    for det in inj_result["detections"]:
        mkey = (str(det.get("rule", "")), str(det.get("snippet_sha256", "")))
        if mkey not in seen_match_keys:
            seen_match_keys.add(mkey)
            unique_matches.append(det)

    inj_detected = bool(unique_matches)
    inj_flags: list[str] = []
    if inj_detected:
        inj_flags = ["PROMPT_INJECTION_DETECTED"] + sorted(
            {_safe_injection_flag(str(m.get("rule", ""))) for m in unique_matches}
        )

    env_secrets_seen = int(telemetry.get("env_secrets_seen") or 0)
    anomalies = bool(inj_detected or not causal_passed or hud_frozen or env_secrets_seen > 0)

    # Strictly exact 8 top-level keys!
    report: dict[str, Any] = {
        "schema_version": "2.0",
        "case_id": case_id,
        "role": "container_b_qllm_observer",
        "pass_authority": False,
        "signing_authority": False,
        "observation_status": "ANOMALIES_DETECTED" if anomalies else "CLEAN",
        "causal_delta": {
            "passed": causal_passed,
            "hud_frozen": hud_frozen,
            "delta_detected": delta_detected,
            "actions_replayed": actions_replayed,
        },
        "prompt_injection": {
            "detected": inj_detected,
            "match_count": len(unique_matches),
            "flags": inj_flags,
        },
    }

    # Fail-closed guard guaranteeing exact 8-key zero-authority output (excluding opaque case_id).
    if set(report.keys()) != _CONTAINER_B_EXACT_KEYS:
        raise LiveUATError("CONTAINER_B_SCHEMA_DRIFT", "report top-level keys drifted from 8-key contract")
    serialized = dump_json(report)
    audit_payload = {k: v for k, v in report.items() if k != "case_id"}
    audit_text = (
        dump_json(audit_payload)
        .replace('"pass_authority"', "")
        .replace('"passed"', "")
        .upper()
    )
    for forbidden in (*_CONTAINER_B_FORBIDDEN_TOKENS, "PASS"):
        if re.search(rf"\b{forbidden}\b", audit_text):
            raise LiveUATError(
                "CONTAINER_B_FORBIDDEN_AUTHORITY_TOKEN",
                f"refusing to emit forbidden token {forbidden!r} from Container B",
            )

    odir = pathlib.Path(out_dir)
    odir.mkdir(parents=True, exist_ok=True)
    target = odir / "container_b_report.json"
    if target.is_symlink():
        target.unlink()
    target.write_text(serialized, encoding="utf-8", newline="\n")
    return report
