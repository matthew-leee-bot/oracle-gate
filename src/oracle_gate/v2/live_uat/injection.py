"""Prompt-injection scanner & sanitizer for untrusted SUT outputs (SPEC-V2.md §3)."""

from __future__ import annotations

import base64
import re
from typing import Any, Callable, Mapping

from ...yaml_io import sha256_text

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

    scan = scan_prompt_injection(
        text, source="container_a_observation", model_classifier=model_classifier
    )
    if scan["quarantined"]:
        return "[QUARANTINED_UNTRUSTED_OUTPUT]", scan
    cleaned = HIDDEN_UNICODE_RE.sub("", text)
    return cleaned[:2000], scan
