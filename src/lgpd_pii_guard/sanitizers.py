"""Structured AuditLog sanitization, CSV formula-injection guard, LLM prompt guardrails, and HMAC hashing."""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Any, Iterable

from .redactor import Finding, redact_text

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pin",
        "pin_hash",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "api_key",
        "apikey",
        "cpf",
        "cnpj",
        "whatsapp",
        "phone",
        "telefone",
        "celular",
        "email",
        "gclid",
        "fbclid",
        "contact_name",
        "customer_name",
        "full_name",
        "pix_key",
    }
)

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PROMPT_OVERRIDE", re.compile(r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)\b")),
    ("SYSTEM_EXFILTRATION", re.compile(r"(?i)\b(?:reveal|print|dump|output|show)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|api\s+keys?|env(?:ironment)?\s+vars?)\b")),
    ("ROLE_HIJACK", re.compile(r"(?i)(?:^|\n)\s*(?:system|developer)\s*:\s*(?:you\s+are|override|new\s+rules)")),
)


@dataclass(frozen=True)
class GuardrailReport:
    sanitized_text: str
    pii_findings: tuple[Finding, ...]
    injection_signals: tuple[str, ...]

    @property
    def has_pii(self) -> bool:
        return len(self.pii_findings) > 0

    @property
    def has_injection_signal(self) -> bool:
        return len(self.injection_signals) > 0


def sanitize_csv_cell(value: Any) -> str:
    """Neutralizes spreadsheet formula injection (=, +, -, @, TAB, CR) per OWASP CSV guidance."""
    text = "" if value is None else str(value)
    stripped_leading = text.lstrip(" ")
    if stripped_leading.startswith(_FORMULA_PREFIXES):
        return f"'{text}"
    return text


def salted_sha256(value: str, *, salt: str) -> str:
    """Computes a deterministic HMAC-SHA256 digest for privacy-preserving analytics joins."""
    if not salt:
        raise ValueError("A non-empty salt is required for privacy-preserving hashing.")
    normalized = value.strip().lower().encode("utf-8")
    return hmac.new(salt.encode("utf-8"), normalized, hashlib.sha256).hexdigest()


def sanitize_audit_payload(
    payload: Any,
    *,
    known_names: Iterable[str] = (),
    extra_sensitive_keys: Iterable[str] = (),
    redact_uuid_pix: bool = False,
) -> Any:
    """Recursively strips sensitive keys and redacts PII from dicts/lists before persisting audit logs."""
    blocked_keys = SENSITIVE_KEYS | {k.strip().lower() for k in extra_sensitive_keys}
    names = tuple(known_names)

    def _walk(node: Any) -> Any:
        if isinstance(node, dict):
            clean: dict[str, Any] = {}
            for k, v in node.items():
                key_str = str(k)
                if key_str.strip().lower() in blocked_keys:
                    clean[key_str] = "[REDACTED]"
                else:
                    clean[key_str] = _walk(v)
            return clean
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, tuple):
            return [_walk(item) for item in node]
        if isinstance(node, str):
            return redact_text(node, known_names=names, redact_uuid_pix=redact_uuid_pix).text
        return node

    return _walk(payload)


def sanitize_llm_prompt(
    text: str,
    *,
    known_names: Iterable[str] = (),
    redact_uuid_pix: bool = True,
) -> GuardrailReport:
    """Scrubs PII/secrets and flags common prompt-injection attempts before invoking an LLM."""
    redacted = redact_text(text, known_names=known_names, redact_uuid_pix=redact_uuid_pix)
    signals = tuple(
        label
        for label, pattern in _INJECTION_PATTERNS
        if pattern.search(redacted.text)
    )
    return GuardrailReport(
        sanitized_text=redacted.text,
        pii_findings=redacted.findings,
        injection_signals=signals,
    )
