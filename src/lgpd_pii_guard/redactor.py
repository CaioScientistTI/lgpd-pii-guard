"""High-precision LGPD PII detector, masker, and accent-insensitive name redactor."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Iterable

from .validators import is_valid_cnpj, is_valid_cpf, only_digits

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CPF_RE = re.compile(r"(?<!\d)(?:\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11})(?!\d)")
_CNPJ_RE = re.compile(r"(?<!\d)(?:\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}|\d{14})(?!\d)")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_SECRET_TOKEN_RE = re.compile(
    r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,}|"
    r"AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}")
_UUID_PIX_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_GCLID_RE = re.compile(r"(?i)\b(gclid|fbclid|wbraid|gbraid)=([A-Za-z0-9._-]{8,})")
_BR_PHONE_RE = re.compile(
    r"(?<!\d)(?:(?:\+?55[\s.-]?)?(?:\(?\d{2}\)?[\s.-]?)?(?:9\d{4}|\d{4})[\s.-]?\d{4})(?!\d)"
)


@dataclass(frozen=True)
class Finding:
    category: str
    masked_preview: str
    start: int
    end: int


@dataclass(frozen=True)
class RedactionResult:
    text: str
    findings: tuple[Finding, ...]

    @property
    def count(self) -> int:
        return len(self.findings)


def mask_phone(phone: str) -> str:
    """Masks a phone number keeping only the final 4 digits for operational support."""
    digits = only_digits(phone)
    if len(digits) < 4:
        return "[PHONE]"
    return f"***-****-{digits[-4:]}"


def mask_email(email: str) -> str:
    """Masks an email address keeping only the first character and domain."""
    if "@" not in email:
        return "[EMAIL]"
    local, domain = email.split("@", 1)
    prefix = local[0] if local else "*"
    return f"{prefix}***@{domain}"


def _fold_accents(value: str) -> str:
    decomposed = unicodedata.normalize("NFKD", value)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def redact_known_names(text: str, known_names: Iterable[str]) -> tuple[str, list[Finding]]:
    """Redacts known customer/person names case-insensitively and accent-insensitively.

    Handles hyphenated names and individual name tokens (>= 3 chars) while avoiding
    common Portuguese prepositions (de, da, do, dos, das).
    """
    stop_tokens = {"de", "da", "do", "dos", "das", "e"}
    tokens: set[str] = set()
    for raw_name in known_names:
        cleaned = raw_name.strip()
        if not cleaned:
            continue
        folded = _fold_accents(cleaned).lower()
        for part in re.split(r"[\s\-_.,;/]+", folded):
            if len(part) >= 3 and part not in stop_tokens:
                tokens.add(part)

    if not tokens:
        return text, []

    folded_text = _fold_accents(text)
    if len(folded_text) != len(text):
        # Fallback if a rare Unicode codepoint expands length under NFKD.
        out = text
        findings: list[Finding] = []
        for token in sorted(tokens, key=len, reverse=True):
            pat = re.compile(rf"(?i)\b{re.escape(token)}\b")
            for match in pat.finditer(out):
                findings.append(Finding("KNOWN_NAME", "[NAME]", match.start(), match.end()))
            out = pat.sub("[NAME]", out)
        return out, findings

    ordered_tokens = sorted(tokens, key=len, reverse=True)
    pattern = re.compile(
        r"(?i)(?<![A-Za-z0-9])(?:" + "|".join(re.escape(t) for t in ordered_tokens) + r")(?![A-Za-z0-9])"
    )
    matches = list(pattern.finditer(folded_text))
    if not matches:
        return text, []

    findings: list[Finding] = []
    chunks: list[str] = []
    cursor = 0
    for m in matches:
        chunks.append(text[cursor : m.start()])
        chunks.append("[NAME]")
        findings.append(Finding("KNOWN_NAME", "[NAME]", m.start(), m.end()))
        cursor = m.end()
    chunks.append(text[cursor:])
    return "".join(chunks), findings


def redact_text(
    text: str,
    *,
    known_names: Iterable[str] = (),
    redact_uuid_pix: bool = False,
) -> RedactionResult:
    """Scans and redacts Brazilian LGPD PII, credentials, tracking IDs, and known names."""
    findings: list[Finding] = []
    out = text

    def _replace(pattern: re.Pattern[str], category: str, replacer) -> None:
        nonlocal out

        def _cb(match: re.Match[str]) -> str:
            replacement = replacer(match)
            if replacement is None:
                return match.group(0)
            findings.append(Finding(category, replacement, match.start(), match.end()))
            return replacement

        out = pattern.sub(_cb, out)

    _replace(_JWT_RE, "JWT_TOKEN", lambda _m: "[JWT_REDACTED]")
    _replace(_SECRET_TOKEN_RE, "API_SECRET", lambda _m: "[SECRET_REDACTED]")
    _replace(_BEARER_RE, "BEARER_TOKEN", lambda _m: "Bearer [REDACTED]")
    _replace(_EMAIL_RE, "EMAIL", lambda m: mask_email(m.group(0)))
    _replace(_GCLID_RE, "TRACKING_ID", lambda m: f"{m.group(1)}=[TRACKING_REDACTED]")

    # Validate CNPJ before CPF to avoid partial matches inside 14-digit strings.
    _replace(
        _CNPJ_RE,
        "CNPJ",
        lambda m: "[CNPJ_REDACTED]" if is_valid_cnpj(m.group(0)) else None,
    )
    _replace(
        _CPF_RE,
        "CPF",
        lambda m: "[CPF_REDACTED]" if is_valid_cpf(m.group(0)) else None,
    )

    def _phone_replacer(match: re.Match[str]) -> str | None:
        raw = match.group(0)
        digits = only_digits(raw)
        # Require at least 10 digits or explicit mobile 9-digit formatting to avoid matching years/prices.
        if len(digits) == 9:
            if not raw.startswith("9") or ("-" not in raw and " " not in raw):
                return None
            return mask_phone(raw)
        if len(digits) in (10, 11, 12, 13):
            if len(digits) == 11 and is_valid_cpf(raw):
                return None
            # Standalone 10/11-digit numbers with no separators require a valid Brazilian DDD + mobile 9.
            if raw.isdigit():
                ddd = int(digits[:2])
                if ddd < 11 or ddd > 99:
                    return None
                if len(digits) == 11 and digits[2] != "9":
                    return None
            return mask_phone(raw)
        return None

    _replace(_BR_PHONE_RE, "BR_PHONE", _phone_replacer)

    if redact_uuid_pix:
        _replace(_UUID_PIX_RE, "PIX_UUID", lambda _m: "[PIX_UUID_REDACTED]")

    if known_names:
        out, name_findings = redact_known_names(out, known_names)
        findings.extend(name_findings)

    return RedactionResult(text=out, findings=tuple(findings))
