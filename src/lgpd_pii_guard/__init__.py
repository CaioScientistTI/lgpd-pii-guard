"""Zero-dependency Python SDK for LGPD PII redaction, CSV formula sanitization, and LLM/Audit guardrails."""

from .middleware import NoStorePiiHeadersASGIMiddleware, PiiSafeLogFilter
from .redactor import Finding, RedactionResult, mask_email, mask_phone, redact_known_names, redact_text
from .sanitizers import (
    GuardrailReport,
    SENSITIVE_KEYS,
    salted_sha256,
    sanitize_audit_payload,
    sanitize_csv_cell,
    sanitize_llm_prompt,
)
from .validators import is_valid_cnpj, is_valid_cpf, normalize_br_phone, only_digits

__all__ = [
    "Finding",
    "GuardrailReport",
    "NoStorePiiHeadersASGIMiddleware",
    "PiiSafeLogFilter",
    "RedactionResult",
    "SENSITIVE_KEYS",
    "is_valid_cnpj",
    "is_valid_cpf",
    "mask_email",
    "mask_phone",
    "normalize_br_phone",
    "only_digits",
    "redact_known_names",
    "redact_text",
    "salted_sha256",
    "sanitize_audit_payload",
    "sanitize_csv_cell",
    "sanitize_llm_prompt",
]
