"""Mathematical validators for Brazilian identifiers (CPF, CNPJ) and phone normalization."""

from __future__ import annotations

import re

_NON_DIGITS = re.compile(r"\D+")


def only_digits(value: str) -> str:
    return _NON_DIGITS.sub("", value)


def is_valid_cpf(value: str) -> bool:
    """Validates a Brazilian CPF using exact mod-11 check digits."""
    digits = only_digits(value)
    if len(digits) != 11 or len(set(digits)) == 1:
        return False

    nums = [int(ch) for ch in digits]
    s1 = sum(nums[i] * (10 - i) for i in range(9))
    d1 = (s1 * 10) % 11
    d1 = 0 if d1 == 10 else d1
    if nums[9] != d1:
        return False

    s2 = sum(nums[i] * (11 - i) for i in range(10))
    d2 = (s2 * 10) % 11
    d2 = 0 if d2 == 10 else d2
    return nums[10] == d2


def is_valid_cnpj(value: str) -> bool:
    """Validates a Brazilian CNPJ using exact mod-11 check digits."""
    digits = only_digits(value)
    if len(digits) != 14 or len(set(digits)) == 1:
        return False

    nums = [int(ch) for ch in digits]
    w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    r1 = sum(nums[i] * w1[i] for i in range(12)) % 11
    d1 = 0 if r1 < 2 else 11 - r1
    if nums[12] != d1:
        return False

    w2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    r2 = sum(nums[i] * w2[i] for i in range(13)) % 11
    d2 = 0 if r2 < 2 else 11 - r2
    return nums[13] == d2


def normalize_br_phone(value: str) -> str | None:
    """Normalizes Brazilian mobile/landline numbers into E.164 digits without '+' (55 + DDD + number)."""
    digits = only_digits(value)
    if digits.startswith("55") and len(digits) in (12, 13):
        local = digits[2:]
    elif len(digits) in (10, 11):
        local = digits
    else:
        return None

    ddd = int(local[:2])
    if ddd < 11 or ddd > 99:
        return None
    if len(local) == 11 and local[2] != "9":
        return None
    return f"55{local}"
