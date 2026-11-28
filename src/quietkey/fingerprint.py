"""Secret fingerprints: the only form of a secret the model, logs or reports ever see (SAFETY P6)."""

from __future__ import annotations

import hashlib
import re

FP_PREFIX = "fp:"
FP_LEN = 16


def fingerprint(secret: str) -> str:
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    return f"{FP_PREFIX}{digest[:FP_LEN]}"


def redact(text: str, secrets: list[str]) -> str:
    """Replace every known secret value in text with its fingerprint."""
    for s in sorted(set(secrets), key=len, reverse=True):
        if s:
            text = text.replace(s, fingerprint(s))
    return text


_FP_RE = re.compile(rf"^{FP_PREFIX}[0-9a-f]{{{FP_LEN}}}$")


def is_fingerprint(value: str) -> bool:
    return bool(_FP_RE.match(value))
