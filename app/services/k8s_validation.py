"""Shared Kubernetes resource input validation."""

from __future__ import annotations

import re


# RFC 1123 DNS label constraints for Kubernetes namespace names.
_DNS_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$"
)


def validate_k8s_namespace(value: str | None) -> str | None:
    if value is None:
        return None

    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Namespace must not be empty.")

    if len(cleaned) > 63 or not _DNS_LABEL_RE.match(cleaned):
        raise ValueError(f"Invalid Kubernetes namespace name: '{cleaned}'.")

    return cleaned
