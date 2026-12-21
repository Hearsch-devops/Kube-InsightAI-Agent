"""Shared Kubernetes input validation tests."""

from __future__ import annotations

import pytest

from app.services.k8s_validation import validate_k8s_namespace


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        ("default", "default"),
        ("kube-system", "kube-system"),
        ("  monitoring  ", "monitoring"),
        ("a" * 63, "a" * 63),
    ],
)
def test_validate_k8s_namespace_accepts_valid_values(value, expected):
    assert validate_k8s_namespace(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        "Invalid_Namespace",
        "UPPERCASE",
        "contains.dot",
        "a" * 64,
        "-invalid",
        "invalid-",
    ],
)
def test_validate_k8s_namespace_rejects_invalid_values(value):
    with pytest.raises(ValueError):
        validate_k8s_namespace(value)


def test_local_and_remote_modules_use_shared_namespace_validator():
    from app.mcp import server as mcp_server
    from remote_agent import dispatcher

    assert mcp_server.validate_k8s_namespace is validate_k8s_namespace
    assert dispatcher.validate_k8s_namespace is validate_k8s_namespace
