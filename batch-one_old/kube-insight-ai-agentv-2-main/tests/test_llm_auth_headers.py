
import pytest

from app.llm.llm import _build_auth_headers


def test_bearer_auth_header():
    result = _build_auth_headers(
        "Authorization: Bearer",
        "test-token",
    )
    assert result == {
        "Authorization": "Bearer test-token"
    }


def test_token_auth_header():
    result = _build_auth_headers(
        "Authorization: Token",
        "test-token",
    )
    assert result == {
        "Authorization": "Token test-token"
    }


def test_api_key_auth_header():
    result = _build_auth_headers(
        "X-API-Key",
        "test-token",
    )
    assert result == {
        "X-API-Key": "test-token"
    }


def test_custom_header_without_scheme():
    result = _build_auth_headers(
        "X-Custom-Auth",
        "test-token",
    )
    assert result == {
        "X-Custom-Auth": "test-token"
    }


def test_invalid_header_name():
    with pytest.raises(ValueError, match="Invalid authentication header name"):
        _build_auth_headers(
            "Invalid Header Name",
            "test-token",
        )


def test_newline_in_scheme_is_rejected():
    with pytest.raises(ValueError, match="Invalid authentication header value"):
        _build_auth_headers(
            "Authorization: Bearer\nInjected",
            "test-token",
        )
