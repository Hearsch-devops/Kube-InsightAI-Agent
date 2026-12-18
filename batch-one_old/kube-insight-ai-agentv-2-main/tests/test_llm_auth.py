
import httpx

from app.llm.auth import LLMAuth


def test_bearer_auth():
    request = httpx.Request("GET", "https://example.com")
    auth = LLMAuth("Authorization", "Bearer test-token")

    authenticated = next(auth.auth_flow(request))

    assert authenticated.headers["Authorization"] == "Bearer test-token"


def test_token_auth():
    request = httpx.Request("GET", "https://example.com")
    auth = LLMAuth("Authorization", "Token test-token")

    authenticated = next(auth.auth_flow(request))

    assert authenticated.headers["Authorization"] == "Token test-token"


def test_api_key_auth_removes_bearer():
    request = httpx.Request(
        "GET",
        "https://example.com",
        headers={"Authorization": "Bearer unwanted-token"},
    )
    auth = LLMAuth("X-API-Key", "test-token")

    authenticated = next(auth.auth_flow(request))

    assert authenticated.headers["X-API-Key"] == "test-token"
    assert "Authorization" not in authenticated.headers
