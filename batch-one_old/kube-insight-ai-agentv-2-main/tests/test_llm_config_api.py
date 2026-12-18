
import pytest
from types import SimpleNamespace
from unittest.mock import AsyncMock

from fastapi import HTTPException

from app.api.routes import (
    LLMConfigUpdateRequest,
    get_master_llm_config,
    update_master_llm_config,
    test_master_llm_connection as master_llm_connection_endpoint,
)


@pytest.fixture
def admin_user():
    return SimpleNamespace(username="admin", role="admin")


@pytest.fixture
def regular_user():
    return SimpleNamespace(username="user", role="user")


@pytest.fixture
def config_request():
    return LLMConfigUpdateRequest(
        provider="openai",
        model="gpt-4o",
        api_token="test-api-token",
        base_url="https://api.openai.com/v1",
        auth_header="Authorization: Bearer",
        temperature=0.1,
    )


@pytest.mark.asyncio
async def test_admin_can_get_master_llm_config(
    admin_user, monkeypatch
):
    import app.llm.config_service as config_service

    expected = {
        "id": 1,
        "provider": "openai",
        "model": "gpt-4o",
        "base_url": "https://api.openai.com/v1",
        "has_api_token": True,
        "is_active": True,
    }

    monkeypatch.setattr(
        config_service,
        "get_llm_config_summary",
        lambda: expected,
    )

    result = await get_master_llm_config(
        current_user=admin_user
    )

    assert result["configured"] is True
    assert result["config"] == expected


@pytest.mark.asyncio
async def test_get_master_llm_config_returns_unconfigured(
    admin_user, monkeypatch
):
    import app.llm.config_service as config_service

    monkeypatch.setattr(
        config_service,
        "get_llm_config_summary",
        lambda: None,
    )

    result = await get_master_llm_config(
        current_user=admin_user
    )

    assert result == {
        "configured": False,
        "config": None,
    }


@pytest.mark.asyncio
async def test_non_admin_cannot_access_master_llm_config(
    regular_user,
):
    with pytest.raises(HTTPException) as exc:
        await get_master_llm_config(
            current_user=regular_user
        )

    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_admin_can_save_master_llm_config(
    admin_user, config_request, monkeypatch
):
    import app.llm.config_service as config_service

    expected = {
        "id": 1,
        "provider": "openai",
        "model": "gpt-4o",
        "base_url": "https://api.openai.com/v1",
        "auth_header": "Authorization: Bearer",
        "temperature": 0.1,
        "has_api_token": True,
        "is_active": True,
    }

    captured = {}

    def fake_save_llm_config(**kwargs):
        captured.update(kwargs)
        return expected

    monkeypatch.setattr(
        config_service,
        "save_llm_config",
        fake_save_llm_config,
    )

    result = await update_master_llm_config(
        request=config_request,
        current_user=admin_user,
    )

    assert result["config"] == expected
    assert result["message"] == (
        "Master LLM configuration saved successfully."
    )
    assert captured["provider"] == "openai"
    assert captured["model"] == "gpt-4o"
    assert captured["api_token"] == "test-api-token"
    assert captured["temperature"] == 0.1


@pytest.mark.asyncio
async def test_non_admin_cannot_update_master_llm_config(
    regular_user, config_request
):
    with pytest.raises(HTTPException) as exc:
        await update_master_llm_config(
            request=config_request,
            current_user=regular_user,
        )

    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_admin_can_test_master_llm_connection(
    admin_user, monkeypatch
):
    import app.llm.config_service as config_service
    import app.llm.llm as llm_module

    monkeypatch.setattr(
        config_service,
        "get_active_llm_config",
        lambda: {
            "provider": "openai",
            "model": "gpt-4o",
        },
    )

    mock_llm = SimpleNamespace(
        ainvoke=AsyncMock(
            return_value=SimpleNamespace(
                content="connection successful"
            )
        )
    )

    monkeypatch.setattr(
        llm_module,
        "get_chat_model",
        lambda: mock_llm,
    )

    result = await master_llm_connection_endpoint(
        current_user=admin_user
    )

    assert result["success"] is True
    assert result["provider"] == "openai"
    assert result["model"] == "gpt-4o"
    mock_llm.ainvoke.assert_awaited_once()


@pytest.mark.asyncio
async def test_connection_test_fails_when_config_missing(
    admin_user, monkeypatch
):
    import app.llm.config_service as config_service

    monkeypatch.setattr(
        config_service,
        "get_active_llm_config",
        lambda: None,
    )

    with pytest.raises(HTTPException) as exc:
        await master_llm_connection_endpoint(
            current_user=admin_user
        )

    assert exc.value.status_code == 404


@pytest.mark.asyncio
async def test_connection_test_returns_502_on_provider_error(
    admin_user, monkeypatch
):
    import app.llm.config_service as config_service
    import app.llm.llm as llm_module

    monkeypatch.setattr(
        config_service,
        "get_active_llm_config",
        lambda: {
            "provider": "openai",
            "model": "gpt-4o",
        },
    )

    mock_llm = SimpleNamespace(
        ainvoke=AsyncMock(
            side_effect=RuntimeError("Provider unavailable")
        )
    )

    monkeypatch.setattr(
        llm_module,
        "get_chat_model",
        lambda: mock_llm,
    )

    with pytest.raises(HTTPException) as exc:
        await master_llm_connection_endpoint(
            current_user=admin_user
        )

    assert exc.value.status_code == 502


@pytest.mark.asyncio
async def test_non_admin_cannot_test_master_llm_connection(
    regular_user,
):
    with pytest.raises(HTTPException) as exc:
        await master_llm_connection_endpoint(
            current_user=regular_user
        )

    assert exc.value.status_code == 403
