"""Phase 6A bounded Kubernetes pagination contract tests."""

from pydantic import ValidationError
import pytest

from app.services.k8s_pagination import BoundedPageEnvelope


def test_envelope_contains_all_required_fields():
    response = BoundedPageEnvelope(
        items=[{"name": "pod-a"}],
        count=1,
        truncated=False,
        size_truncated=False,
        continuable=True,
        continue_token="opaque-token",
        api_version="v1",
        source="remote",
        page_limit_used=50,
    )

    assert response.count == len(response.items)
    assert response.continue_token == "opaque-token"
    assert response.continuable is True
    assert response.truncated is False
    assert response.size_truncated is False


def test_empty_terminal_page_is_valid():
    response = BoundedPageEnvelope(
        items=[],
        count=0,
        truncated=False,
        size_truncated=False,
        continuable=False,
        continue_token=None,
        api_version="v1",
        source="local",
        page_limit_used=50,
    )

    assert response.items == []
    assert response.count == 0
    assert response.continuable is False
    assert response.continue_token is None


def test_count_must_match_returned_items():
    with pytest.raises(ValidationError):
        BoundedPageEnvelope(
            items=[{"name": "pod-a"}],
            count=2,
            truncated=False,
            size_truncated=False,
            continuable=False,
            continue_token=None,
            api_version="v1",
            source="local",
            page_limit_used=50,
        )


def test_page_limit_must_be_within_contract_bounds():
    with pytest.raises(ValidationError):
        BoundedPageEnvelope(
            items=[],
            count=0,
            truncated=False,
            size_truncated=False,
            continuable=False,
            continue_token=None,
            api_version="v1",
            source="local",
            page_limit_used=0,
        )


def test_envelope_rejects_unknown_fields():
    with pytest.raises(ValidationError):
        BoundedPageEnvelope(
            items=[],
            count=0,
            truncated=False,
            size_truncated=False,
            continuable=False,
            continue_token=None,
            api_version="v1",
            source="local",
            page_limit_used=50,
            unexpected_field=True,
        )


from app.services.k8s_pagination import (
    DEFAULT_PAGE_SIZE,
    MAX_ITEMS_PER_INVOCATION,
    MAX_PAGE_SIZE,
    normalize_page_limit,
    stable_sort_items,
    validate_continue_token,
)


def test_default_page_size_is_50():
    assert normalize_page_limit(None) == DEFAULT_PAGE_SIZE == 50


@pytest.mark.parametrize("value", [1, 50, 100])
def test_valid_page_sizes(value):
    assert normalize_page_limit(value) == value


@pytest.mark.parametrize("value", [0, -1, 101, "invalid"])
def test_invalid_page_sizes_are_rejected(value):
    with pytest.raises(ValueError):
        normalize_page_limit(value)


def test_invocation_item_cap_is_200():
    assert MAX_ITEMS_PER_INVOCATION == 200
    assert MAX_PAGE_SIZE == 100


def test_items_are_sorted_deterministically():
    items = [
        {"metadata": {"namespace": "z", "name": "b", "uid": "2"}},
        {"metadata": {"namespace": "a", "name": "c", "uid": "1"}},
        {"metadata": {"namespace": "a", "name": "b", "uid": "3"}},
    ]

    result = stable_sort_items(items)

    assert [
        (x["metadata"]["namespace"], x["metadata"]["name"], x["metadata"]["uid"])
        for x in result
    ] == [
        ("a", "b", "3"),
        ("a", "c", "1"),
        ("z", "b", "2"),
    ]


def test_repeated_continue_token_is_rejected():
    seen = {"opaque-token"}
    with pytest.raises(ValueError):
        validate_continue_token("opaque-token", seen)


def test_new_continue_token_is_recorded():
    seen = set()
    validate_continue_token("next-token", seen)
    assert seen == {"next-token"}


import json

from app.services.k8s_pagination import (
    MAX_RESPONSE_BYTES,
    serialize_page_envelope,
)


def test_response_serialization_respects_utf8_byte_ceiling():
    response = BoundedPageEnvelope(
        items=[{"metadata": {"name": "pod-a"}}],
        count=1,
        truncated=False,
        size_truncated=False,
        continuable=False,
        continue_token=None,
        api_version="v1",
        source="local",
        page_limit_used=50,
    )

    encoded = serialize_page_envelope(response)

    assert isinstance(encoded, bytes)
    assert len(encoded) <= MAX_RESPONSE_BYTES
    assert json.loads(encoded.decode("utf-8"))["count"] == 1


def test_oversized_page_is_rejected_atomically():
    items = [
        {"metadata": {"name": "pod-a"}, "payload": "x" * 1000},
        {"metadata": {"name": "pod-b"}, "payload": "x" * 1000},
    ]

    result = serialize_page_envelope(
        BoundedPageEnvelope(
            items=items,
            count=2,
            truncated=False,
            size_truncated=False,
            continuable=True,
            continue_token="next-token",
            api_version="v1",
            source="remote",
            page_limit_used=50,
        ),
        max_bytes=100,
    )

    assert result is None


def test_single_item_exceeding_ceiling_is_not_partially_returned():
    result = serialize_page_envelope(
        BoundedPageEnvelope(
            items=[{"metadata": {"name": "pod-a"}, "payload": "x" * 1000}],
            count=1,
            truncated=False,
            size_truncated=False,
            continuable=True,
            continue_token="next-token",
            api_version="v1",
            source="remote",
            page_limit_used=50,
        ),
        max_bytes=100,
    )

    assert result is None


from app.services.k8s_pagination import (
    classify_kubernetes_api_error,
    build_pagination_failure,
)


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (410, "continue_token_expired"),
        (400, "kubernetes_api_error"),
        (422, "kubernetes_api_error"),
        (403, "forbidden"),
        (401, "unauthorized"),
        (500, "kubernetes_api_error"),
    ],
)
def test_kubernetes_error_classification(status, expected):
    assert classify_kubernetes_api_error(status) == expected


def test_expired_cursor_failure_does_not_restart_listing():
    result = build_pagination_failure(
        error_code="continue_token_expired",
        input_continue_token="original-token",
        page_limit_used=50,
        source="remote",
    )

    assert result.items == []
    assert result.count == 0
    assert result.continue_token == "original-token"
    assert result.continuable is False
    assert result.truncated is True


def test_retry_exhaustion_preserves_input_cursor():
    result = build_pagination_failure(
        error_code="page_size_reduction_exhausted",
        input_continue_token="original-token",
        page_limit_used=1,
        source="local",
    )

    assert result.items == []
    assert result.count == 0
    assert result.continue_token == "original-token"
    assert result.continuable is True
    assert result.size_truncated is True


def test_single_item_too_large_is_non_continuable():
    result = build_pagination_failure(
        error_code="single_item_exceeds_response_ceiling",
        input_continue_token="original-token",
        page_limit_used=1,
        source="remote",
    )

    assert result.items == []
    assert result.count == 0
    assert result.continue_token == "original-token"
    assert result.continuable is False
    assert result.size_truncated is True


from types import SimpleNamespace
from unittest.mock import Mock

from app.services.k8s_pagination import fetch_bounded_page


def _k8s_item(namespace, name, uid):
    return SimpleNamespace(
        metadata=SimpleNamespace(
            namespace=namespace,
            name=name,
            uid=uid,
        )
    )


def test_fetch_bounded_page_uses_native_continue_token():
    list_method = Mock(
        return_value=SimpleNamespace(
            items=[
                _k8s_item("default", "pod-b", "2"),
                _k8s_item("default", "pod-a", "1"),
            ],
            metadata=SimpleNamespace(_continue="next-native-token"),
        )
    )

    result = fetch_bounded_page(
        list_method,
        page_limit=50,
        continue_token="input-native-token",
        api_version="v1",
        source="remote",
        request_timeout_seconds=5,
    )

    list_method.assert_called_once_with(
        limit=50,
        _continue="input-native-token",
        _request_timeout=5,
    )
    assert [item["metadata"]["name"] for item in result.items] == [
        "pod-a",
        "pod-b",
    ]
    assert result.continue_token == "next-native-token"
    assert result.continuable is True


def test_fetch_bounded_page_terminal_page_has_no_cursor():
    list_method = Mock(
        return_value=SimpleNamespace(
            items=[_k8s_item("default", "pod-a", "1")],
            metadata=SimpleNamespace(_continue=None),
        )
    )

    result = fetch_bounded_page(
        list_method,
        page_limit=50,
        api_version="v1",
        source="local",
    )

    assert result.continue_token is None
    assert result.continuable is False
    assert result.count == 1


def test_fetch_bounded_page_rejects_repeated_native_cursor():
    list_method = Mock(
        return_value=SimpleNamespace(
            items=[],
            metadata=SimpleNamespace(_continue="same-token"),
        )
    )

    with pytest.raises(ValueError, match="repeated"):
        fetch_bounded_page(
            list_method,
            page_limit=50,
            continue_token="same-token",
            api_version="v1",
            source="remote",
        )


def test_fetch_bounded_page_serializes_kubernetes_objects_and_forwards_cursor():
    from types import SimpleNamespace

    from app.services.k8s_pagination import fetch_bounded_page

    list_method = pytest.importorskip("unittest.mock").MagicMock(
        return_value=SimpleNamespace(
            items=[
                SimpleNamespace(
                    metadata=SimpleNamespace(
                        namespace="default",
                        name="web",
                        uid="uid-web",
                    )
                )
            ],
            metadata=SimpleNamespace(_continue="next-page"),
        )
    )

    result = fetch_bounded_page(
        list_method,
        page_limit=25,
        continue_token="input-page",
        api_version="apps/v1",
        source="remote",
        request_timeout_seconds=5,
    )

    assert result.items[0]["metadata"]["name"] == "web"
    assert result.continue_token == "next-page"
    assert result.continuable is True
    assert result.source == "remote"
    assert list_method.call_args.kwargs == {
        "limit": 25,
        "_continue": "input-page",
        "_request_timeout": 5,
    }


def test_fetch_bounded_page_normalizes_empty_kubernetes_continue_token():
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from app.services.k8s_pagination import fetch_bounded_page

    list_method = MagicMock(
        return_value=SimpleNamespace(
            items=[],
            metadata=SimpleNamespace(_continue=""),
        )
    )

    result = fetch_bounded_page(
        list_method,
        page_limit=10,
        api_version="apps/v1",
        source="remote",
    )

    assert result.continue_token is None
    assert result.continuable is False


def test_fetch_bounded_invocation_stops_at_200_items_without_fetching_extra_page():
    from types import SimpleNamespace
    from unittest.mock import Mock

    from app.services.k8s_pagination import fetch_bounded_invocation

    pages = [
        SimpleNamespace(
            items=[
                _k8s_item("default", f"pod-{i:03}", str(i))
                for i in range(start, start + 100)
            ],
            metadata=SimpleNamespace(_continue=token),
        )
        for start, token in (
            (0, "cursor-page-2"),
            (100, "cursor-page-3"),
            (200, None),
        )
    ]
    list_method = Mock(side_effect=pages)

    result = fetch_bounded_invocation(
        list_method,
        page_limit=100,
        api_version="v1",
        source="remote",
    )

    assert result.count == 200
    assert len(result.items) == 200
    assert result.truncated is True
    assert result.continuable is True
    assert result.continue_token == "cursor-page-3"
    assert list_method.call_count == 2


def test_invocation_aggregate_size_rejection_preserves_unaccepted_page_cursor(
    monkeypatch,
):
    from types import SimpleNamespace
    from unittest.mock import Mock

    import app.services.k8s_pagination as pagination

    original_serialize = pagination.serialize_page_envelope
    monkeypatch.setattr(
        pagination,
        "serialize_page_envelope",
        lambda envelope, *, max_bytes=1000: original_serialize(
            envelope, max_bytes=1000
        ),
    )

    pages = [
        SimpleNamespace(
            items=[
                {
                    "metadata": {
                        "namespace": "default",
                        "name": "pod-a",
                        "uid": "1",
                    },
                    "payload": "a" * 500,
                }
            ],
            metadata=SimpleNamespace(_continue="cursor-page-2"),
        ),
        SimpleNamespace(
            items=[
                {
                    "metadata": {
                        "namespace": "default",
                        "name": "pod-b",
                        "uid": "2",
                    },
                    "payload": "b" * 500,
                }
            ],
            metadata=SimpleNamespace(_continue="cursor-page-3"),
        ),
    ]
    list_method = Mock(side_effect=pages)

    result = pagination.fetch_bounded_invocation(
        list_method,
        page_limit=1,
        api_version="v1",
        source="remote",
    )

    assert [item["metadata"]["name"] for item in result.items] == ["pod-a"]
    assert result.count == 1
    assert result.truncated is True
    assert result.size_truncated is True
    assert result.continuable is True
    assert result.continue_token == "cursor-page-2"
    assert list_method.call_count == 2


def test_build_pagination_failure_preserves_resource_api_version():
    from app.services.k8s_pagination import build_pagination_failure

    envelope = build_pagination_failure(
        error_code="single_item_exceeds_response_ceiling",
        input_continue_token="cursor-123",
        page_limit_used=50,
        source="remote",
        api_version="apps/v1",
    )

    assert envelope.api_version == "apps/v1"
    assert envelope.items == []
    assert envelope.count == 0
    assert envelope.truncated is True
    assert envelope.size_truncated is True
    assert envelope.continuable is False
    assert envelope.continue_token == "cursor-123"
    assert envelope.source == "remote"


def test_invocation_returns_structured_failure_for_single_oversized_item(
    monkeypatch,
):
    import app.services.k8s_pagination as pagination

    original_serialize = pagination.serialize_page_envelope
    monkeypatch.setattr(
        pagination,
        "serialize_page_envelope",
        lambda envelope, *, max_bytes=1000: original_serialize(
            envelope, max_bytes=100
        ),
    )

    list_method = Mock(
        return_value=SimpleNamespace(
            items=[
                {
                    "metadata": {
                        "namespace": "default",
                        "name": "large-object",
                        "uid": "uid-1",
                    },
                    "payload": "x" * 1000,
                }
            ],
            metadata=SimpleNamespace(_continue="next-cursor"),
        )
    )

    result = pagination.fetch_bounded_invocation(
        list_method=list_method,
        api_version="apps/v1",
        source="remote",
        page_limit=50,
        continue_token="input-cursor",
    )

    assert result.items == []
    assert result.count == 0
    assert result.truncated is True
    assert result.size_truncated is True
    assert result.continuable is False
    assert result.continue_token == "input-cursor"
    assert result.api_version == "apps/v1"
    assert result.source == "remote"
    assert list_method.call_count == 6
    assert [call.kwargs["limit"] for call in list_method.call_args_list] == [
        50, 25, 12, 6, 3, 1
    ]
    assert all(
        call.kwargs["_continue"] == "input-cursor"
        for call in list_method.call_args_list
    )


def test_invocation_returns_structured_failure_for_expired_continue_token():
    from kubernetes.client.exceptions import ApiException
    import app.services.k8s_pagination as pagination

    list_method = Mock(
        side_effect=ApiException(
            status=410,
            reason="Expired",
        )
    )

    result = pagination.fetch_bounded_invocation(
        list_method=list_method,
        api_version="apps/v1",
        source="remote",
        page_limit=50,
        continue_token="expired-cursor",
    )

    assert result.items == []
    assert result.count == 0
    assert result.truncated is True
    assert result.size_truncated is False
    assert result.continuable is False
    assert result.continue_token == "expired-cursor"
    assert result.api_version == "apps/v1"
    assert result.source == "remote"
    list_method.assert_called_once()


def test_invocation_returns_structured_failure_for_invalid_continue_token():
    from kubernetes.client.exceptions import ApiException
    import app.services.k8s_pagination as pagination

    list_method = Mock(
        side_effect=ApiException(
            status=400,
            reason="Bad Request",
        )
    )

    result = pagination.fetch_bounded_invocation(
        list_method=list_method,
        api_version="apps/v1",
        source="local",
        page_limit=25,
        continue_token="invalid-cursor",
    )

    assert result.items == []
    assert result.count == 0
    assert result.truncated is True
    assert result.size_truncated is False
    assert result.continuable is False
    assert result.continue_token == "invalid-cursor"
    assert result.api_version == "apps/v1"
    assert result.source == "local"
    list_method.assert_called_once()


def test_invocation_returns_structured_failure_for_422_continue_token():
    from kubernetes.client.exceptions import ApiException
    import app.services.k8s_pagination as pagination

    list_method = Mock(
        side_effect=ApiException(
            status=422,
            reason="Unprocessable Entity",
        )
    )

    result = pagination.fetch_bounded_invocation(
        list_method=list_method,
        api_version="batch/v1",
        source="remote",
        page_limit=25,
        continue_token="invalid-422-cursor",
    )

    assert result.items == []
    assert result.count == 0
    assert result.truncated is True
    assert result.size_truncated is False
    assert result.continuable is False
    assert result.continue_token == "invalid-422-cursor"
    assert result.api_version == "batch/v1"
    assert result.source == "remote"
    list_method.assert_called_once()


def test_invocation_returns_structured_failure_for_unauthorized():
    from kubernetes.client.exceptions import ApiException
    import app.services.k8s_pagination as pagination

    list_method = Mock(
        side_effect=ApiException(
            status=401,
            reason="Unauthorized",
        )
    )

    result = pagination.fetch_bounded_invocation(
        list_method=list_method,
        api_version="v1",
        source="remote",
        page_limit=50,
        continue_token="auth-check-cursor",
    )

    assert result.items == []
    assert result.count == 0
    assert result.truncated is True
    assert result.size_truncated is False
    assert result.continuable is False
    assert result.continue_token == "auth-check-cursor"
    assert result.api_version == "v1"
    assert result.source == "remote"
    list_method.assert_called_once()


def test_invocation_returns_structured_failure_for_forbidden():
    from kubernetes.client.exceptions import ApiException
    import app.services.k8s_pagination as pagination

    list_method = Mock(
        side_effect=ApiException(
            status=403,
            reason="Forbidden",
        )
    )

    result = pagination.fetch_bounded_invocation(
        list_method=list_method,
        api_version="autoscaling/v2",
        source="local",
        page_limit=50,
        continue_token="forbidden-check-cursor",
    )

    assert result.items == []
    assert result.count == 0
    assert result.truncated is True
    assert result.size_truncated is False
    assert result.continuable is False
    assert result.continue_token == "forbidden-check-cursor"
    assert result.api_version == "autoscaling/v2"
    assert result.source == "local"
    list_method.assert_called_once()


@pytest.mark.parametrize("status", [400, 422])
def test_generic_client_errors_are_not_classified_as_invalid_continue_tokens(status):
    from app.services.k8s_pagination import classify_kubernetes_api_error

    assert classify_kubernetes_api_error(
        status,
        reason="Bad Request",
        body='{"message":"Invalid request parameter"}',
    ) == "kubernetes_api_error"


@pytest.mark.parametrize("status", [400, 422])
def test_explicit_invalid_continue_token_errors_are_classified(status):
    from app.services.k8s_pagination import classify_kubernetes_api_error

    assert classify_kubernetes_api_error(
        status,
        reason="Bad Request",
        body='{"message":"The continue parameter is invalid or expired"}',
    ) == "invalid_continue_token"


def test_bounded_invocation_reduces_page_size_until_page_fits(monkeypatch):
    from types import SimpleNamespace

    import app.services.k8s_pagination as pagination

    requested_limits = []
    requested_cursors = []

    def list_method(**kwargs):
        limit = kwargs["limit"]
        requested_limits.append(limit)
        requested_cursors.append(kwargs.get("_continue"))
        return SimpleNamespace(
            items=[
                {
                    "metadata": {
                        "namespace": "default",
                        "name": f"item-{index:03d}",
                        "uid": f"uid-{index:03d}",
                    }
                }
                for index in range(limit)
            ],
            metadata=SimpleNamespace(
                _continue="next-cursor" if limit > 3 else None
            ),
        )

    def bounded_serializer(envelope, max_bytes=pagination.MAX_RESPONSE_BYTES):
        return b"fits" if len(envelope.items) <= 3 else None

    monkeypatch.setattr(
        pagination, "serialize_page_envelope", bounded_serializer
    )

    result = pagination.fetch_bounded_invocation(
        list_method,
        page_limit=50,
        api_version="apps/v1",
        source="local",
    )

    assert requested_limits == [50, 25, 12, 6, 3]
    assert requested_cursors == [None, None, None, None, None]
    assert result.count == 3
    assert result.page_limit_used == 3
    assert result.continue_token is None
    assert result.continuable is False
    assert result.size_truncated is False


def test_bounded_invocation_reports_reduction_exhaustion_at_one(monkeypatch):
    from types import SimpleNamespace

    import app.services.k8s_pagination as pagination

    requested_limits = []
    requested_cursors = []

    def list_method(**kwargs):
        requested_limits.append(kwargs["limit"])
        requested_cursors.append(kwargs.get("_continue"))
        return SimpleNamespace(
            items=[
                {
                    "metadata": {
                        "namespace": "default",
                        "name": f"item-{index:03d}",
                        "uid": f"uid-{index:03d}",
                    }
                }
                for index in range(max(kwargs["limit"], 2))
            ],
            metadata=SimpleNamespace(_continue="uncommitted-cursor"),
        )

    monkeypatch.setattr(
        pagination,
        "serialize_page_envelope",
        lambda envelope, max_bytes=pagination.MAX_RESPONSE_BYTES: (
            b"fits" if len(envelope.items) <= 0 else None
        ),
    )

    result = pagination.fetch_bounded_invocation(
        list_method,
        page_limit=50,
        continue_token="input-cursor",
        api_version="apps/v1",
        source="remote",
    )

    assert requested_limits == [50, 25, 12, 6, 3, 1]
    assert requested_cursors == ["input-cursor"] * 6
    assert result.items == []
    assert result.count == 0
    assert result.truncated is True
    assert result.size_truncated is True
    assert result.continuable is True
    assert result.continue_token == "input-cursor"


def test_bounded_invocation_reduction_starts_at_requested_limit(monkeypatch):
    from types import SimpleNamespace

    import app.services.k8s_pagination as pagination

    requested_limits = []

    def list_method(**kwargs):
        requested_limits.append(kwargs["limit"])
        return SimpleNamespace(
            items=[
                {
                    "metadata": {
                        "namespace": "default",
                        "name": f"item-{index}",
                        "uid": f"uid-{index}",
                    }
                }
                for index in range(kwargs["limit"])
            ],
            metadata=SimpleNamespace(_continue=None),
        )

    monkeypatch.setattr(
        pagination,
        "serialize_page_envelope",
        lambda envelope, max_bytes=pagination.MAX_RESPONSE_BYTES: (
            b"fits" if len(envelope.items) <= 1 else None
        ),
    )

    result = pagination.fetch_bounded_invocation(
        list_method,
        page_limit=20,
        api_version="apps/v1",
        source="local",
    )

    assert requested_limits == [20, 10, 5, 2, 1]
    assert result.count == 1
    assert result.page_limit_used == 1
