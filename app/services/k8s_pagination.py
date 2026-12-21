"""Shared bounded-pagination contracts for local and remote Kubernetes operations."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


DEFAULT_PAGE_SIZE = 50
MIN_PAGE_SIZE = 1
MAX_PAGE_SIZE = 100
MAX_ITEMS_PER_INVOCATION = 200
MAX_RESPONSE_BYTES = 262_144


class BoundedPageEnvelope(BaseModel):
    """Canonical response envelope for Phase 6A paginated operations."""

    model_config = ConfigDict(extra="forbid")

    items: list[dict[str, Any]]
    count: int = Field(ge=0)
    truncated: bool
    size_truncated: bool
    continuable: bool
    continue_token: str | None
    api_version: str = Field(min_length=1, max_length=64)
    source: Literal["local", "remote"]
    page_limit_used: int = Field(ge=MIN_PAGE_SIZE, le=MAX_PAGE_SIZE)

    @model_validator(mode="after")
    def validate_count(self):
        if self.count != len(self.items):
            raise ValueError("count must equal the number of returned items")
        return self


def normalize_page_limit(value: Any = None) -> int:
    """Validate a caller page size against the Phase 6A bounds."""
    if value is None:
        return DEFAULT_PAGE_SIZE

    if isinstance(value, bool):
        raise ValueError("page_limit must be an integer from 1 to 100")

    try:
        limit = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "page_limit must be an integer from 1 to 100"
        ) from exc

    if str(value).strip() != str(limit):
        raise ValueError("page_limit must be an integer from 1 to 100")

    if not MIN_PAGE_SIZE <= limit <= MAX_PAGE_SIZE:
        raise ValueError("page_limit must be between 1 and 100")

    return limit


def stable_sort_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort one Kubernetes page by namespace, name, and UID."""
    def sort_key(item: dict[str, Any]) -> tuple[str, str, str]:
        metadata = item.get("metadata") or {}
        return (
            str(metadata.get("namespace") or ""),
            str(metadata.get("name") or ""),
            str(metadata.get("uid") or ""),
        )

    return sorted(items, key=sort_key)


def validate_continue_token(
    token: str | None,
    seen_tokens: set[str],
) -> None:
    """Reject a repeated opaque Kubernetes continuation token."""
    if token is None:
        return

    if not isinstance(token, str) or not token:
        raise ValueError("Kubernetes returned an invalid continuation token")

    if token in seen_tokens:
        raise ValueError("Kubernetes returned a repeated continuation token")

    seen_tokens.add(token)


def serialize_page_envelope(
    envelope: BoundedPageEnvelope,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> bytes | None:
    """Serialize a complete page or reject it; never trim individual items."""
    if max_bytes < 1:
        raise ValueError("max_bytes must be positive")

    encoded = envelope.model_dump_json(
        exclude_none=False,
    ).encode("utf-8")

    if len(encoded) > max_bytes:
        return None

    return encoded


def classify_kubernetes_api_error(
    status: int | None,
    *,
    reason: str | None = None,
    body: str | None = None,
) -> str:
    """Map Kubernetes HTTP failures to stable pagination error codes."""
    if status == 410:
        return "continue_token_expired"
    if status in (400, 422):
        details = f"{reason or ''} {body or ''}".lower()
        explicit_continue_error = (
            "continue" in details
            and any(marker in details for marker in ("invalid", "expired", "no longer valid"))
        )
        return (
            "invalid_continue_token"
            if explicit_continue_error
            else "kubernetes_api_error"
        )
    if status == 401:
        return "unauthorized"
    if status == 403:
        return "forbidden"
    return "kubernetes_api_error"


def build_pagination_failure(
    *,
    error_code: str,
    input_continue_token: str | None,
    page_limit_used: int,
    source: Literal["local", "remote"],
    api_version: str = "v1",
) -> BoundedPageEnvelope:
    """Build a failure envelope without advancing the input cursor."""
    known_codes = {
        "continue_token_expired",
        "invalid_continue_token",
        "forbidden",
        "unauthorized",
        "kubernetes_api_error",
        "page_size_reduction_exhausted",
        "single_item_exceeds_response_ceiling",
    }
    if error_code not in known_codes:
        raise ValueError(f"Unsupported pagination error code: {error_code}")

    single_item_too_large = (
        error_code == "single_item_exceeds_response_ceiling"
    )
    retry_exhausted = error_code == "page_size_reduction_exhausted"

    return BoundedPageEnvelope(
        items=[],
        count=0,
        truncated=True,
        size_truncated=single_item_too_large or retry_exhausted,
        continuable=retry_exhausted,
        continue_token=input_continue_token,
        api_version=api_version,
        source=source,
        page_limit_used=page_limit_used,
    )


def _serialize_kubernetes_item(item: Any) -> dict[str, Any]:
    """Convert Kubernetes models and test doubles into JSON-compatible data."""
    def convert(value: Any) -> Any:
        if value is None or isinstance(value, (str, int, float, bool)):
            return value
        if isinstance(value, dict):
            return {str(key): convert(child) for key, child in value.items()}
        if isinstance(value, (list, tuple)):
            return [convert(child) for child in value]
        if hasattr(value, "to_dict"):
            return convert(value.to_dict())
        if hasattr(value, "__dict__"):
            return {
                str(key): convert(child)
                for key, child in vars(value).items()
                if not key.startswith("_")
            }
        raise TypeError(
            f"Unsupported Kubernetes item type: {type(value).__name__}"
        )

    result = convert(item)
    if not isinstance(result, dict):
        raise TypeError("Kubernetes list item must serialize to an object")
    return result


def fetch_bounded_page(
    list_method: Any,
    *,
    page_limit: int | None = None,
    continue_token: str | None = None,
    seen_tokens: set[str] | None = None,
    api_version: str,
    source: Literal["local", "remote"],
    request_timeout_seconds: int | None = None,
    enforce_response_size: bool = True,
) -> BoundedPageEnvelope:
    """Fetch and validate one native Kubernetes page without cursor fabrication."""
    limit = normalize_page_limit(page_limit)
    seen = seen_tokens if seen_tokens is not None else set()

    if continue_token is not None:
        if not isinstance(continue_token, str) or not continue_token:
            raise ValueError("Invalid input continuation token")

    kwargs: dict[str, Any] = {"limit": limit}
    if continue_token is not None:
        kwargs["_continue"] = continue_token
    if request_timeout_seconds is not None:
        kwargs["_request_timeout"] = request_timeout_seconds

    response = list_method(**kwargs)
    raw_items = getattr(response, "items", None) or []
    metadata = getattr(response, "metadata", None)
    next_token = getattr(metadata, "_continue", None) if metadata else None
    if next_token == "":
        next_token = None

    if next_token is not None:
        if next_token == continue_token:
            raise ValueError("Kubernetes returned a repeated continuation token")
        validate_continue_token(next_token, seen)

    items = stable_sort_items([
        _serialize_kubernetes_item(item) for item in raw_items
    ])

    envelope = BoundedPageEnvelope(
        items=items,
        count=len(items),
        truncated=False,
        size_truncated=False,
        continuable=next_token is not None,
        continue_token=next_token,
        api_version=api_version,
        source=source,
        page_limit_used=limit,
    )

    if enforce_response_size and serialize_page_envelope(envelope) is None:
        raise ValueError("page_exceeds_response_ceiling")

    return envelope


def fetch_bounded_invocation(
    list_method: Any,
    *,
    page_limit: int | None = None,
    continue_token: str | None = None,
    api_version: str,
    source: Literal["local", "remote"],
    request_timeout_seconds: int | None = None,
    raise_api_exceptions: bool = False,
) -> BoundedPageEnvelope:
    """Fetch complete Kubernetes pages up to the invocation item cap."""
    limit = normalize_page_limit(page_limit)
    input_token = continue_token
    current_token = continue_token
    seen_tokens: set[str] = set()
    accumulated: list[dict[str, Any]] = []
    last_page_limit = limit

    while len(accumulated) < MAX_ITEMS_PER_INVOCATION:
        remaining = MAX_ITEMS_PER_INVOCATION - len(accumulated)
        request_limit = min(limit, remaining)
        request_token = current_token
        accepted = False

        while True:
            last_page_limit = request_limit

            # Each retry validates against committed cursors only. A rejected
            # page must not commit its returned continuation token.
            page_seen = seen_tokens.copy()

            try:
                page = fetch_bounded_page(
                    list_method,
                    page_limit=request_limit,
                    continue_token=request_token,
                    seen_tokens=page_seen,
                    api_version=api_version,
                    source=source,
                    request_timeout_seconds=request_timeout_seconds,
                    enforce_response_size=False,
                )
            except Exception as exc:
                from kubernetes.client.exceptions import ApiException

                if not isinstance(exc, ApiException) or raise_api_exceptions:
                    raise

                error_code = classify_kubernetes_api_error(
                    exc.status, reason=exc.reason, body=exc.body
                )
                return build_pagination_failure(
                    error_code=error_code,
                    input_continue_token=input_token,
                    page_limit_used=request_limit,
                    source=source,
                    api_version=api_version,
                )

            candidate_items = accumulated + page.items
            candidate = BoundedPageEnvelope(
                items=candidate_items,
                count=len(candidate_items),
                truncated=page.continue_token is not None,
                size_truncated=False,
                continuable=page.continue_token is not None,
                continue_token=page.continue_token,
                api_version=api_version,
                source=source,
                page_limit_used=request_limit,
            )

            if serialize_page_envelope(candidate) is not None:
                # Commit both the cursor-validation history and returned page
                # only after the complete aggregate envelope fits.
                seen_tokens = page_seen
                accumulated = candidate_items
                current_token = page.continue_token
                accepted = True
                break

            # Retry the same Kubernetes page with a smaller limit. The input
            # cursor and committed cursor history remain unchanged.
            if request_limit > MIN_PAGE_SIZE:
                request_limit = max(MIN_PAGE_SIZE, request_limit // 2)
                continue

            if not accumulated:
                error_code = (
                    "single_item_exceeds_response_ceiling"
                    if len(page.items) == 1
                    else "page_size_reduction_exhausted"
                )
                return build_pagination_failure(
                    error_code=error_code,
                    input_continue_token=input_token,
                    page_limit_used=request_limit,
                    source=source,
                    api_version=api_version,
                )

            # The page cannot fit alongside the already accepted items.
            # Reject it atomically and resume from its input cursor.
            return BoundedPageEnvelope(
                items=accumulated,
                count=len(accumulated),
                truncated=True,
                size_truncated=True,
                continuable=request_token is not None,
                continue_token=request_token,
                api_version=api_version,
                source=source,
                page_limit_used=request_limit,
            )

        if not accepted or current_token is None:
            break

        if len(accumulated) >= MAX_ITEMS_PER_INVOCATION:
            break

    has_more = current_token is not None
    return BoundedPageEnvelope(
        items=accumulated,
        count=len(accumulated),
        truncated=has_more,
        size_truncated=False,
        continuable=has_more,
        continue_token=current_token,
        api_version=api_version,
        source=source,
        page_limit_used=last_page_limit,
    )
