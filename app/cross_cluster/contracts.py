"""Immutable evidence contracts, identity, scrubbing, and hashing for Cross-Cluster Intelligence (Phase 1).

Pure stdlib, read-only, database-free. Reuses existing multi-agent redaction helpers.
Zero production imports from tests/fixtures/.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Literal

SCHEMA_VERSION: Literal["v1"] = "v1"
DEFAULT_MAX_AGE_SECONDS = 900  # 15 minutes

REQUIRED_SECTIONS: frozenset[str] = frozenset({"workloads"})
OPTIONAL_SECTIONS: frozenset[str] = frozenset(
    {"config_maps", "security_policies", "events"}
)


class CrossClusterContractError(ValueError):
    """Base error for Phase 1 cross-cluster contract violations."""


class SensitiveDataViolationError(CrossClusterContractError):
    """Raised when forbidden Secret resources or operations are supplied."""


class PayloadLimitExceededError(CrossClusterContractError):
    """Raised when assembled snapshot exceeds MAX_SNAPSHOT_BYTES."""


class CollectionStatus(str, Enum):
    COMPLETE = "complete"
    EMPTY = "empty"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"
    PERMISSION_DENIED = "permission_denied"
    TIMEOUT = "timeout"
    UNSUPPORTED_OPERATION = "unsupported_operation"
    MALFORMED_RESPONSE = "malformed_response"


FAILURE_STATUSES: frozenset[CollectionStatus] = frozenset(
    {
        CollectionStatus.UNAVAILABLE,
        CollectionStatus.PERMISSION_DENIED,
        CollectionStatus.TIMEOUT,
        CollectionStatus.MALFORMED_RESPONSE,
    }
)

DEGRADED_STATUSES: frozenset[CollectionStatus] = frozenset(
    {
        CollectionStatus.PARTIAL,
        CollectionStatus.UNSUPPORTED_OPERATION,
    }
)


class DataSource(str, Enum):
    LIVE_LOCAL = "live_local"
    LIVE_AGENT = "live_agent"
    SYNTHETIC_FIXTURE = "synthetic_fixture"


class IdentityConfidence(str, Enum):
    LABEL_STANDARD = "label_standard"
    LABEL_LEGACY = "label_legacy"
    NAME_ONLY = "name_only"


class EnvSourceType(str, Enum):
    LITERAL_REDACTED = "literal_redacted"
    SECRET_REF = "secret_ref"
    CONFIGMAP_REF = "configmap_ref"
    FIELD_REF = "field_ref"
    RESOURCE_FIELD_REF = "resource_field_ref"
    UNKNOWN = "unknown"


class SnapshotOverallStatus(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"


class ValueComparisonStatus(str, Enum):
    AVAILABLE = "available"
    UNAVAILABLE_NO_KEY = "unavailable_no_key"
    NOT_APPLICABLE_SECRET_REF = "not_applicable_secret_ref"


class ErrorCode(str, Enum):
    NONE = "none"
    CONNECTION_ERROR = "connection_error"
    TIMEOUT = "timeout"
    PERMISSION_DENIED = "permission_denied"
    UNSUPPORTED_OPERATION = "unsupported_operation"
    MALFORMED_RESPONSE = "malformed_response"
    PAYLOAD_LIMIT_EXCEEDED = "payload_limit_exceeded"
    SENSITIVE_DATA_BLOCKED = "sensitive_data_blocked"
    UNKNOWN_ERROR = "unknown_error"


@dataclass(frozen=True, slots=True)
class FingerprintKeyConfig:
    """Platform-managed, shared, versioned HMAC key configuration (never persisted)."""

    key_bytes: bytes
    key_version: str

    def __post_init__(self) -> None:
        if not isinstance(self.key_bytes, (bytes, bytearray)) or len(self.key_bytes) < 16:
            raise CrossClusterContractError(
                "Fingerprint HMAC key must be bytes with length >= 16."
            )
        if not self.key_version or not self.key_version.strip():
            raise CrossClusterContractError("Fingerprint key_version is required.")

    def __repr__(self) -> str:
        return f"FingerprintKeyConfig(key_version={self.key_version!r}, key_bytes=<REDACTED>)"


@dataclass(frozen=True, slots=True)
class EvidenceProvenance:
    evidence_digest: str
    evidence_id: str
    snapshot_id: str
    cluster_id: str
    data_source: DataSource
    source_operation: str
    collected_at: str
    collection_status: CollectionStatus
    truncated: bool
    error_code: ErrorCode = ErrorCode.NONE
    error_summary: str | None = None


@dataclass(frozen=True, slots=True)
class ResourceIdentity:
    cluster_id: str
    namespace: str
    kind: str
    name: str
    local_uid: str | None
    workload_key: str
    identity_confidence: IdentityConfidence


@dataclass(frozen=True, slots=True)
class EnvVarProjection:
    """Secret-safe env var projection. Intentionally contains NO `value` field."""

    name: str
    source_type: EnvSourceType
    ref_name: str | None
    ref_key: str | None
    value_present: bool
    value_retrieved: bool = False
    optional: bool | None = None
    value_fingerprint: str | None = None
    value_fingerprint_key_version: str | None = None
    value_comparison_status: ValueComparisonStatus = ValueComparisonStatus.UNAVAILABLE_NO_KEY


@dataclass(frozen=True, slots=True)
class ContainerSpecSummary:
    name: str
    image: str
    image_digest: str | None
    cpu_request: str | None
    memory_request: str | None
    cpu_limit: str | None
    memory_limit: str | None
    allow_privilege_escalation: bool | None
    run_as_non_root: bool | None
    read_only_root_filesystem: bool | None
    capabilities_add: tuple[str, ...]
    capabilities_drop: tuple[str, ...]
    env: tuple[EnvVarProjection, ...]
    env_metadata_fingerprint: str
    env_value_fingerprint: str | None
    value_fingerprint_key_version: str | None


@dataclass(frozen=True, slots=True)
class WorkloadObservation:
    provenance: EvidenceProvenance
    identity: ResourceIdentity
    desired_replicas: int | None
    ready_replicas: int | None
    updated_replicas: int | None
    available_replicas: int | None
    restart_count_total: int | None
    rollout_status: str | None
    generation: int | None
    observed_generation: int | None
    containers: tuple[ContainerSpecSummary, ...]
    spec_fingerprint: str


@dataclass(frozen=True, slots=True)
class ConfigMapSummary:
    """ConfigMap metadata and optional HMAC value fingerprint. NO `data`/`binaryData` fields."""

    provenance: EvidenceProvenance
    identity: ResourceIdentity
    key_names: tuple[str, ...]
    key_count: int
    immutable: bool | None
    metadata_fingerprint: str
    value_fingerprint: str | None
    value_fingerprint_key_version: str | None
    value_comparison_status: ValueComparisonStatus


@dataclass(frozen=True, slots=True)
class SecurityPolicySummary:
    provenance: EvidenceProvenance
    identity: ResourceIdentity
    policy_kind: str
    service_account_name: str | None
    has_network_policy: bool | None
    summary_fingerprint: str
    metadata_flags: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class EventSummaryObservation:
    """Event summary whose sanitized_message remains untrusted for any LLM prompt."""

    provenance: EvidenceProvenance
    namespace: str
    reason: str
    event_type: str
    involved_kind: str
    involved_name: str
    count: int
    last_seen_at: str | None
    sanitized_message: str


@dataclass(frozen=True, slots=True)
class CollectionSectionManifest:
    section: str
    required: bool
    operation: str
    status: CollectionStatus
    original_item_count: int
    retained_item_count: int
    truncated: bool
    truncation_order: str
    latency_ms: int
    error_code: ErrorCode
    error_summary: str | None
    collected_at: str


@dataclass(frozen=True, slots=True)
class ClusterSnapshot:
    """Immutable point-in-time snapshot. Intentionally contains NO `health_score` field."""

    snapshot_id: str
    schema_version: Literal["v1"]
    cluster_id: str
    data_source: DataSource
    collected_at: str
    max_age_seconds: int
    kubernetes_version: str | None
    overall_status: SnapshotOverallStatus
    manifest: tuple[CollectionSectionManifest, ...]
    workloads: tuple[WorkloadObservation, ...]
    config_maps: tuple[ConfigMapSummary, ...]
    security_policies: tuple[SecurityPolicySummary, ...]
    events: tuple[EventSummaryObservation, ...]
    content_hash: str
    state_fingerprint: str
    payload_bytes: int


def derive_overall_status(
    manifest: tuple[CollectionSectionManifest, ...],
) -> SnapshotOverallStatus:
    """Compute SnapshotOverallStatus strictly from section outcomes.

    Precedence:
    1. failed: every required section has a failure status.
    2. partial: any section has a failure status, partial, unsupported_operation, or truncated=True.
    3. complete: all sections are complete or empty and non-truncated.
    """
    required_entries = [m for m in manifest if m.required]
    if required_entries and all(m.status in FAILURE_STATUSES for m in required_entries):
        return SnapshotOverallStatus.FAILED
    if not required_entries:
        return SnapshotOverallStatus.FAILED

    for entry in manifest:
        if (
            entry.status in FAILURE_STATUSES
            or entry.status in DEGRADED_STATUSES
            or entry.truncated
        ):
            return SnapshotOverallStatus.PARTIAL
    return SnapshotOverallStatus.COMPLETE
