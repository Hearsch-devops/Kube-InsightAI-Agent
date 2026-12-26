"""Secret/config scrubber, payload bounds, deterministic truncation, and immutable snapshot builder."""

from __future__ import annotations

import uuid
from typing import Any, Mapping, Sequence

from app.ai_evolution.multi_agent.contracts import redact_sensitive_text, utc_now_iso
from app.cross_cluster.contracts import (
    DEFAULT_MAX_AGE_SECONDS,
    SCHEMA_VERSION,
    ClusterSnapshot,
    CollectionSectionManifest,
    CollectionStatus,
    ConfigMapSummary,
    ContainerSpecSummary,
    DataSource,
    EnvSourceType,
    EnvVarProjection,
    ErrorCode,
    EventSummaryObservation,
    EvidenceProvenance,
    FingerprintKeyConfig,
    PayloadLimitExceededError,
    SecurityPolicySummary,
    SensitiveDataViolationError,
    ValueComparisonStatus,
    WorkloadObservation,
    derive_overall_status,
)
from app.cross_cluster.hashing import (
    canonical_json_bytes,
    compute_snapshot_hashes,
    compute_value_fingerprint,
    sha256_hex,
)
from app.cross_cluster.identity import (
    build_evidence_ids,
    build_resource_identity,
    build_resource_ref,
)

MAX_WORKLOADS_PER_SNAPSHOT = 200
MAX_CONTAINERS_PER_WORKLOAD = 20
MAX_ENV_KEYS_PER_CONTAINER = 100
MAX_CONFIGMAPS_PER_SNAPSHOT = 200
MAX_CONFIGMAP_KEYS = 100
MAX_EVENTS_PER_SNAPSHOT = 200
MAX_EVENT_MESSAGE_CHARS = 512
MAX_ERROR_SUMMARY_CHARS = 256
MAX_SNAPSHOT_BYTES = 1_048_576  # 1 MiB

_ALLOWED_ERROR_CODE_MAP: dict[str, ErrorCode] = {e.value: e for e in ErrorCode}


def assert_not_secret_input(*, kind: str | None = None, source_operation: str | None = None) -> None:
    """Hard block against Kubernetes Secret resources or operations."""
    if kind and str(kind).strip().lower() == "secret":
        raise SensitiveDataViolationError("Kubernetes Secret resources are strictly forbidden.")
    if source_operation and "secret" in str(source_operation).strip().lower():
        raise SensitiveDataViolationError(
            f"Operation '{source_operation}' referencing secrets is strictly forbidden."
        )


def sanitize_error(
    error_code: str | ErrorCode | None,
    error_summary: str | None,
) -> tuple[ErrorCode, str | None]:
    """Map error codes to allowlist and sanitize/cap error summaries."""
    if isinstance(error_code, ErrorCode):
        code = error_code
    elif error_code and str(error_code).strip().lower() in _ALLOWED_ERROR_CODE_MAP:
        code = _ALLOWED_ERROR_CODE_MAP[str(error_code).strip().lower()]
    elif error_code:
        code = ErrorCode.UNKNOWN_ERROR
    else:
        code = ErrorCode.NONE

    if not error_summary:
        return code, None
    return code, redact_sensitive_text(str(error_summary), max_chars=MAX_ERROR_SUMMARY_CHARS)


def project_env_var(
    raw_env: Mapping[str, Any],
    *,
    key_config: FingerprintKeyConfig | None = None,
) -> EnvVarProjection:
    """Project one Kubernetes container env entry without ever persisting literal values."""
    name = str(raw_env.get("name") or "").strip()
    value_from = raw_env.get("valueFrom") or raw_env.get("value_from")

    if isinstance(value_from, Mapping):
        if "secretKeyRef" in value_from or "secret_key_ref" in value_from:
            ref = value_from.get("secretKeyRef") or value_from.get("secret_key_ref") or {}
            return EnvVarProjection(
                name=name,
                source_type=EnvSourceType.SECRET_REF,
                ref_name=str(ref.get("name")) if ref.get("name") is not None else None,
                ref_key=str(ref.get("key")) if ref.get("key") is not None else None,
                value_present=True,
                value_retrieved=False,
                optional=bool(ref["optional"]) if "optional" in ref and ref["optional"] is not None else None,
                value_fingerprint=None,
                value_fingerprint_key_version=None,
                value_comparison_status=ValueComparisonStatus.NOT_APPLICABLE_SECRET_REF,
            )
        if "configMapKeyRef" in value_from or "configmap_key_ref" in value_from:
            ref = value_from.get("configMapKeyRef") or value_from.get("configmap_key_ref") or {}
            return EnvVarProjection(
                name=name,
                source_type=EnvSourceType.CONFIGMAP_REF,
                ref_name=str(ref.get("name")) if ref.get("name") is not None else None,
                ref_key=str(ref.get("key")) if ref.get("key") is not None else None,
                value_present=True,
                value_retrieved=False,
                optional=bool(ref["optional"]) if "optional" in ref and ref["optional"] is not None else None,
                value_fingerprint=None,
                value_fingerprint_key_version=None,
                value_comparison_status=ValueComparisonStatus.UNAVAILABLE_NO_KEY,
            )
        if "fieldRef" in value_from or "field_ref" in value_from:
            ref = value_from.get("fieldRef") or value_from.get("field_ref") or {}
            return EnvVarProjection(
                name=name,
                source_type=EnvSourceType.FIELD_REF,
                ref_name=None,
                ref_key=str(ref.get("fieldPath") or ref.get("field_path") or "") or None,
                value_present=True,
                value_retrieved=False,
                optional=None,
                value_fingerprint=None,
                value_fingerprint_key_version=None,
                value_comparison_status=ValueComparisonStatus.UNAVAILABLE_NO_KEY,
            )
        if "resourceFieldRef" in value_from or "resource_field_ref" in value_from:
            ref = value_from.get("resourceFieldRef") or value_from.get("resource_field_ref") or {}
            return EnvVarProjection(
                name=name,
                source_type=EnvSourceType.RESOURCE_FIELD_REF,
                ref_name=None,
                ref_key=str(ref.get("resource") or "") or None,
                value_present=True,
                value_retrieved=False,
                optional=None,
                value_fingerprint=None,
                value_fingerprint_key_version=None,
                value_comparison_status=ValueComparisonStatus.UNAVAILABLE_NO_KEY,
            )
        return EnvVarProjection(
            name=name,
            source_type=EnvSourceType.UNKNOWN,
            ref_name=None,
            ref_key=None,
            value_present=True,
            value_retrieved=False,
            optional=None,
            value_fingerprint=None,
            value_fingerprint_key_version=None,
            value_comparison_status=ValueComparisonStatus.UNAVAILABLE_NO_KEY,
        )

    # Literal env value: compute optional HMAC in memory, then discard raw value immediately.
    raw_val = raw_env.get("value")
    value_present = raw_val is not None
    fp, kv = compute_value_fingerprint(
        {"name": name, "value": "" if raw_val is None else str(raw_val)},
        key_config,
    )
    return EnvVarProjection(
        name=name,
        source_type=EnvSourceType.LITERAL_REDACTED,
        ref_name=None,
        ref_key=None,
        value_present=value_present,
        value_retrieved=False,
        optional=None,
        value_fingerprint=fp,
        value_fingerprint_key_version=kv,
        value_comparison_status=(
            ValueComparisonStatus.AVAILABLE
            if fp is not None
            else ValueComparisonStatus.UNAVAILABLE_NO_KEY
        ),
    )


def project_container(
    raw_container: Mapping[str, Any],
    *,
    key_config: FingerprintKeyConfig | None = None,
) -> ContainerSpecSummary:
    res = raw_container.get("resources") or {}
    reqs = res.get("requests") or {}
    lims = res.get("limits") or {}
    sec = raw_container.get("securityContext") or raw_container.get("security_context") or {}
    caps = sec.get("capabilities") or {}
    raw_envs = list(raw_container.get("env") or ())
    projected = sorted(
        (project_env_var(e, key_config=key_config) for e in raw_envs if isinstance(e, Mapping)),
        key=lambda e: e.name,
    )[:MAX_ENV_KEYS_PER_CONTAINER]

    env_meta_fp = sha256_hex(
        [
            {
                "name": e.name,
                "source_type": e.source_type.value,
                "ref_name": e.ref_name,
                "ref_key": e.ref_key,
                "value_present": e.value_present,
                "optional": e.optional,
            }
            for e in projected
        ]
    )

    # Combined env value fingerprint only when key configured and at least one literal HMAC exists.
    literal_fps = [(e.name, e.value_fingerprint) for e in projected if e.value_fingerprint is not None]
    if key_config is not None and literal_fps:
        env_val_fp, env_val_kv = compute_value_fingerprint(literal_fps, key_config)
    else:
        env_val_fp, env_val_kv = None, None

    return ContainerSpecSummary(
        name=str(raw_container.get("name") or ""),
        image=str(raw_container.get("image") or ""),
        image_digest=(
            str(raw_container.get("image_digest"))
            if raw_container.get("image_digest")
            else None
        ),
        cpu_request=str(reqs.get("cpu")) if reqs.get("cpu") is not None else None,
        memory_request=str(reqs.get("memory")) if reqs.get("memory") is not None else None,
        cpu_limit=str(lims.get("cpu")) if lims.get("cpu") is not None else None,
        memory_limit=str(lims.get("memory")) if lims.get("memory") is not None else None,
        allow_privilege_escalation=(
            bool(sec["allowPrivilegeEscalation"])
            if "allowPrivilegeEscalation" in sec and sec["allowPrivilegeEscalation"] is not None
            else (
                bool(sec["allow_privilege_escalation"])
                if "allow_privilege_escalation" in sec and sec["allow_privilege_escalation"] is not None
                else None
            )
        ),
        run_as_non_root=(
            bool(sec["runAsNonRoot"])
            if "runAsNonRoot" in sec and sec["runAsNonRoot"] is not None
            else None
        ),
        read_only_root_filesystem=(
            bool(sec["readOnlyRootFilesystem"])
            if "readOnlyRootFilesystem" in sec and sec["readOnlyRootFilesystem"] is not None
            else None
        ),
        capabilities_add=tuple(sorted(str(c) for c in (caps.get("add") or ()))),
        capabilities_drop=tuple(sorted(str(c) for c in (caps.get("drop") or ()))),
        env=tuple(projected),
        env_metadata_fingerprint=env_meta_fp,
        env_value_fingerprint=env_val_fp,
        value_fingerprint_key_version=env_val_kv,
    )


def _make_provenance(
    *,
    snapshot_id: str,
    cluster_id: str,
    data_source: DataSource,
    source_operation: str,
    resource_ref: str,
    item_index: int,
    collected_at: str,
    status: CollectionStatus,
    truncated: bool = False,
    error_code: ErrorCode = ErrorCode.NONE,
    error_summary: str | None = None,
) -> EvidenceProvenance:
    digest, ev_id = build_evidence_ids(
        snapshot_id=snapshot_id,
        cluster_id=cluster_id,
        source_operation=source_operation,
        resource_ref=resource_ref,
        item_index=item_index,
    )
    safe_code, safe_summary = sanitize_error(error_code, error_summary)
    return EvidenceProvenance(
        evidence_digest=digest,
        evidence_id=ev_id,
        snapshot_id=snapshot_id,
        cluster_id=cluster_id,
        data_source=data_source,
        source_operation=source_operation,
        collected_at=collected_at,
        collection_status=status,
        truncated=truncated,
        error_code=safe_code,
        error_summary=safe_summary,
    )


def build_snapshot_from_raw(
    *,
    cluster_id: str,
    data_source: DataSource,
    raw_workloads: Sequence[Mapping[str, Any]] | None = None,
    raw_config_maps: Sequence[Mapping[str, Any]] | None = None,
    raw_security_policies: Sequence[Mapping[str, Any]] | None = None,
    raw_events: Sequence[Mapping[str, Any]] | None = None,
    kubernetes_version: str | None = None,
    workloads_status: CollectionStatus = CollectionStatus.COMPLETE,
    config_maps_status: CollectionStatus = CollectionStatus.EMPTY,
    security_policies_status: CollectionStatus = CollectionStatus.EMPTY,
    events_status: CollectionStatus = CollectionStatus.EMPTY,
    section_errors: Mapping[str, tuple[str | ErrorCode | None, str | None]] | None = None,
    key_config: FingerprintKeyConfig | None = None,
    snapshot_id: str | None = None,
    collected_at: str | None = None,
    max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
) -> ClusterSnapshot:
    """Normalize raw MCP-like payloads into an immutable, Secret-scrubbed ClusterSnapshot."""
    snap_id = snapshot_id or str(uuid.uuid4())
    ts = collected_at or utc_now_iso()
    errs = section_errors or {}

    # 1. Workloads (required section)
    wl_raw = list(raw_workloads or ())
    wl_orig = len(wl_raw)
    wl_built: list[WorkloadObservation] = []
    for item in wl_raw:
        kind = str(item.get("kind") or "Deployment")
        assert_not_secret_input(kind=kind, source_operation=item.get("source_operation"))
        ns = str(item.get("namespace") or "default")
        name = str(item.get("name") or "")
        labels = item.get("labels") if isinstance(item.get("labels"), Mapping) else None
        ident = build_resource_identity(
            cluster_id=cluster_id,
            namespace=ns,
            kind=kind,
            name=name,
            local_uid=item.get("uid"),
            labels=labels,
        )
        raw_containers = list(item.get("containers") or ())
        raw_containers.sort(key=lambda c: str(c.get("name") or ""))
        wl_truncated = len(raw_containers) > MAX_CONTAINERS_PER_WORKLOAD
        containers = tuple(
            project_container(c, key_config=key_config)
            for c in raw_containers[:MAX_CONTAINERS_PER_WORKLOAD]
        )
        ref = build_resource_ref(cluster_id=cluster_id, namespace=ns, kind=kind, name=name)
        spec_fp = sha256_hex(
            {
                "workload_key": ident.workload_key,
                "desired_replicas": item.get("desired_replicas"),
                "containers": [
                    {
                        "name": c.name,
                        "image": c.image,
                        "image_digest": c.image_digest,
                        "cpu_request": c.cpu_request,
                        "memory_request": c.memory_request,
                        "cpu_limit": c.cpu_limit,
                        "memory_limit": c.memory_limit,
                        "allow_privilege_escalation": c.allow_privilege_escalation,
                        "env_metadata_fingerprint": c.env_metadata_fingerprint,
                        "env_value_fingerprint": c.env_value_fingerprint,
                    }
                    for c in containers
                ],
            }
        )
        wl_built.append(
            WorkloadObservation(
                provenance=_make_provenance(
                    snapshot_id=snap_id,
                    cluster_id=cluster_id,
                    data_source=data_source,
                    source_operation=str(item.get("source_operation") or "list_deployments"),
                    resource_ref=ref,
                    item_index=0,
                    collected_at=ts,
                    status=workloads_status,
                    truncated=wl_truncated,
                ),
                identity=ident,
                desired_replicas=item.get("desired_replicas"),
                ready_replicas=item.get("ready_replicas"),
                updated_replicas=item.get("updated_replicas"),
                available_replicas=item.get("available_replicas"),
                restart_count_total=item.get("restart_count_total"),
                rollout_status=str(item.get("rollout_status")) if item.get("rollout_status") else None,
                generation=item.get("generation"),
                observed_generation=item.get("observed_generation"),
                containers=containers,
                spec_fingerprint=spec_fp,
            )
        )
    wl_built.sort(key=lambda w: (w.identity.workload_key, w.identity.namespace, w.identity.kind, w.identity.name, w.identity.local_uid or ""))
    wl_trunc = wl_orig > MAX_WORKLOADS_PER_SNAPSHOT
    workloads = tuple(wl_built[:MAX_WORKLOADS_PER_SNAPSHOT])
    # Re-stamp deterministic item_index after sorting
    workloads = tuple(
        WorkloadObservation(
            provenance=_make_provenance(
                snapshot_id=snap_id,
                cluster_id=cluster_id,
                data_source=data_source,
                source_operation=w.provenance.source_operation,
                resource_ref=build_resource_ref(
                    cluster_id=cluster_id,
                    namespace=w.identity.namespace,
                    kind=w.identity.kind,
                    name=w.identity.name,
                ),
                item_index=idx,
                collected_at=ts,
                status=workloads_status,
                truncated=w.provenance.truncated,
            ),
            identity=w.identity,
            desired_replicas=w.desired_replicas,
            ready_replicas=w.ready_replicas,
            updated_replicas=w.updated_replicas,
            available_replicas=w.available_replicas,
            restart_count_total=w.restart_count_total,
            rollout_status=w.rollout_status,
            generation=w.generation,
            observed_generation=w.observed_generation,
            containers=w.containers,
            spec_fingerprint=w.spec_fingerprint,
        )
        for idx, w in enumerate(workloads)
    )

    # 2. ConfigMaps (optional section; never stores raw data/binaryData)
    cm_raw = list(raw_config_maps or ())
    cm_orig = len(cm_raw)
    cm_raw.sort(key=lambda c: (str(c.get("namespace") or "default"), str(c.get("name") or "")))
    cm_trunc = cm_orig > MAX_CONFIGMAPS_PER_SNAPSHOT
    cm_built: list[ConfigMapSummary] = []
    for idx, item in enumerate(cm_raw[:MAX_CONFIGMAPS_PER_SNAPSHOT]):
        assert_not_secret_input(kind=item.get("kind") or "ConfigMap", source_operation=item.get("source_operation"))
        ns = str(item.get("namespace") or "default")
        name = str(item.get("name") or "")
        labels = item.get("labels") if isinstance(item.get("labels"), Mapping) else None
        ident = build_resource_identity(
            cluster_id=cluster_id,
            namespace=ns,
            kind="ConfigMap",
            name=name,
            local_uid=item.get("uid"),
            labels=labels,
        )
        data_map = item.get("data") if isinstance(item.get("data"), Mapping) else None
        raw_keys = sorted(str(k) for k in (data_map.keys() if data_map is not None else item.get("key_names") or ()))
        key_count = len(raw_keys)
        keys_truncated = key_count > MAX_CONFIGMAP_KEYS
        kept_keys = tuple(raw_keys[:MAX_CONFIGMAP_KEYS])
        immutable = bool(item["immutable"]) if "immutable" in item and item["immutable"] is not None else None
        meta_fp = sha256_hex(
            {"workload_key": ident.workload_key, "key_names": list(raw_keys), "immutable": immutable}
        )
        if data_map is not None and key_config is not None:
            val_fp, val_kv = compute_value_fingerprint(
                {str(k): str(v) for k, v in sorted(data_map.items(), key=lambda kv: str(kv[0]))},
                key_config,
            )
            val_status = ValueComparisonStatus.AVAILABLE
        else:
            val_fp, val_kv = None, None
            val_status = ValueComparisonStatus.UNAVAILABLE_NO_KEY
        ref = build_resource_ref(cluster_id=cluster_id, namespace=ns, kind="ConfigMap", name=name)
        cm_built.append(
            ConfigMapSummary(
                provenance=_make_provenance(
                    snapshot_id=snap_id,
                    cluster_id=cluster_id,
                    data_source=data_source,
                    source_operation=str(item.get("source_operation") or "list_configmaps"),
                    resource_ref=ref,
                    item_index=idx,
                    collected_at=ts,
                    status=config_maps_status,
                    truncated=keys_truncated,
                ),
                identity=ident,
                key_names=kept_keys,
                key_count=key_count,
                immutable=immutable,
                metadata_fingerprint=meta_fp,
                value_fingerprint=val_fp,
                value_fingerprint_key_version=val_kv,
                value_comparison_status=val_status,
            )
        )
    config_maps = tuple(cm_built)

    # 3. Security policies (optional section)
    sec_raw = list(raw_security_policies or ())
    sec_orig = len(sec_raw)
    sec_raw.sort(key=lambda s: (str(s.get("namespace") or "default"), str(s.get("policy_kind") or ""), str(s.get("name") or "")))
    sec_built: list[SecurityPolicySummary] = []
    for idx, item in enumerate(sec_raw):
        assert_not_secret_input(kind=item.get("policy_kind"), source_operation=item.get("source_operation"))
        ns = str(item.get("namespace") or "default")
        name = str(item.get("name") or "")
        pkind = str(item.get("policy_kind") or "NetworkPolicy")
        ident = build_resource_identity(
            cluster_id=cluster_id,
            namespace=ns,
            kind=pkind,
            name=name,
            local_uid=item.get("uid"),
            labels=item.get("labels") if isinstance(item.get("labels"), Mapping) else None,
        )
        raw_flags = item.get("metadata_flags") if isinstance(item.get("metadata_flags"), Mapping) else {}
        flags = tuple(sorted((str(k), str(v)) for k, v in raw_flags.items()))
        summary_fp = sha256_hex(
            {
                "policy_kind": pkind,
                "service_account_name": item.get("service_account_name"),
                "has_network_policy": item.get("has_network_policy"),
                "metadata_flags": list(flags),
            }
        )
        ref = build_resource_ref(cluster_id=cluster_id, namespace=ns, kind=pkind, name=name)
        sec_built.append(
            SecurityPolicySummary(
                provenance=_make_provenance(
                    snapshot_id=snap_id,
                    cluster_id=cluster_id,
                    data_source=data_source,
                    source_operation=str(item.get("source_operation") or "list_security_policies"),
                    resource_ref=ref,
                    item_index=idx,
                    collected_at=ts,
                    status=security_policies_status,
                ),
                identity=ident,
                policy_kind=pkind,
                service_account_name=(
                    str(item.get("service_account_name"))
                    if item.get("service_account_name") is not None
                    else None
                ),
                has_network_policy=(
                    bool(item["has_network_policy"])
                    if "has_network_policy" in item and item["has_network_policy"] is not None
                    else None
                ),
                summary_fingerprint=summary_fp,
                metadata_flags=flags,
            )
        )
    security_policies = tuple(sec_built)

    # 4. Events (optional section; sanitized_message remains untrusted)
    ev_raw = list(raw_events or ())
    ev_orig = len(ev_raw)
    ev_raw.sort(
        key=lambda e: (
            str(e.get("last_seen_at") or ""),
            int(e.get("count") or 0),
        ),
        reverse=True,
    )
    ev_raw = sorted(
        ev_raw,
        key=lambda e: (
            str(e.get("namespace") or "default"),
            str(e.get("reason") or ""),
            str(e.get("involved_name") or ""),
        ),
    )
    ev_raw.sort(
        key=lambda e: (
            str(e.get("last_seen_at") or ""),
            int(e.get("count") or 0),
        ),
        reverse=True,
    )
    ev_trunc = ev_orig > MAX_EVENTS_PER_SNAPSHOT
    ev_built: list[EventSummaryObservation] = []
    for idx, item in enumerate(ev_raw[:MAX_EVENTS_PER_SNAPSHOT]):
        ns = str(item.get("namespace") or "default")
        inv_kind = str(item.get("involved_kind") or "Pod")
        inv_name = str(item.get("involved_name") or "")
        ref = build_resource_ref(cluster_id=cluster_id, namespace=ns, kind=inv_kind, name=inv_name)
        ev_built.append(
            EventSummaryObservation(
                provenance=_make_provenance(
                    snapshot_id=snap_id,
                    cluster_id=cluster_id,
                    data_source=data_source,
                    source_operation=str(item.get("source_operation") or "list_events"),
                    resource_ref=ref,
                    item_index=idx,
                    collected_at=ts,
                    status=events_status,
                ),
                namespace=ns,
                reason=str(item.get("reason") or ""),
                event_type=str(item.get("event_type") or "Normal"),
                involved_kind=inv_kind,
                involved_name=inv_name,
                count=int(item.get("count") or 1),
                last_seen_at=str(item.get("last_seen_at")) if item.get("last_seen_at") else None,
                sanitized_message=redact_sensitive_text(
                    str(item.get("message") or ""),
                    max_chars=MAX_EVENT_MESSAGE_CHARS,
                ),
            )
        )
    events = tuple(ev_built)

    # Build deterministic section manifests
    def _manifest(
        section: str,
        required: bool,
        op: str,
        status: CollectionStatus,
        orig: int,
        retained: int,
        truncated: bool,
        order: str,
    ) -> CollectionSectionManifest:
        ec, es = sanitize_error(*(errs.get(section, (None, None))))
        return CollectionSectionManifest(
            section=section,
            required=required,
            operation=op,
            status=status,
            original_item_count=orig,
            retained_item_count=retained,
            truncated=truncated,
            truncation_order=order,
            latency_ms=0,
            error_code=ec,
            error_summary=es,
            collected_at=ts,
        )

    manifest = (
        _manifest(
            "workloads",
            True,
            "list_deployments",
            workloads_status,
            wl_orig,
            len(workloads),
            wl_trunc,
            "(workload_key, namespace, kind, name, local_uid) ASC",
        ),
        _manifest(
            "config_maps",
            False,
            "list_configmaps",
            config_maps_status,
            cm_orig,
            len(config_maps),
            cm_trunc,
            "(namespace, name) ASC",
        ),
        _manifest(
            "security_policies",
            False,
            "list_security_policies",
            security_policies_status,
            sec_orig,
            len(security_policies),
            False,
            "(namespace, policy_kind, name) ASC",
        ),
        _manifest(
            "events",
            False,
            "list_events",
            events_status,
            ev_orig,
            len(events),
            ev_trunc,
            "(last_seen_at DESC, count DESC, namespace, reason, involved_name)",
        ),
    )

    overall_status = derive_overall_status(manifest)
    content_hash, state_fingerprint = compute_snapshot_hashes(
        schema_version=SCHEMA_VERSION,
        cluster_id=cluster_id,
        data_source=data_source.value,
        kubernetes_version=kubernetes_version,
        overall_status=overall_status.value,
        manifest=manifest,
        workloads=workloads,
        config_maps=config_maps,
        security_policies=security_policies,
        events=events,
    )

    draft = ClusterSnapshot(
        snapshot_id=snap_id,
        schema_version=SCHEMA_VERSION,
        cluster_id=str(cluster_id),
        data_source=data_source,
        collected_at=ts,
        max_age_seconds=int(max_age_seconds),
        kubernetes_version=kubernetes_version,
        overall_status=overall_status,
        manifest=manifest,
        workloads=workloads,
        config_maps=config_maps,
        security_policies=security_policies,
        events=events,
        content_hash=content_hash,
        state_fingerprint=state_fingerprint,
        payload_bytes=0,
    )
    payload_bytes = len(canonical_json_bytes(draft))
    if payload_bytes > MAX_SNAPSHOT_BYTES:
        raise PayloadLimitExceededError(
            f"Snapshot size {payload_bytes} bytes exceeds MAX_SNAPSHOT_BYTES={MAX_SNAPSHOT_BYTES}."
        )
    return ClusterSnapshot(
        snapshot_id=draft.snapshot_id,
        schema_version=draft.schema_version,
        cluster_id=draft.cluster_id,
        data_source=draft.data_source,
        collected_at=draft.collected_at,
        max_age_seconds=draft.max_age_seconds,
        kubernetes_version=draft.kubernetes_version,
        overall_status=draft.overall_status,
        manifest=draft.manifest,
        workloads=draft.workloads,
        config_maps=draft.config_maps,
        security_policies=draft.security_policies,
        events=draft.events,
        content_hash=draft.content_hash,
        state_fingerprint=draft.state_fingerprint,
        payload_bytes=payload_bytes,
    )
