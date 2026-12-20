"""Add Batch 5 incident memory, resolution verification, and knowledge tables

Revision ID: 20261219_0002
Revises: 20261216_0001
Create Date: 2026-12-19 00:02:00.000000+00:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "20261219_0002"
down_revision: Union[str, Sequence[str], None] = "20261216_0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "incidents",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("cluster_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("owner_user_id", sa.Integer(), nullable=False),
        sa.Column("namespace", sa.String(length=63), nullable=True),
        sa.Column("resource_kind", sa.String(length=63), nullable=True),
        sa.Column("resource_name", sa.String(length=253), nullable=True),
        sa.Column("workload_name", sa.String(length=253), nullable=True),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("summary_redacted", sa.Text(), nullable=False, server_default=""),
        sa.Column("fingerprint_version", sa.String(length=20), nullable=False, server_default="fp_v1"),
        sa.Column("dedup_fingerprint", sa.String(length=128), nullable=False),
        sa.Column("symptom_codes", sa.JSON(), nullable=False),
        sa.Column("lifecycle_status", sa.String(length=30), nullable=False, server_default="open"),
        sa.Column("rca_provenance", sa.String(length=30), nullable=False, server_default="llm_classified"),
        sa.Column("verification_status", sa.String(length=30), nullable=False, server_default="pending"),
        sa.Column("clean_run_streak", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("recurrence_of_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("kubernetes_version", sa.String(length=50), nullable=True),
        sa.Column("operator_confirmed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("operator_confirmed_by", sa.Integer(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("retracted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("retracted_by", sa.Integer(), nullable=True),
        sa.Column("retraction_reason", sa.String(length=500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reopened_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["cluster_id"], ["clusters.id"], name="fk_incidents_cluster_id"),
        sa.ForeignKeyConstraint(["owner_user_id"], ["users.id"], name="fk_incidents_owner_user_id"),
        sa.ForeignKeyConstraint(["operator_confirmed_by"], ["users.id"], name="fk_incidents_confirmed_by"),
        sa.ForeignKeyConstraint(["retracted_by"], ["users.id"], name="fk_incidents_retracted_by"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "cluster_id", name="uq_incidents_id_cluster"),
        sa.ForeignKeyConstraint(
            ["recurrence_of_id", "cluster_id"],
            ["incidents.id", "incidents.cluster_id"],
            name="fk_incidents_recurrence_same_cluster",
            ondelete="SET NULL",
        ),
        sa.CheckConstraint(
            "lifecycle_status IN ('open', 'investigating', 'mitigating', 'resolved', 'closed', 'reopened')",
            name="ck_incidents_lifecycle_status",
        ),
        sa.CheckConstraint(
            "rca_provenance IN ('llm_classified', 'reference_validated', 'operator_confirmed', 'semantically_verified')",
            name="ck_incidents_rca_provenance",
        ),
        sa.CheckConstraint(
            "verification_status IN ('pending', 'recovered', 'partially_recovered', 'unresolved', 'inconclusive')",
            name="ck_incidents_verification_status",
        ),
        sa.CheckConstraint("clean_run_streak >= 0", name="ck_incidents_clean_run_streak_nonneg"),
    )
    op.create_index(
        "uq_incidents_active_fingerprint",
        "incidents",
        ["cluster_id", "dedup_fingerprint"],
        unique=True,
        postgresql_where=sa.text("is_active IS TRUE"),
        sqlite_where=sa.text("is_active = 1"),
    )
    op.create_index(
        "ix_incidents_cluster_lookup",
        "incidents",
        ["cluster_id", "namespace", "lifecycle_status", "created_at"],
    )
    op.create_index(
        "ix_incidents_cluster_resource",
        "incidents",
        ["cluster_id", "resource_kind", "workload_name"],
    )

    op.create_table(
        "incident_investigations",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("incident_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("cluster_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("investigation_history_id", sa.Integer(), nullable=True),
        sa.Column("ephemeral_investigation_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("intent_json", sa.JSON(), nullable=True),
        sa.Column("plan_json", sa.JSON(), nullable=True),
        sa.Column("timeline_json", sa.JSON(), nullable=True),
        sa.Column("evidence_explorer_json", sa.JSON(), nullable=True),
        sa.Column("explainable_rca_json", sa.JSON(), nullable=True),
        sa.Column("trace_json", sa.JSON(), nullable=True),
        sa.Column("evidence_refs_json", sa.JSON(), nullable=False),
        sa.Column("symptom_codes", sa.JSON(), nullable=False),
        sa.Column("snapshot_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("snapshot_available", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["cluster_id"], ["clusters.id"], name="fk_inc_inv_cluster_id"),
        sa.ForeignKeyConstraint(
            ["incident_id", "cluster_id"],
            ["incidents.id", "incidents.cluster_id"],
            name="fk_inc_inv_incident_same_cluster",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_history_id"],
            ["investigation_history.id"],
            name="fk_inc_inv_history_id",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "uq_inc_inv_history",
        "incident_investigations",
        ["incident_id", "investigation_history_id"],
        unique=True,
        postgresql_where=sa.text("investigation_history_id IS NOT NULL"),
        sqlite_where=sa.text("investigation_history_id IS NOT NULL"),
    )
    op.create_index(
        "uq_inc_inv_ephemeral",
        "incident_investigations",
        ["incident_id", "ephemeral_investigation_id"],
        unique=True,
        postgresql_where=sa.text("ephemeral_investigation_id IS NOT NULL"),
        sqlite_where=sa.text("ephemeral_investigation_id IS NOT NULL"),
    )
    op.create_index(
        "ix_inc_inv_cluster_incident",
        "incident_investigations",
        ["cluster_id", "incident_id", "created_at"],
    )

    op.create_table(
        "incident_remediations",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("incident_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("proposal_id", sa.Integer(), nullable=False),
        sa.Column("cluster_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("linked_by", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["cluster_id"], ["clusters.id"], name="fk_inc_rem_cluster_id"),
        sa.ForeignKeyConstraint(
            ["incident_id", "cluster_id"],
            ["incidents.id", "incidents.cluster_id"],
            name="fk_inc_rem_incident_same_cluster",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["proposal_id"],
            ["remediation_proposals.id"],
            name="fk_inc_rem_proposal_id",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["linked_by"], ["users.id"], name="fk_inc_rem_linked_by"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident_id", "proposal_id", name="uq_inc_rem_incident_proposal"),
    )
    op.create_index(
        "ix_inc_rem_cluster_proposal",
        "incident_remediations",
        ["cluster_id", "proposal_id"],
    )

    op.create_table(
        "resolution_verifications",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("incident_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("proposal_id", sa.Integer(), nullable=True),
        sa.Column("cluster_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("triggered_by", sa.Integer(), nullable=False),
        sa.Column("run_sequence", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("run_status", sa.String(length=30), nullable=False),
        sa.Column("aggregate_status_after", sa.String(length=30), nullable=False),
        sa.Column("clean_run_streak_after", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("eligible_for_streak", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("too_soon", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("checks_json", sa.JSON(), nullable=False),
        sa.Column("evidence_refs_json", sa.JSON(), nullable=False),
        sa.Column("failure_reasons_json", sa.JSON(), nullable=False),
        sa.Column("policy_version", sa.String(length=20), nullable=False, server_default="rv_v1"),
        sa.Column("window_seconds", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["cluster_id"], ["clusters.id"], name="fk_res_ver_cluster_id"),
        sa.ForeignKeyConstraint(
            ["incident_id", "cluster_id"],
            ["incidents.id", "incidents.cluster_id"],
            name="fk_res_ver_incident_same_cluster",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["proposal_id"],
            ["remediation_proposals.id"],
            name="fk_res_ver_proposal_id",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["triggered_by"], ["users.id"], name="fk_res_ver_triggered_by"),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint(
            "run_status IN ('pending', 'recovered', 'partially_recovered', 'unresolved', 'inconclusive')",
            name="ck_res_ver_run_status",
        ),
        sa.CheckConstraint(
            "aggregate_status_after IN ('pending', 'recovered', 'partially_recovered', 'unresolved', 'inconclusive')",
            name="ck_res_ver_agg_status",
        ),
        sa.CheckConstraint("clean_run_streak_after >= 0", name="ck_res_ver_streak_nonneg"),
        sa.CheckConstraint("window_seconds >= 0", name="ck_res_ver_window_nonneg"),
    )
    op.create_index(
        "uq_res_ver_idempotency",
        "resolution_verifications",
        ["incident_id", "idempotency_key"],
        unique=True,
        postgresql_where=sa.text("idempotency_key IS NOT NULL"),
        sqlite_where=sa.text("idempotency_key IS NOT NULL"),
    )
    op.create_index(
        "ix_res_ver_cluster_incident_time",
        "resolution_verifications",
        ["cluster_id", "incident_id", "completed_at"],
    )

    op.create_table(
        "incident_links",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("source_incident_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("target_incident_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("cluster_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("link_type", sa.String(length=30), nullable=False),
        sa.Column("similarity_score", sa.Float(), nullable=True),
        sa.Column("match_reasons", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["cluster_id"], ["clusters.id"], name="fk_inc_links_cluster_id"),
        sa.ForeignKeyConstraint(
            ["source_incident_id", "cluster_id"],
            ["incidents.id", "incidents.cluster_id"],
            name="fk_inc_links_source_same_cluster",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["target_incident_id", "cluster_id"],
            ["incidents.id", "incidents.cluster_id"],
            name="fk_inc_links_target_same_cluster",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], name="fk_inc_links_created_by"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "source_incident_id",
            "target_incident_id",
            "link_type",
            name="uq_inc_links_src_tgt_type",
        ),
        sa.CheckConstraint("source_incident_id <> target_incident_id", name="ck_inc_links_not_self"),
        sa.CheckConstraint(
            "link_type IN ('recurrence_of', 'related_symptom', 'shared_workload', 'duplicate_of')",
            name="ck_inc_links_type",
        ),
        sa.CheckConstraint(
            "similarity_score IS NULL OR (similarity_score >= 0.0 AND similarity_score <= 1.0)",
            name="ck_inc_links_similarity_bounds",
        ),
    )
    op.create_index(
        "ix_inc_links_cluster_source",
        "incident_links",
        ["cluster_id", "source_incident_id", "link_type"],
    )

    op.create_table(
        "incident_knowledge_records",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("cluster_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("incident_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("source_investigation_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("remediation_proposal_id", sa.Integer(), nullable=True),
        sa.Column("verification_ids_json", sa.JSON(), nullable=False),
        sa.Column("knowledge_tier", sa.String(length=30), nullable=False),
        sa.Column("knowledge_status", sa.String(length=30), nullable=False),
        sa.Column("rca_provenance", sa.String(length=30), nullable=True),
        sa.Column("outcome_classification", sa.String(length=50), nullable=False),
        sa.Column("fingerprint_version", sa.String(length=20), nullable=False, server_default="fp_v1"),
        sa.Column("fingerprint", sa.String(length=128), nullable=False),
        sa.Column("policy_version", sa.String(length=20), nullable=False, server_default="kp_v1"),
        sa.Column("kubernetes_version", sa.String(length=50), nullable=True),
        sa.Column("summary_redacted", sa.Text(), nullable=False),
        sa.Column("evidence_refs_json", sa.JSON(), nullable=False),
        sa.Column("warning_notes", sa.JSON(), nullable=False),
        sa.Column("positive_recommendation_allowed", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("promoted_by", sa.Integer(), nullable=True),
        sa.Column("superseded_by_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("retracted_by", sa.Integer(), nullable=True),
        sa.Column("retraction_reason", sa.String(length=500), nullable=True),
        sa.Column("metadata_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("promoted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("stale_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("retracted_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["cluster_id"], ["clusters.id"], name="fk_inc_kn_cluster_id"),
        sa.ForeignKeyConstraint(
            ["incident_id", "cluster_id"],
            ["incidents.id", "incidents.cluster_id"],
            name="fk_inc_kn_incident_same_cluster",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["remediation_proposal_id"],
            ["remediation_proposals.id"],
            name="fk_inc_kn_proposal_id",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(["promoted_by"], ["users.id"], name="fk_inc_kn_promoted_by"),
        sa.ForeignKeyConstraint(["retracted_by"], ["users.id"], name="fk_inc_kn_retracted_by"),
        sa.ForeignKeyConstraint(
            ["superseded_by_id"],
            ["incident_knowledge_records.id"],
            name="fk_inc_kn_superseded_by",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint(
            "knowledge_tier IN ('historical_only', 'provisional', 'evidence_supported', 'verified_outcome')",
            name="ck_inc_kn_tier",
        ),
        sa.CheckConstraint(
            "knowledge_status IN ('not_eligible', 'eligible', 'promoted', 'stale', 'superseded', 'retracted')",
            name="ck_inc_kn_status",
        ),
    )
    op.create_index(
        "uq_inc_kn_active_promoted",
        "incident_knowledge_records",
        ["cluster_id", "incident_id", "policy_version"],
        unique=True,
        postgresql_where=sa.text("knowledge_status = 'promoted'"),
        sqlite_where=sa.text("knowledge_status = 'promoted'"),
    )
    op.create_index(
        "ix_inc_kn_cluster_fingerprint",
        "incident_knowledge_records",
        ["cluster_id", "fingerprint", "knowledge_status", "knowledge_tier"],
    )


def downgrade() -> None:
    op.drop_index("ix_inc_kn_cluster_fingerprint", table_name="incident_knowledge_records")
    op.drop_index("uq_inc_kn_active_promoted", table_name="incident_knowledge_records")
    op.drop_table("incident_knowledge_records")

    op.drop_index("ix_inc_links_cluster_source", table_name="incident_links")
    op.drop_table("incident_links")

    op.drop_index("ix_res_ver_cluster_incident_time", table_name="resolution_verifications")
    op.drop_index("uq_res_ver_idempotency", table_name="resolution_verifications")
    op.drop_table("resolution_verifications")

    op.drop_index("ix_inc_rem_cluster_proposal", table_name="incident_remediations")
    op.drop_table("incident_remediations")

    op.drop_index("ix_inc_inv_cluster_incident", table_name="incident_investigations")
    op.drop_index("uq_inc_inv_ephemeral", table_name="incident_investigations")
    op.drop_index("uq_inc_inv_history", table_name="incident_investigations")
    op.drop_table("incident_investigations")

    op.drop_index("ix_incidents_cluster_resource", table_name="incidents")
    op.drop_index("ix_incidents_cluster_lookup", table_name="incidents")
    op.drop_index("uq_incidents_active_fingerprint", table_name="incidents")
    op.drop_table("incidents")
