"""Add additive AI Evolution persistence tables (Phase A/B/C).

Revision ID: 20261222_0004
Revises: 20261221_0003
Create Date: 2026-12-22

Strictly additive migration:
- Creates `specialist_runs`, `specialist_findings`, `predictive_risk_records`,
  and `prediction_evaluations`.
- Uses `Uuid(as_uuid=True)` foreign keys referencing `clusters.id` to enforce
  cluster referential integrity.
- Enforces DB-level same-cluster integrity between `prediction_evaluations` and
  `predictive_risk_records` via `uq_predictive_risk_records_pred_cluster` and
  composite FK `fk_prediction_evaluations_pred_same_cluster` (`ON DELETE CASCADE`).
- Adds uniqueness constraints to prevent duplicate specialist-run records and
  duplicate prediction evaluations.
- Does NOT modify or drop any existing Batch 1-5 or AUTH-03-A1 tables.
- NOTE (Unresolved retention policy): All four tables retain `ON DELETE CASCADE`
  on `cluster_id` FKs pending a future architectural retention-policy decision.
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "20261222_0004"
down_revision: Union[str, Sequence[str], None] = "20261221_0003"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "specialist_runs",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("correlation_id", sa.String(length=64), nullable=False),
        sa.Column(
            "cluster_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("clusters.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("namespace", sa.String(length=128), nullable=False),
        sa.Column("workload", sa.String(length=256), nullable=False),
        sa.Column("specialist_id", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("duration_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("llm_calls_used", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("evidence_items_collected", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.UniqueConstraint(
            "cluster_id",
            "correlation_id",
            "specialist_id",
            name="uq_specialist_runs_cluster_corr_spec",
        ),
        sa.CheckConstraint(
            "status IN ('succeeded','partial','failed','timed_out','cancelled','skipped')",
            name="ck_specialist_runs_status",
        ),
        sa.CheckConstraint("attempts >= 0", name="ck_specialist_runs_attempts_nonneg"),
        sa.CheckConstraint("duration_ms >= 0", name="ck_specialist_runs_duration_nonneg"),
        sa.CheckConstraint("llm_calls_used >= 0", name="ck_specialist_runs_llm_nonneg"),
    )
    op.create_index(
        "ix_specialist_runs_cluster_corr",
        "specialist_runs",
        ["cluster_id", "correlation_id"],
    )
    op.create_index(
        "ix_specialist_runs_created_at",
        "specialist_runs",
        ["created_at"],
    )

    op.create_table(
        "specialist_findings",
        sa.Column("finding_id", sa.String(length=64), primary_key=True),
        sa.Column("correlation_id", sa.String(length=64), nullable=False),
        sa.Column(
            "cluster_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("clusters.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("namespace", sa.String(length=128), nullable=False),
        sa.Column("resource_identity", sa.String(length=384), nullable=False),
        sa.Column("specialist_id", sa.String(length=64), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("evidence_kind", sa.String(length=32), nullable=False),
        sa.Column("supporting_evidence_refs", sa.JSON(), nullable=False),
        sa.Column("evidence_source", sa.String(length=128), nullable=False),
        sa.Column("observation_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence_freshness", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("limitations", sa.Text(), nullable=True),
        sa.Column("recommended_next_step", sa.Text(), nullable=True),
        sa.Column("claim_key", sa.String(length=128), nullable=True),
        sa.Column("claim_polarity", sa.String(length=16), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.CheckConstraint(
            "evidence_kind IN ('observed_fact','derived_finding','llm_interpretation','hypothesis')",
            name="ck_specialist_findings_evidence_kind",
        ),
        sa.CheckConstraint(
            "confidence >= 0.0 AND confidence <= 1.0",
            name="ck_specialist_findings_confidence_range",
        ),
        sa.CheckConstraint(
            "claim_polarity IS NULL OR claim_polarity IN ('','healthy','degraded')",
            name="ck_specialist_findings_claim_polarity",
        ),
    )
    op.create_index(
        "ix_specialist_findings_cluster_corr",
        "specialist_findings",
        ["cluster_id", "correlation_id"],
    )
    op.create_index(
        "ix_specialist_findings_cluster_resource",
        "specialist_findings",
        ["cluster_id", "resource_identity"],
    )

    op.create_table(
        "predictive_risk_records",
        sa.Column("prediction_id", sa.String(length=64), primary_key=True),
        sa.Column(
            "cluster_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("clusters.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("resource_identity", sa.String(length=384), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("signal_type", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("observation_window_seconds", sa.Integer(), nullable=False),
        sa.Column("prediction_horizon_seconds", sa.Integer(), nullable=False),
        sa.Column("predicted_condition", sa.Text(), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("supporting_measurements", sa.JSON(), nullable=False),
        sa.Column("baseline_info", sa.JSON(), nullable=False),
        sa.Column("data_freshness", sa.String(length=32), nullable=False),
        sa.Column("algorithm_version", sa.String(length=32), nullable=False),
        sa.Column("lifecycle", sa.String(length=16), nullable=False, server_default="new"),
        sa.Column("limitations", sa.Text(), nullable=True),
        sa.Column("recommended_preventive_action", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('ok','insufficient_data','stale_data')",
            name="ck_predictive_risk_status",
        ),
        sa.CheckConstraint(
            "risk_level IN ('none','low','medium','high','critical')",
            name="ck_predictive_risk_level",
        ),
        sa.CheckConstraint(
            "lifecycle IN ('new','active','escalated','reduced','expired','dismissed','correlated')",
            name="ck_predictive_risk_lifecycle",
        ),
        sa.CheckConstraint(
            "risk_score >= 0.0 AND risk_score <= 100.0",
            name="ck_predictive_risk_score_range",
        ),
        sa.UniqueConstraint(
            "prediction_id",
            "cluster_id",
            name="uq_predictive_risk_records_pred_cluster",
        ),
        sa.CheckConstraint(
            "confidence >= 0.0 AND confidence <= 1.0",
            name="ck_predictive_confidence_range",
        ),
    )
    op.create_index(
        "ix_predictive_risk_cluster_lifecycle",
        "predictive_risk_records",
        ["cluster_id", "lifecycle"],
    )
    op.create_index(
        "ix_predictive_risk_cluster_resource",
        "predictive_risk_records",
        ["cluster_id", "resource_identity"],
    )

    op.create_table(
        "prediction_evaluations",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column(
            "prediction_id",
            sa.String(length=64),
            nullable=False,
        ),
        sa.Column(
            "cluster_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("clusters.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("outcome_occurred", sa.Boolean(), nullable=False),
        sa.Column("evaluation_status", sa.String(length=32), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column(
            "evaluated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        # Enforce same-cluster integrity: evaluation must reference (prediction_id, cluster_id)
        # belonging to the same predictive_risk_records row, cascading on prediction delete.
        sa.ForeignKeyConstraint(
            ["prediction_id", "cluster_id"],
            ["predictive_risk_records.prediction_id", "predictive_risk_records.cluster_id"],
            name="fk_prediction_evaluations_pred_same_cluster",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint(
            "prediction_id",
            "evaluated_at",
            name="uq_prediction_evaluations_pred_time",
        ),
        sa.CheckConstraint(
            "evaluation_status IN ('true_positive','false_positive','true_negative','false_negative','inconclusive')",
            name="ck_prediction_evaluations_status",
        ),
    )
    op.create_index(
        "ix_prediction_evaluations_cluster_pred",
        "prediction_evaluations",
        ["cluster_id", "prediction_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_prediction_evaluations_cluster_pred", table_name="prediction_evaluations")
    op.drop_table("prediction_evaluations")

    op.drop_index("ix_predictive_risk_cluster_resource", table_name="predictive_risk_records")
    op.drop_index("ix_predictive_risk_cluster_lifecycle", table_name="predictive_risk_records")
    op.drop_table("predictive_risk_records")

    op.drop_index("ix_specialist_findings_cluster_resource", table_name="specialist_findings")
    op.drop_index("ix_specialist_findings_cluster_corr", table_name="specialist_findings")
    op.drop_table("specialist_findings")

    op.drop_index("ix_specialist_runs_created_at", table_name="specialist_runs")
    op.drop_index("ix_specialist_runs_cluster_corr", table_name="specialist_runs")
    op.drop_table("specialist_runs")
