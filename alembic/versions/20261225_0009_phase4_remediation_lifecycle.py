"""Add Phase 4 remediation lifecycle columns and approval binding metadata.

Manual DBA-run migration (PostgreSQL startup never runs migrations automatically).
Purely additive nullable columns; preserves all existing rows and deletion flows.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "20261225_0009"
down_revision: str | None = "20261225_0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _is_offline_sql() -> bool:
    return bool(getattr(op.get_context(), "as_sql", False))


def upgrade() -> None:
    json_type = sa.JSON().with_variant(
        postgresql.JSONB(astext_type=sa.Text()), "postgresql"
    )

    op.add_column(
        "remediation_proposals",
        sa.Column("action_params", json_type, nullable=True),
    )
    op.add_column(
        "remediation_proposals",
        sa.Column("approval_binding_hash", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "remediation_proposals",
        sa.Column("risk_level", sa.String(length=20), nullable=True),
    )
    op.add_column(
        "remediation_proposals",
        sa.Column("pre_state", json_type, nullable=True),
    )
    op.add_column(
        "remediation_proposals",
        sa.Column("verification_status", sa.String(length=30), nullable=True),
    )
    op.add_column(
        "remediation_proposals",
        sa.Column("verification_evidence", json_type, nullable=True),
    )
    op.add_column(
        "remediation_proposals",
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "remediation_proposals",
        sa.Column("parent_proposal_id", sa.Integer(), nullable=True),
    )
    op.create_index(
        "ix_remediation_proposals_parent_proposal_id",
        "remediation_proposals",
        ["parent_proposal_id"],
    )
    with op.batch_alter_table("remediation_proposals") as batch_op:
        batch_op.create_foreign_key(
            "fk_remediation_proposals_parent_proposal_id",
            "remediation_proposals",
            ["parent_proposal_id"],
            ["id"],
            ondelete="SET NULL",
        )

    if _is_offline_sql() or "approval_decisions" in set(
        sa.inspect(op.get_bind()).get_table_names()
    ):
        op.add_column(
            "approval_decisions",
            sa.Column("approval_stage", sa.Integer(), nullable=True),
        )
        op.add_column(
            "approval_decisions",
            sa.Column("binding_hash", sa.String(length=64), nullable=True),
        )


def downgrade() -> None:
    if _is_offline_sql():
        op.drop_column("approval_decisions", "binding_hash")
        op.drop_column("approval_decisions", "approval_stage")
    elif "approval_decisions" in set(sa.inspect(op.get_bind()).get_table_names()):
        ad_cols = {
            c["name"] for c in sa.inspect(op.get_bind()).get_columns("approval_decisions")
        }
        if "binding_hash" in ad_cols:
            op.drop_column("approval_decisions", "binding_hash")
        if "approval_stage" in ad_cols:
            op.drop_column("approval_decisions", "approval_stage")

    with op.batch_alter_table("remediation_proposals") as batch_op:
        batch_op.drop_constraint(
            "fk_remediation_proposals_parent_proposal_id",
            type_="foreignkey",
        )
    op.drop_index(
        "ix_remediation_proposals_parent_proposal_id",
        table_name="remediation_proposals",
    )
    op.drop_column("remediation_proposals", "parent_proposal_id")
    op.drop_column("remediation_proposals", "expires_at")
    op.drop_column("remediation_proposals", "verification_evidence")
    op.drop_column("remediation_proposals", "verification_status")
    op.drop_column("remediation_proposals", "pre_state")
    op.drop_column("remediation_proposals", "risk_level")
    op.drop_column("remediation_proposals", "approval_binding_hash")
    op.drop_column("remediation_proposals", "action_params")
