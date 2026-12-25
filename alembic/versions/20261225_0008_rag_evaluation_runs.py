"""Create rag_evaluation_runs table for persisted RAG evaluation history.

Manual DBA-run migration (PostgreSQL startup never runs migrations automatically).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "20261225_0008"
down_revision: str | None = "20261224_0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    json_type = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")
    op.create_table(
        "rag_evaluation_runs",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("ran_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "ran_by_user_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("top_k", sa.Integer(), nullable=False),
        sa.Column("min_similarity", sa.Float(), nullable=False),
        sa.Column("total_queries", sa.Integer(), nullable=False),
        sa.Column("recall_at_k", sa.Float(), nullable=False),
        sa.Column("mrr", sa.Float(), nullable=False),
        sa.Column("cross_cluster_leaks", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("missing_knowledge_passed", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("missing_knowledge_total", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("active_model_id", sa.String(length=255), nullable=False),
        sa.Column("active_dimensions", sa.Integer(), nullable=False),
        sa.Column("indexed_documents_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("per_query_json", json_type, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status IN ('passed', 'warning', 'failed')", name="ck_rag_eval_runs_status"),
        sa.CheckConstraint("top_k >= 1 AND top_k <= 10", name="ck_rag_eval_runs_top_k"),
        sa.CheckConstraint(
            "min_similarity >= 0.0 AND min_similarity <= 1.0",
            name="ck_rag_eval_runs_min_sim",
        ),
        sa.CheckConstraint("active_dimensions > 0", name="ck_rag_eval_runs_active_dims"),
    )
    op.create_index("ix_rag_evaluation_runs_ran_at", "rag_evaluation_runs", ["ran_at"])


def downgrade() -> None:
    op.drop_index("ix_rag_evaluation_runs_ran_at", table_name="rag_evaluation_runs")
    op.drop_table("rag_evaluation_runs")
