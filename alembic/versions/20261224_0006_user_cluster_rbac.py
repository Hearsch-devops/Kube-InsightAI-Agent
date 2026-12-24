"""Add user_cluster_bindings table and two-stage remediation approval columns.

Revision ID: 20261224_0006
Revises: 20261223_0005
Create Date: 2026-12-24

Manual DBA migration only — never auto-executed by application startup or Jenkins.
Backfills existing active users onto the local cluster (preserving their current role)
so nobody is locked out when strict cluster-based RBAC is enabled.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "20261224_0006"
down_revision = "20261223_0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    op.create_table(
        "user_cluster_bindings",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column(
            "user_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "cluster_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("clusters.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "role",
            sa.String(length=30),
            nullable=False,
            server_default="user",
        ),
        sa.Column(
            "assigned_by",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "user_id",
            "cluster_id",
            name="uq_user_cluster_bindings_user_cluster",
        ),
        sa.CheckConstraint(
            "role IN ('user', 'approver', 'admin')",
            name="ck_user_cluster_bindings_role",
        ),
    )
    op.create_index(
        "ix_user_cluster_bindings_user_id",
        "user_cluster_bindings",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "ix_user_cluster_bindings_cluster_id",
        "user_cluster_bindings",
        ["cluster_id"],
        unique=False,
    )

    op.add_column(
        "remediation_proposals",
        sa.Column("first_approved_by", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "remediation_proposals",
        sa.Column("first_approved_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "remediation_proposals",
        sa.Column("second_approved_by", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "remediation_proposals",
        sa.Column("second_approved_at", sa.DateTime(timezone=True), nullable=True),
    )

    # Backfill existing active users onto the local cluster with their current role
    # so existing deployments stay operational under strict cluster-based RBAC.
    if is_pg:
        op.execute(
            sa.text(
                """
                INSERT INTO user_cluster_bindings (user_id, cluster_id, role, created_at)
                SELECT u.id, c.id, u.role, NOW()
                FROM users u
                CROSS JOIN (
                    SELECT id
                    FROM clusters
                    WHERE connection_method = 'local'
                    ORDER BY created_at ASC
                    LIMIT 1
                ) c
                WHERE u.is_active IS TRUE
                  AND u.role IN ('user', 'approver', 'admin')
                ON CONFLICT (user_id, cluster_id) DO NOTHING
                """
            )
        )
    else:
        op.execute(
            sa.text(
                """
                INSERT OR IGNORE INTO user_cluster_bindings (user_id, cluster_id, role)
                SELECT u.id, c.id, u.role
                FROM users u
                JOIN (
                    SELECT id
                    FROM clusters
                    WHERE connection_method = 'local'
                    LIMIT 1
                ) c
                WHERE u.is_active = 1
                  AND u.role IN ('user', 'approver', 'admin')
                """
            )
        )


def downgrade() -> None:
    op.drop_column("remediation_proposals", "second_approved_at")
    op.drop_column("remediation_proposals", "second_approved_by")
    op.drop_column("remediation_proposals", "first_approved_at")
    op.drop_column("remediation_proposals", "first_approved_by")
    op.drop_index(
        "ix_user_cluster_bindings_cluster_id",
        table_name="user_cluster_bindings",
    )
    op.drop_index(
        "ix_user_cluster_bindings_user_id",
        table_name="user_cluster_bindings",
    )
    op.drop_table("user_cluster_bindings")
