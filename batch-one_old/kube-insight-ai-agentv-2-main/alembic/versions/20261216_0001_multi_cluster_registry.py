"""Add multi-cluster registry tables and backfill local cluster

Revision ID: 20261216_0001
Revises:
Create Date: 2026-12-16 00:01:00.000000+00:00

"""
from datetime import datetime, timezone
from typing import Sequence, Union
import uuid

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "20261216_0001"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "clusters",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("description", sa.String(length=500), nullable=True),
        sa.Column("connection_method", sa.String(length=20), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("kubernetes_version", sa.String(length=50), nullable=True),
        sa.Column("created_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "connection_method IN ('local', 'agent')",
            name="ck_clusters_connection_method",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'enrolling', 'connecting', 'connected', 'disconnected', 'revoked')",
            name="ck_clusters_status",
        ),
        sa.CheckConstraint(
            "(connection_method = 'local') OR (created_by IS NOT NULL)",
            name="ck_clusters_remote_requires_creator",
        ),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name", name="uq_clusters_name"),
    )
    op.create_index(op.f("ix_clusters_id"), "clusters", ["id"], unique=False)
    op.create_index(
        op.f("ix_clusters_created_by"), "clusters", ["created_by"], unique=False
    )
    op.create_index(
        "uq_clusters_single_local",
        "clusters",
        ["connection_method"],
        unique=True,
        postgresql_where=sa.text("connection_method = 'local'"),
        sqlite_where=sa.text("connection_method = 'local'"),
    )

    op.create_table(
        "cluster_registration_tokens",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("cluster_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("token_hash", sa.String(length=128), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["cluster_id"], ["clusters.id"]),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "token_hash", name="uq_cluster_registration_tokens_token_hash"
        ),
    )
    op.create_index(
        op.f("ix_cluster_registration_tokens_cluster_id"),
        "cluster_registration_tokens",
        ["cluster_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_cluster_registration_tokens_expires_at"),
        "cluster_registration_tokens",
        ["expires_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_cluster_registration_tokens_created_by"),
        "cluster_registration_tokens",
        ["created_by"],
        unique=False,
    )

    op.create_table(
        "cluster_agent_credentials",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("cluster_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("agent_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("certificate_fingerprint", sa.String(length=128), nullable=False),
        sa.Column("certificate_serial", sa.String(length=128), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["cluster_id"], ["clusters.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "agent_id", name="uq_cluster_agent_credentials_agent_id"
        ),
    )
    op.create_index(
        op.f("ix_cluster_agent_credentials_cluster_id"),
        "cluster_agent_credentials",
        ["cluster_id"],
        unique=False,
    )
    op.create_index(
        "uq_cluster_agent_credentials_certificate_serial",
        "cluster_agent_credentials",
        ["certificate_serial"],
        unique=True,
        postgresql_where=sa.text("certificate_serial IS NOT NULL"),
        sqlite_where=sa.text("certificate_serial IS NOT NULL"),
    )

    op.create_table(
        "cluster_connections",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("cluster_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("agent_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("connection_status", sa.String(length=20), nullable=False),
        sa.Column("connected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("disconnected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("agent_version", sa.String(length=50), nullable=True),
        sa.Column("connection_metadata", sa.JSON(), nullable=True),
        sa.CheckConstraint(
            "connection_status IN ('connecting', 'connected', 'disconnected', 'revoked')",
            name="ck_cluster_connections_status",
        ),
        sa.ForeignKeyConstraint(["cluster_id"], ["clusters.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_cluster_connections_cluster_id"),
        "cluster_connections",
        ["cluster_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_cluster_connections_agent_id"),
        "cluster_connections",
        ["agent_id"],
        unique=False,
    )

    with op.batch_alter_table("remediation_proposals") as batch_op:
        batch_op.add_column(
            sa.Column("cluster_id", sa.Uuid(as_uuid=True), nullable=True)
        )
        batch_op.create_index(
            op.f("ix_remediation_proposals_cluster_id"),
            ["cluster_id"],
            unique=False,
        )
        batch_op.create_foreign_key(
            "fk_remediation_proposals_cluster_id",
            "clusters",
            ["cluster_id"],
            ["id"],
        )

    with op.batch_alter_table("audit_events") as batch_op:
        batch_op.add_column(
            sa.Column("cluster_id", sa.Uuid(as_uuid=True), nullable=True)
        )
        batch_op.create_index(
            op.f("ix_audit_events_cluster_id"),
            ["cluster_id"],
            unique=False,
        )
        batch_op.create_foreign_key(
            "fk_audit_events_cluster_id",
            "clusters",
            ["cluster_id"],
            ["id"],
        )

    with op.batch_alter_table("investigation_history") as batch_op:
        batch_op.add_column(
            sa.Column("cluster_id", sa.Uuid(as_uuid=True), nullable=True)
        )
        batch_op.create_index(
            op.f("ix_investigation_history_cluster_id"),
            ["cluster_id"],
            unique=False,
        )
        batch_op.create_foreign_key(
            "fk_investigation_history_cluster_id",
            "clusters",
            ["cluster_id"],
            ["id"],
        )

    # Seed the singleton Local Cluster with a stable UUID and backfill existing rows.
    connection = op.get_bind()
    now = datetime.now(timezone.utc)

    local_cluster_id = connection.execute(
        sa.text("SELECT id FROM clusters WHERE connection_method = 'local'")
    ).scalar()

    if local_cluster_id is None:
        local_cluster_id = uuid.uuid4()
        clusters_table = sa.table(
            "clusters",
            sa.column("id", sa.Uuid(as_uuid=True)),
            sa.column("name", sa.String),
            sa.column("description", sa.String),
            sa.column("connection_method", sa.String),
            sa.column("status", sa.String),
            sa.column("created_by", sa.Integer),
            sa.column("created_at", sa.DateTime(timezone=True)),
            sa.column("updated_at", sa.DateTime(timezone=True)),
            sa.column("last_seen_at", sa.DateTime(timezone=True)),
        )
        connection.execute(
            clusters_table.insert().values(
                id=local_cluster_id,
                name="Local Cluster",
                description="In-cluster Kubernetes environment hosting Kube-InsightAI",
                connection_method="local",
                status="connected",
                created_by=None,
                created_at=now,
                updated_at=now,
                last_seen_at=now,
            )
        )

        connections_table = sa.table(
            "cluster_connections",
            sa.column("id", sa.Uuid(as_uuid=True)),
            sa.column("cluster_id", sa.Uuid(as_uuid=True)),
            sa.column("agent_id", sa.Uuid(as_uuid=True)),
            sa.column("connection_status", sa.String),
            sa.column("connected_at", sa.DateTime(timezone=True)),
            sa.column("last_heartbeat_at", sa.DateTime(timezone=True)),
            sa.column("connection_metadata", sa.JSON),
        )
        connection.execute(
            connections_table.insert().values(
                id=uuid.uuid4(),
                cluster_id=local_cluster_id,
                agent_id=None,
                connection_status="connected",
                connected_at=now,
                last_heartbeat_at=now,
                connection_metadata={"mode": "in_cluster"},
            )
        )

    for table_name in ("remediation_proposals", "audit_events", "investigation_history"):
        table = sa.table(
            table_name,
            sa.column("cluster_id", sa.Uuid(as_uuid=True)),
        )
        connection.execute(
            table.update()
            .where(table.c.cluster_id.is_(None))
            .values(cluster_id=local_cluster_id)
        )


def downgrade() -> None:
    with op.batch_alter_table("investigation_history") as batch_op:
        batch_op.drop_constraint(
            "fk_investigation_history_cluster_id", type_="foreignkey"
        )
        batch_op.drop_index(op.f("ix_investigation_history_cluster_id"))
        batch_op.drop_column("cluster_id")

    with op.batch_alter_table("audit_events") as batch_op:
        batch_op.drop_constraint("fk_audit_events_cluster_id", type_="foreignkey")
        batch_op.drop_index(op.f("ix_audit_events_cluster_id"))
        batch_op.drop_column("cluster_id")

    with op.batch_alter_table("remediation_proposals") as batch_op:
        batch_op.drop_constraint(
            "fk_remediation_proposals_cluster_id", type_="foreignkey"
        )
        batch_op.drop_index(op.f("ix_remediation_proposals_cluster_id"))
        batch_op.drop_column("cluster_id")

    op.drop_index(
        op.f("ix_cluster_connections_agent_id"),
        table_name="cluster_connections",
    )
    op.drop_index(
        op.f("ix_cluster_connections_cluster_id"),
        table_name="cluster_connections",
    )
    op.drop_table("cluster_connections")

    op.drop_index(
        "uq_cluster_agent_credentials_certificate_serial",
        table_name="cluster_agent_credentials",
    )
    op.drop_index(
        op.f("ix_cluster_agent_credentials_cluster_id"),
        table_name="cluster_agent_credentials",
    )
    op.drop_table("cluster_agent_credentials")

    op.drop_index(
        op.f("ix_cluster_registration_tokens_created_by"),
        table_name="cluster_registration_tokens",
    )
    op.drop_index(
        op.f("ix_cluster_registration_tokens_expires_at"),
        table_name="cluster_registration_tokens",
    )
    op.drop_index(
        op.f("ix_cluster_registration_tokens_cluster_id"),
        table_name="cluster_registration_tokens",
    )
    op.drop_table("cluster_registration_tokens")

    op.drop_index("uq_clusters_single_local", table_name="clusters")
    op.drop_index(op.f("ix_clusters_created_by"), table_name="clusters")
    op.drop_index(op.f("ix_clusters_id"), table_name="clusters")
    op.drop_table("clusters")
