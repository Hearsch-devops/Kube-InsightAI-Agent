"""ADR-AUTH-03-A1 Batch 1: PostgreSQL security foundation & enrollment authority schema.

Revision ID: 20261221_0003
Revises: 20261219_0002
Create Date: 2026-12-21

NOTE: DO NOT execute against the live production database without explicit approval.
"""

from pathlib import Path
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "20261221_0003"
down_revision: Union[str, Sequence[str], None] = "20261219_0002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_SQL_DIR = Path(__file__).resolve().parents[2] / "database" / "security"


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"
    lease_hash_len_check = (
        "lease_token_hash IS NULL OR octet_length(lease_token_hash) = 32"
        if is_pg
        else "lease_token_hash IS NULL OR length(lease_token_hash) = 32"
    )
    issuer_len_check = (
        "octet_length(decode(issuer_cert_sha256, 'hex')) = 32"
        if is_pg
        else "length(issuer_cert_sha256) = 64"
    )

    op.create_table(
        "enrollment_transactions",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("cluster_id", sa.Uuid(as_uuid=True), sa.ForeignKey("clusters.id"), nullable=False),
        sa.Column("expected_agent_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("expected_pubkey_sha256", sa.String(length=64), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("challenge_hash", sa.String(length=64), nullable=False),
        sa.Column("request_fingerprint", sa.String(length=64), nullable=True),
        sa.Column("state", sa.String(length=20), nullable=False, server_default="AUTHORIZED"),
        sa.Column("lease_owner", sa.String(length=128), nullable=True),
        sa.Column("lease_token_hash", sa.LargeBinary(length=32), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "issued_credential_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("cluster_agent_credentials.id"),
            nullable=True,
        ),
        sa.Column("cert_bundle_enc", sa.LargeBinary(), nullable=True),
        sa.Column("recovery_key_version", sa.Integer(), nullable=True),
        sa.Column("recovery_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("token_hash", name="uq_enrollment_transactions_token_hash"),
        sa.CheckConstraint(
            "state IN ('AUTHORIZED', 'PROCESSING', 'ISSUED', 'ACKNOWLEDGED', 'REVOKED', 'EXPIRED')",
            name="ck_enrollment_transactions_state",
        ),
        sa.CheckConstraint(
            lease_hash_len_check,
            name="ck_enrollment_transactions_lease_hash_len",
        ),
        sa.CheckConstraint(
            "state <> 'PROCESSING' OR ("
            "lease_token_hash IS NOT NULL "
            "AND lease_owner IS NOT NULL "
            "AND lease_expires_at IS NOT NULL "
            "AND request_fingerprint IS NOT NULL)",
            name="ck_enrollment_transactions_processing_requires_lease",
        ),
    )
    op.create_index(
        "ix_enrollment_transactions_cluster_id",
        "enrollment_transactions",
        ["cluster_id"],
    )
    op.create_index(
        "ix_enrollment_transactions_cluster_state",
        "enrollment_transactions",
        ["cluster_id", "state"],
    )

    op.create_table(
        "admin_auth_nonces",
        sa.Column("nonce", sa.String(length=128), primary_key=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_admin_auth_nonces_expires_at", "admin_auth_nonces", ["expires_at"])

    op.create_table(
        "internal_request_nonces",
        sa.Column("nonce", sa.String(length=128), primary_key=True),
        sa.Column("client_san", sa.String(length=256), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_internal_request_nonces_expires_at", "internal_request_nonces", ["expires_at"])

    op.create_table(
        "internal_revoked_certs",
        sa.Column("issuer_cert_sha256", sa.String(length=64), primary_key=True),
        sa.Column("serial_canonical_hex", sa.String(length=40), primary_key=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reason", sa.String(length=256), nullable=False),
        sa.Column("revoked_by", sa.String(length=128), nullable=False),
        sa.Column("cert_not_after", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            issuer_len_check,
            name="ck_internal_revoked_certs_issuer_len",
        ),
    )
    op.create_index("ix_internal_revoked_certs_not_after", "internal_revoked_certs", ["cert_not_after"])

    if is_pg:
        op.execute((_SQL_DIR / "01_pg_security_functions.sql").read_text(encoding="utf-8"))
        op.execute((_SQL_DIR / "02_cluster_status_trigger.sql").read_text(encoding="utf-8"))
        op.execute(
            "CREATE OR REPLACE VIEW public.v_enrollment_tx_status "
            "WITH (security_barrier = true) AS "
            "SELECT id, cluster_id, expected_agent_id, state, expires_at, "
            "consumed_at, issued_credential_id, created_at, updated_at "
            "FROM public.enrollment_transactions;"
        )
        op.execute("REVOKE ALL ON public.v_enrollment_tx_status FROM PUBLIC;")


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP VIEW IF EXISTS public.v_enrollment_tx_status;")
        op.execute("DROP TRIGGER IF EXISTS trg_clusters_status_guard ON public.clusters;")
        op.execute("DROP FUNCTION IF EXISTS public.trg_enforce_cluster_status_transitions();")
        op.execute("DROP FUNCTION IF EXISTS public.purge_expired_admin_auth_nonces();")
        op.execute("DROP FUNCTION IF EXISTS public.purge_expired_internal_request_nonces();")
        op.execute("DROP FUNCTION IF EXISTS public.mark_cluster_connecting(UUID, UUID, TEXT);")
        op.execute("DROP FUNCTION IF EXISTS public.lock_cluster_for_enrollment(UUID);")
        op.execute("DROP FUNCTION IF EXISTS public.cert_revocation_lock_key(TEXT, TEXT);")
        op.execute("DROP FUNCTION IF EXISTS public.hash_lease_token_v1(TEXT);")

    op.drop_index("ix_internal_revoked_certs_not_after", table_name="internal_revoked_certs")
    op.drop_table("internal_revoked_certs")
    op.drop_index("ix_internal_request_nonces_expires_at", table_name="internal_request_nonces")
    op.drop_table("internal_request_nonces")
    op.drop_index("ix_admin_auth_nonces_expires_at", table_name="admin_auth_nonces")
    op.drop_table("admin_auth_nonces")
    op.drop_index("ix_enrollment_transactions_cluster_state", table_name="enrollment_transactions")
    op.drop_index("ix_enrollment_transactions_cluster_id", table_name="enrollment_transactions")
    op.drop_table("enrollment_transactions")
