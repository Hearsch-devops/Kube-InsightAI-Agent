"""Add users.token_version and remediation_proposals.target_uid.

Manual DBA-run migration (PostgreSQL startup never runs migrations automatically).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "20261224_0007"
down_revision: str | None = "20261224_0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column(
            "token_version",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
    )
    op.add_column(
        "remediation_proposals",
        sa.Column(
            "target_uid",
            sa.String(length=64),
            nullable=True,
        ),
    )


def downgrade() -> None:
    op.drop_column("remediation_proposals", "target_uid")
    op.drop_column("users", "token_version")
