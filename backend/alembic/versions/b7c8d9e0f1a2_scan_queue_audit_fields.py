"""scan queue audit fields

Revision ID: b7c8d9e0f1a2
Revises: a1b2c3d4e5f6
Create Date: 2026-07-06 00:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b7c8d9e0f1a2"
down_revision: str | None = "a1b2c3d4e5f6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "scan",
        sa.Column(
            "queued_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.add_column(
        "scan",
        sa.Column("target_host_snapshot", sa.String(), nullable=False, server_default=""),
    )
    op.add_column(
        "scan",
        sa.Column("auth_proof_snapshot", sa.String(), nullable=False, server_default=""),
    )


def downgrade() -> None:
    op.drop_column("scan", "auth_proof_snapshot")
    op.drop_column("scan", "target_host_snapshot")
    op.drop_column("scan", "queued_at")
