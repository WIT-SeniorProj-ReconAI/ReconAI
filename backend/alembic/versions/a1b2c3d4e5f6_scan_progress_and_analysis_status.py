"""scan progress + analysis status

Adds live-progress counters (modules_total / modules_done) and an analysis
lifecycle column (analysis_status) to the scan table. The counters drive the UI
progress bar as the worker persists module results incrementally; analysis_status
lets the streaming endpoint and the worker backstop claim the AI run exactly once.

Revision ID: a1b2c3d4e5f6
Revises: 6541b9142cd5
Create Date: 2026-06-12 19:10:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a1b2c3d4e5f6"
down_revision: str | None = "6541b9142cd5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("scan", sa.Column("modules_total", sa.Integer(), nullable=True))
    op.add_column(
        "scan",
        sa.Column("modules_done", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "scan",
        sa.Column(
            "analysis_status", sa.String(), nullable=False, server_default="none"
        ),
    )


def downgrade() -> None:
    op.drop_column("scan", "analysis_status")
    op.drop_column("scan", "modules_done")
    op.drop_column("scan", "modules_total")
