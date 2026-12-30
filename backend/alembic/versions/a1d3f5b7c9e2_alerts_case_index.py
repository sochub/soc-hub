"""index alerts by case: a case page reads its alerts and derives milestones from them

Revision ID: a1d3f5b7c9e2
Revises: f9c1e3a5b7d8
"""
import sqlalchemy as sa
from alembic import op

revision = "a1d3f5b7c9e2"
down_revision = "f9c1e3a5b7d8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Partial: most alerts never reach a case.
    op.create_index("ix_alerts_case_id", "alerts", ["case_id"], postgresql_where=sa.text("case_id IS NOT NULL"))


def downgrade() -> None:
    op.drop_index("ix_alerts_case_id", table_name="alerts")
