"""case events can carry an ATT&CK technique id

Revision ID: f9c1e3a5b7d8
Revises: e8b0d2f4a6c7
"""
import sqlalchemy as sa
from alembic import op

revision = "f9c1e3a5b7d8"
down_revision = "e8b0d2f4a6c7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("case_events", sa.Column("technique", sa.String(length=12), nullable=True))
    op.create_index("ix_case_events_technique", "case_events", ["tenant_id", "technique"],
                    postgresql_where=sa.text("technique IS NOT NULL"))


def downgrade() -> None:
    op.drop_index("ix_case_events_technique", table_name="case_events")
    op.drop_column("case_events", "technique")
