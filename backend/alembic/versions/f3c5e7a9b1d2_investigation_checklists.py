"""investigation checklists: the organization's own lists, and the answers of a triage run

Revision ID: f3c5e7a9b1d2
Revises: e2b4d6f8a0c1
"""
import sqlalchemy as sa
from alembic import op

revision = "f3c5e7a9b1d2"
down_revision = "e2b4d6f8a0c1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tenants", sa.Column("checklists", sa.Text(), nullable=True))
    op.add_column("case_triage_results", sa.Column("checklist", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("case_triage_results", "checklist")
    op.drop_column("tenants", "checklists")
