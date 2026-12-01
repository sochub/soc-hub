"""organization profile: what the copilot and AI triage are told about this organization

Revision ID: d1f3a5c7e9b2
Revises: c9e1f3a5b7d4
"""
import sqlalchemy as sa
from alembic import op

revision = "d1f3a5c7e9b2"
down_revision = "c9e1f3a5b7d4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tenants", sa.Column("ai_profile", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("tenants", "ai_profile")
