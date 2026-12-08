"""copilot tools: the outside systems an organization connected for the copilot

Revision ID: c6f8b0d2e4a5
Revises: b5e7a9c1d3f4
"""
import sqlalchemy as sa
from alembic import op

revision = "c6f8b0d2e4a5"
down_revision = "b5e7a9c1d3f4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tenants", sa.Column("copilot_tools", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("tenants", "copilot_tools")
