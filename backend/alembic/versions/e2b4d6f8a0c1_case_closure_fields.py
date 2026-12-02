"""case closure fields: how it was found, root cause, avoidable; the organization's root-cause list

Revision ID: e2b4d6f8a0c1
Revises: d1f3a5c7e9b2
"""
import sqlalchemy as sa
from alembic import op

revision = "e2b4d6f8a0c1"
down_revision = "d1f3a5c7e9b2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("cases", sa.Column("found_by", sa.String(32), nullable=True))
    op.add_column("cases", sa.Column("root_cause", sa.String(64), nullable=True))
    op.add_column("cases", sa.Column("root_cause_detail", sa.Text(), nullable=True))
    op.add_column("cases", sa.Column("avoidable", sa.String(8), nullable=True))
    op.add_column("cases", sa.Column("prevention", sa.Text(), nullable=True))
    op.add_column("tenants", sa.Column("root_causes", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("tenants", "root_causes")
    for col in ("prevention", "avoidable", "root_cause_detail", "root_cause", "found_by"):
        op.drop_column("cases", col)
