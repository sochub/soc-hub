"""custom reports: saved reports built from widgets

Revision ID: e8b0d2f4a6c7
Revises: d7a9c1e3f5b6
"""
import sqlalchemy as sa
from alembic import op

revision = "e8b0d2f4a6c7"
down_revision = "d7a9c1e3f5b6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "custom_reports",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("widgets", sa.JSON(), nullable=False),
        sa.Column("period", sa.String(20), nullable=False, server_default="last_month"),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_custom_reports_tenant_id", "custom_reports", ["tenant_id"])
    op.create_index("ix_custom_reports_id", "custom_reports", ["id"])


def downgrade() -> None:
    op.drop_table("custom_reports")
