"""security briefs: cases created from a brief, and shares to Slack

Revision ID: c9e1f3a5b7d4
Revises: b8d0e2f4a6c3
"""
import sqlalchemy as sa
from alembic import op

revision = "c9e1f3a5b7d4"
down_revision = "b8d0e2f4a6c3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "brief_cases",
        sa.Column("item_id", sa.Integer(), sa.ForeignKey("brief_items.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("case_id", sa.Integer(), sa.ForeignKey("cases.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_table(
        "brief_shares",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("item_id", sa.Integer(), sa.ForeignKey("brief_items.id", ondelete="CASCADE"), nullable=False),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("channel", sa.String(120), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_brief_shares_item_tenant", "brief_shares", ["item_id", "tenant_id"])


def downgrade() -> None:
    op.drop_table("brief_shares")
    op.drop_table("brief_cases")
