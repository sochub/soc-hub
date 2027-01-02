"""ignored_indicators, ignored_lists, ignored_list_subscriptions: shared addresses and domains alert pre-triage does not
count, an organization's own or on a central list it subscribes to

Revision ID: d9f4b2c6e8a1
Revises: a1d3f5b7c9e2
"""
import sqlalchemy as sa
from alembic import op

revision = "d9f4b2c6e8a1"
down_revision = "a1d3f5b7c9e2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ignored_lists",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False, unique=True),
        sa.Column("description", sa.String(500)),
        sa.Column("shared", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("author_tenant_id", sa.Integer(), sa.ForeignKey("tenants.id", ondelete="SET NULL")),
        sa.Column("show_author", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_ignored_lists_id", "ignored_lists", ["id"])
    op.create_table(
        "ignored_list_subscriptions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("list_id", sa.Integer(), sa.ForeignKey("ignored_lists.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "list_id", name="uq_ignored_list_subscription"),
    )
    for col in ("id", "tenant_id", "list_id"):
        op.create_index(f"ix_ignored_list_subscriptions_{col}", "ignored_list_subscriptions", [col])
    op.create_table(
        "ignored_indicators",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id", ondelete="CASCADE")),
        sa.Column("list_id", sa.Integer(), sa.ForeignKey("ignored_lists.id", ondelete="CASCADE")),
        sa.Column("pattern", sa.String(255), nullable=False),
        sa.Column("note", sa.String(200), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "pattern", name="uq_ignored_indicator"),
        sa.UniqueConstraint("list_id", "pattern", name="uq_ignored_indicator_list"),
        # An entry belongs to an organization or to a central list, never both.
        sa.CheckConstraint("(tenant_id IS NULL) <> (list_id IS NULL)", name="ck_ignored_indicator_owner"),
    )
    for col in ("id", "tenant_id"):
        op.create_index(f"ix_ignored_indicators_{col}", "ignored_indicators", [col])


def downgrade() -> None:
    for table in ("ignored_indicators", "ignored_list_subscriptions", "ignored_lists"):
        op.drop_table(table)  # its indexes go with it
