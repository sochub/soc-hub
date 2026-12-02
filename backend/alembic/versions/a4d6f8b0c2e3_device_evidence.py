"""device evidence from endpoint tools: the pulls, the asset's OS, the organization's settings

Revision ID: a4d6f8b0c2e3
Revises: f3c5e7a9b1d2
"""
import sqlalchemy as sa
from alembic import op

revision = "a4d6f8b0c2e3"
down_revision = "f3c5e7a9b1d2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tenants", sa.Column("device_sources", sa.JSON(), nullable=True))
    op.add_column("case_assets", sa.Column("os", sa.String(16), nullable=True))
    op.create_table(
        "device_evidence",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("case_id", sa.Integer(), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("case_assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("tool", sa.String(40), nullable=False),
        sa.Column("run_id", sa.Integer(), sa.ForeignKey("workflow_runs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("device", sa.JSON(), nullable=True),
        sa.Column("sections", sa.JSON(), nullable=False),
        sa.Column("queries", sa.JSON(), nullable=False),
        sa.Column("live_queries", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("trigger", sa.String(16), nullable=False, server_default="manual"),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    for col in ("id", "tenant_id", "case_id", "asset_id", "created_at"):
        op.create_index(f"ix_device_evidence_{col}", "device_evidence", [col])


def downgrade() -> None:
    op.drop_table("device_evidence")
    op.drop_column("case_assets", "os")
    op.drop_column("tenants", "device_sources")
