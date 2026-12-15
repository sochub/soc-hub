"""alert pre-triage and dashboard: fingerprint, device, priority and verdict on alerts, settings on the organization

Revision ID: d7a9c1e3f5b6
Revises: c6f8b0d2e4a5
"""
import sqlalchemy as sa
from alembic import op

revision = "d7a9c1e3f5b6"
down_revision = "c6f8b0d2e4a5"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("fingerprint", sa.String(300), nullable=True))
    op.add_column("alerts", sa.Column("device", sa.String(200), nullable=True))
    op.add_column("alerts", sa.Column("priority", sa.Integer(), nullable=True))
    op.add_column("alerts", sa.Column("pretriage", sa.JSON(), nullable=True))
    op.create_index("ix_alerts_tenant_fingerprint", "alerts", ["tenant_id", "fingerprint"])
    op.create_index("ix_alerts_tenant_priority", "alerts", ["tenant_id", "priority"])
    op.create_index("ix_alerts_tenant_device", "alerts", ["tenant_id", "device"])
    op.add_column("tenants", sa.Column("alert_pretriage", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("tenants", "alert_pretriage")
    op.drop_index("ix_alerts_tenant_device", "alerts")
    op.drop_index("ix_alerts_tenant_priority", "alerts")
    op.drop_index("ix_alerts_tenant_fingerprint", "alerts")
    op.drop_column("alerts", "pretriage")
    op.drop_column("alerts", "priority")
    op.drop_column("alerts", "device")
    op.drop_column("alerts", "fingerprint")
