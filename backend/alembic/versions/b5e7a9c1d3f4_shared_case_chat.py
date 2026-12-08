"""shared case chat: one copilot conversation per case for everyone, and who asked each question

Revision ID: b5e7a9c1d3f4
Revises: a4d6f8b0c2e3
"""
import sqlalchemy as sa
from alembic import op

revision = "b5e7a9c1d3f4"
down_revision = "a4d6f8b0c2e3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Existing conversations stay private to the user who had them.
    op.add_column("copilot_sessions", sa.Column("shared", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("copilot_messages", sa.Column(
        "user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True))


def downgrade() -> None:
    op.drop_column("copilot_messages", "user_id")
    op.drop_column("copilot_sessions", "shared")
