"""Add Role.service scope column and additive user_permissions table."""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0003_role_service_and_user_permissions"
down_revision = "0002_sessions_and_audit_logs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "roles",
        sa.Column(
            "service",
            sa.String(length=64),
            nullable=False,
            server_default="global",
        ),
    )
    op.create_index("ix_roles_service", "roles", ["service"])

    op.create_table(
        "user_permissions",
        sa.Column(
            "user_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "permission_id",
            sa.Uuid(),
            sa.ForeignKey("permissions.id", ondelete="CASCADE"),
            primary_key=True,
        ),
    )


def downgrade() -> None:
    op.drop_table("user_permissions")
    op.drop_index("ix_roles_service", table_name="roles")
    op.drop_column("roles", "service")
