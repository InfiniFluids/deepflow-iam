"""Add nullable user profile columns (organization, job_title, phone, notes)."""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0004_user_profile_fields"
down_revision = "0003_role_service_user_perms"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("organization", sa.String(length=255), nullable=True))
    op.add_column("users", sa.Column("job_title", sa.String(length=128), nullable=True))
    op.add_column("users", sa.Column("phone", sa.String(length=64), nullable=True))
    op.add_column("users", sa.Column("notes", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "notes")
    op.drop_column("users", "phone")
    op.drop_column("users", "job_title")
    op.drop_column("users", "organization")
