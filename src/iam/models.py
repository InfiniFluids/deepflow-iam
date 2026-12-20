"""SQLModel database tables for users, roles, permissions, catalog, and resource grants."""

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import JSON, Column, DateTime, ForeignKey, String, UniqueConstraint
from sqlmodel import Field, SQLModel

from iam.core.contracts import utc_now


class UserRecord(SQLModel, table=True):
    """Registered platform user."""

    __tablename__ = "users"

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    username: str = Field(max_length=64, unique=True, index=True)
    email: str | None = Field(default=None, max_length=255)
    full_name: str = Field(default="", max_length=255)
    organization: str | None = Field(default=None, max_length=255)
    job_title: str | None = Field(default=None, max_length=128)
    phone: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None)
    password_hash: str = Field(max_length=512)
    is_active: bool = Field(default=True)
    is_superuser: bool = Field(default=False)
    created_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=True), nullable=False),
    )
    updated_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=True), nullable=False),
    )


class RoleRecord(SQLModel, table=True):
    """Named RBAC role grouping functional permissions."""

    __tablename__ = "roles"

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    code: str = Field(max_length=64, unique=True, index=True)
    name: str = Field(max_length=128)
    service: str = Field(default="global", max_length=64, index=True)
    description: str = Field(default="", max_length=512)
    created_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=True), nullable=False),
    )


class PermissionRecord(SQLModel, table=True):
    """Functional permission action (e.g., lake:read, lake:zfv:write, task:dispatch)."""

    __tablename__ = "permissions"

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    code: str = Field(max_length=128, unique=True, index=True)
    service: str = Field(default="turbine", max_length=64, index=True)
    description: str = Field(default="", max_length=512)


class RolePermissionRecord(SQLModel, table=True):
    """Many-to-many link between roles and permissions."""

    __tablename__ = "role_permissions"

    role_id: UUID = Field(
        sa_column=Column(
            ForeignKey("roles.id", ondelete="CASCADE"),
            primary_key=True,
        )
    )
    permission_id: UUID = Field(
        sa_column=Column(
            ForeignKey("permissions.id", ondelete="CASCADE"),
            primary_key=True,
        )
    )


class UserRoleRecord(SQLModel, table=True):
    """Many-to-many link between users and roles."""

    __tablename__ = "user_roles"

    user_id: UUID = Field(
        sa_column=Column(
            ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        )
    )
    role_id: UUID = Field(
        sa_column=Column(
            ForeignKey("roles.id", ondelete="CASCADE"),
            primary_key=True,
        )
    )


class UserPermissionRecord(SQLModel, table=True):
    """Direct per-user functional permission grant (additive to role permissions)."""

    __tablename__ = "user_permissions"

    user_id: UUID = Field(
        sa_column=Column(
            ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        )
    )
    permission_id: UUID = Field(
        sa_column=Column(
            ForeignKey("permissions.id", ondelete="CASCADE"),
            primary_key=True,
        )
    )


class ResourceCatalogRecord(SQLModel, table=True):
    """Synced catalog of downstream resources (e.g., reservoirs from deepflow-turbine)."""

    __tablename__ = "resource_catalog"
    __table_args__ = (
        UniqueConstraint(
            "service",
            "resource_type",
            "resource_id",
            name="uq_catalog_service_type_id",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    service: str = Field(max_length=64, index=True)
    resource_type: str = Field(max_length=64, index=True)
    resource_id: str = Field(max_length=128, index=True)
    display_name: str = Field(max_length=255)
    metadata_json: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON(), nullable=False),
    )
    synced_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=True), nullable=False),
    )


class UserResourceGrantRecord(SQLModel, table=True):
    """Per-user resource-level authorization grant (e.g. lake:song_hoa:read)."""

    __tablename__ = "user_resource_grants"
    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "service",
            "resource_type",
            "resource_id",
            "action",
            name="uq_user_resource_grant",
        ),
    )

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    user_id: UUID = Field(
        sa_column=Column(
            ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        )
    )
    service: str = Field(max_length=64, index=True)
    resource_type: str = Field(max_length=64, index=True)
    resource_id: str = Field(
        sa_column=Column(String(128), nullable=False, index=True),
    )
    action: str = Field(max_length=64)
    created_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=True), nullable=False),
    )


class RefreshTokenRecord(SQLModel, table=True):
    """Issued refresh token state supporting rotation and revocation."""

    __tablename__ = "refresh_tokens"

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    user_id: UUID = Field(
        sa_column=Column(
            ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        )
    )
    expires_at: datetime = Field(
        sa_column=Column(DateTime(timezone=True), nullable=False),
    )
    revoked_at: datetime | None = Field(
        default=None,
        sa_column=Column(DateTime(timezone=True), nullable=True),
    )
    created_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=True), nullable=False),
    )


class AuditLogRecord(SQLModel, table=True):
    """Security and administrative audit log entries."""

    __tablename__ = "audit_logs"

    id: UUID = Field(default_factory=uuid4, primary_key=True)
    actor_user_id: UUID | None = Field(default=None, index=True)
    actor_username: str = Field(max_length=64, index=True)
    action: str = Field(max_length=64, index=True)
    target_type: str = Field(max_length=64)
    target_id: str = Field(max_length=128)
    detail: dict[str, Any] = Field(
        default_factory=dict,
        sa_column=Column(JSON(), nullable=False),
    )
    created_at: datetime = Field(
        default_factory=utc_now,
        sa_column=Column(DateTime(timezone=True), nullable=False, index=True),
    )
