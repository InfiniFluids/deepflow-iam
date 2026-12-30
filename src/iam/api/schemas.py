"""Pydantic request and response schemas for deepflow-iam API (SSOT)."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    """Credentials for password login."""

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class RefreshRequest(BaseModel):
    """Refresh token exchange payload."""

    refresh_token: str = Field(min_length=1)


class LogoutRequest(BaseModel):
    """Logout payload revoking the supplied refresh token."""

    refresh_token: str = Field(min_length=1)


class ChangePasswordRequest(BaseModel):
    """Self-service password change payload."""

    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=6, max_length=256)


class StatusMessageResponse(BaseModel):
    """Generic status acknowledgement."""

    ok: bool = True
    message: str


class ResourceGrantView(BaseModel):
    """Serialized per-user resource grant."""

    id: UUID
    service: str
    resource_type: str
    resource_id: str
    action: str
    created_at: datetime


class UserView(BaseModel):
    """Serialized user without password_hash."""

    id: UUID
    username: str
    email: str | None
    full_name: str
    organization: str | None = None
    job_title: str | None = None
    phone: str | None = None
    notes: str | None = None
    is_active: bool
    is_superuser: bool
    roles: list[str]
    created_at: datetime
    updated_at: datetime


class AuthMeResponse(BaseModel):
    """Resolved identity, functional permissions, and resource grants."""

    user: UserView
    permissions: list[str]
    resource_grants: list[ResourceGrantView]


class TokenResponse(BaseModel):
    """JWT token pair and resolved identity context."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserView
    permissions: list[str]
    resource_grants: list[ResourceGrantView]


class AuthorizeRequest(BaseModel):
    """Policy check request for downstream BFFs and services."""

    permission: str | None = None
    service: str | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    action: str | None = None


class AuthorizeResponse(BaseModel):
    """Policy evaluation decision."""

    allowed: bool
    reason: str
    user_id: UUID
    username: str


class UserCreateRequest(BaseModel):
    """Payload to create a new user."""

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=6, max_length=256)
    email: str | None = Field(default=None, max_length=255)
    full_name: str = Field(default="", max_length=255)
    organization: str | None = Field(default=None, max_length=255)
    job_title: str | None = Field(default=None, max_length=128)
    phone: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None)
    is_active: bool = True
    is_superuser: bool = False
    role_codes: list[str] = Field(default_factory=list)


class UserPatchRequest(BaseModel):
    """Partial update for a user."""

    email: str | None = Field(default=None, max_length=255)
    full_name: str | None = Field(default=None, max_length=255)
    organization: str | None = Field(default=None, max_length=255)
    job_title: str | None = Field(default=None, max_length=128)
    phone: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None)
    password: str | None = Field(default=None, min_length=6, max_length=256)
    is_active: bool | None = None
    is_superuser: bool | None = None


class UserRolesReplaceRequest(BaseModel):
    """Replace all role codes assigned to a user."""

    role_codes: list[str]


class ResourceGrantInput(BaseModel):
    """Single resource grant entry."""

    service: str = Field(default="turbine", min_length=1, max_length=64)
    resource_type: str = Field(min_length=1, max_length=64)
    resource_id: str = Field(min_length=1, max_length=128)
    action: str = Field(default="read", min_length=1, max_length=64)


class UserGrantsReplaceRequest(BaseModel):
    """Replace all resource grants for a user."""

    grants: list[ResourceGrantInput]


class PermissionCreateRequest(BaseModel):
    """Create a functional permission definition."""

    code: str = Field(min_length=1, max_length=128)
    service: str = Field(default="turbine", min_length=1, max_length=64)
    description: str = Field(default="", max_length=512)


class PermissionView(BaseModel):
    """Serialized permission definition."""

    id: UUID
    code: str
    service: str
    description: str


class RoleCreateRequest(BaseModel):
    """Create a new RBAC role."""

    code: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    service: str = Field(default="global", min_length=1, max_length=64)
    description: str = Field(default="", max_length=512)
    permission_codes: list[str] = Field(default_factory=list)


class RolePermissionsReplaceRequest(BaseModel):
    """Replace permission codes assigned to a role."""

    permission_codes: list[str]


class RoleView(BaseModel):
    """Serialized role with assigned permission codes."""

    id: UUID
    code: str
    name: str
    service: str = "global"
    description: str
    permissions: list[str]
    created_at: datetime


class UserPermissionsReplaceRequest(BaseModel):
    """Replace direct permission codes assigned to a user."""

    permission_codes: list[str]


class UserPermissionsView(BaseModel):
    """Direct per-user functional permission codes (additive to roles)."""

    user_id: UUID
    permission_codes: list[str]


class ResourceCatalogView(BaseModel):
    """Synced downstream resource catalog item."""

    id: UUID
    service: str
    resource_type: str
    resource_id: str
    display_name: str
    metadata_json: dict[str, Any]
    synced_at: datetime


class CatalogSyncResponse(BaseModel):
    """Result summary of a catalog synchronization run."""

    service: str
    synced_count: int


class AuditLogView(BaseModel):
    """Serialized security or administrative audit log entry."""

    id: UUID
    actor_user_id: UUID | None
    actor_username: str
    action: str
    target_type: str
    target_id: str
    detail: dict[str, Any]
    created_at: datetime


class AppUserView(BaseModel):
    """User access summary strictly scoped to a single application service."""

    id: UUID
    username: str
    email: str | None = None
    full_name: str
    organization: str | None = None
    job_title: str | None = None
    is_active: bool
    roles: list[str]
    direct_permissions: list[str]
    effective_permissions: list[str]
    resource_grants: list[ResourceGrantView]


class AppUserRolesReplaceRequest(BaseModel):
    """Replace a user's roles within a single application service."""

    role_codes: list[str] = Field(default_factory=list)


class AppUserPermissionsReplaceRequest(BaseModel):
    """Replace a user's direct permissions within a single application service."""

    permission_codes: list[str] = Field(default_factory=list)


class AppUserCreateRequest(BaseModel):
    """Create a new user strictly scoped to a single application service."""

    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=6, max_length=128)
    full_name: str = Field(default="", max_length=128)
    email: str | None = Field(default=None, max_length=255)
    organization: str | None = Field(default=None, max_length=255)
    job_title: str | None = Field(default=None, max_length=128)
    phone: str | None = Field(default=None, max_length=64)
    role_codes: list[str] = Field(default_factory=list)


class AppUserUpdateRequest(BaseModel):
    """Update a user exclusively scoped to a single application service."""

    full_name: str | None = Field(default=None, max_length=128)
    email: str | None = Field(default=None, max_length=255)
    organization: str | None = Field(default=None, max_length=255)
    job_title: str | None = Field(default=None, max_length=128)
    phone: str | None = Field(default=None, max_length=64)
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=6, max_length=128)


class AppRoleUpsertRequest(BaseModel):
    """Create or update a role strictly scoped to a single application service."""

    code: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=512)
    permission_codes: list[str] = Field(default_factory=list)


class AppUserGrantsReplaceRequest(BaseModel):
    """Replace a user's resource grants within a single application service."""

    grants: list[ResourceGrantInput] = Field(default_factory=list)


class AppUserRemoveResponse(BaseModel):
    """Summary returned when a user's access to a single app is revoked."""

    service: str
    user_id: UUID
    removed_roles: list[str]
    removed_permissions: list[str]
    removed_grants: int


class UserEffectivePermissionsView(BaseModel):
    """Breakdown of a user's role-inherited, direct, and effective permissions."""

    user_id: UUID
    username: str
    is_superuser: bool
    role_codes: list[str]
    role_permissions: list[str]
    direct_permissions: list[str]
    effective_permissions: list[str]
