"""FastAPI dependencies for DB sessions, JWT extraction, and authorization helpers."""

from typing import Annotated
from uuid import UUID

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from iam.api.schemas import ResourceGrantView, UserView
from iam.core.config import get_settings
from iam.core.db import get_session
from iam.core.security import decode_token
from iam.models import (
    PermissionRecord,
    RolePermissionRecord,
    RoleRecord,
    UserPermissionRecord,
    UserRecord,
    UserResourceGrantRecord,
    UserRoleRecord,
)

SessionDep = Annotated[AsyncSession, Depends(get_session)]
_bearer = HTTPBearer(auto_error=False)


async def resolve_user_context(
    session: AsyncSession,
    user: UserRecord,
) -> tuple[UserView, list[str], list[ResourceGrantView]]:
    """Load a user's roles, effective permission codes, and resource grants."""
    role_rows = (
        await session.scalars(
            select(RoleRecord)
            .join(UserRoleRecord, UserRoleRecord.role_id == RoleRecord.id)
            .where(UserRoleRecord.user_id == user.id)
            .order_by(RoleRecord.code.asc())
        )
    ).all()
    role_codes = [r.code for r in role_rows]

    if user.is_superuser:
        perm_rows = (
            await session.scalars(
                select(PermissionRecord).order_by(PermissionRecord.code.asc())
            )
        ).all()
        perm_codes = [p.code for p in perm_rows]
    elif role_rows:
        role_ids = [r.id for r in role_rows]
        role_perm_rows = (
            await session.scalars(
                select(PermissionRecord)
                .join(
                    RolePermissionRecord,
                    RolePermissionRecord.permission_id == PermissionRecord.id,
                )
                .where(RolePermissionRecord.role_id.in_(role_ids))
            )
        ).all()
        direct_perm_rows = (
            await session.scalars(
                select(PermissionRecord)
                .join(
                    UserPermissionRecord,
                    UserPermissionRecord.permission_id == PermissionRecord.id,
                )
                .where(UserPermissionRecord.user_id == user.id)
            )
        ).all()
        perm_codes = sorted({p.code for p in (*role_perm_rows, *direct_perm_rows)})
    else:
        direct_perm_rows = (
            await session.scalars(
                select(PermissionRecord)
                .join(
                    UserPermissionRecord,
                    UserPermissionRecord.permission_id == PermissionRecord.id,
                )
                .where(UserPermissionRecord.user_id == user.id)
            )
        ).all()
        perm_codes = sorted({p.code for p in direct_perm_rows})

    grant_rows = (
        await session.scalars(
            select(UserResourceGrantRecord)
            .where(UserResourceGrantRecord.user_id == user.id)
            .order_by(
                UserResourceGrantRecord.service.asc(),
                UserResourceGrantRecord.resource_type.asc(),
                UserResourceGrantRecord.resource_id.asc(),
                UserResourceGrantRecord.action.asc(),
            )
        )
    ).all()
    grants = [
        ResourceGrantView(
            id=g.id,
            service=g.service,
            resource_type=g.resource_type,
            resource_id=g.resource_id,
            action=g.action,
            created_at=g.created_at,
        )
        for g in grant_rows
    ]

    user_view = UserView(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        organization=user.organization,
        job_title=user.job_title,
        phone=user.phone,
        notes=user.notes,
        is_active=user.is_active,
        is_superuser=user.is_superuser,
        roles=role_codes,
        created_at=user.created_at,
        updated_at=user.updated_at,
    )
    return user_view, perm_codes, grants


async def get_current_user(
    request: Request,
    session: SessionDep,
    creds: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> UserRecord:
    """Authenticate caller from Bearer JWT or same-origin HttpOnly access cookie."""
    token: str | None = creds.credentials if creds is not None else None
    if token is None:
        if request.headers.get("sec-fetch-site") == "cross-site":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-site cookie request denied",
            )
        token = request.cookies.get(get_settings().cookie_access_name)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication token",
        )
    try:
        payload = decode_token(token, expected_type="access")
        user_id = UUID(str(payload["sub"]))
    except (jwt.InvalidTokenError, KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        ) from exc

    user = await session.get(UserRecord, user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User inactive or not found",
        )
    return user


CurrentUserDep = Annotated[UserRecord, Depends(get_current_user)]


async def require_superuser(user: CurrentUserDep) -> UserRecord:
    """Require superuser privilege for IAM administrative endpoints."""
    if not user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required",
        )
    return user


AdminUserDep = Annotated[UserRecord, Depends(require_superuser)]
