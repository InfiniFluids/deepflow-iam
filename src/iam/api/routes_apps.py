"""Delegated app-scoped administration API (/api/v1/apps/{service}/...)."""

from __future__ import annotations

import re
from math import ceil
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import and_, delete, or_, select

from iam.api.deps import CurrentUserDep, SessionDep, resolve_user_context
from iam.api.schemas import (
    AppRoleUpsertRequest,
    AppUserCreateRequest,
    AppUserGrantsReplaceRequest,
    AppUserPermissionsReplaceRequest,
    AppUserRemoveResponse,
    AppUserRolesReplaceRequest,
    AppUserUpdateRequest,
    AppUserView,
    PermissionView,
    ResourceGrantInput,
    ResourceGrantView,
    RoleView,
)
from iam.audit import add_audit_log
from iam.core.contracts import PaginatedResponse, utc_now
from iam.core.security import hash_password
from iam.models import (
    PermissionRecord,
    RolePermissionRecord,
    RoleRecord,
    UserPermissionRecord,
    UserRecord,
    UserResourceGrantRecord,
    UserRoleRecord,
)

router = APIRouter(prefix="/api/v1/apps", tags=["iam-apps"])

_SERVICE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


def manage_permission_code(service: str) -> str:
    """Return the delegated IAM management permission code for an app service."""
    return f"{service}:iam:manage"


def validate_scoped_service(service: str) -> str:
    """Validate app service slug and forbid delegating the global namespace."""
    cleaned = service.strip()
    if cleaned == "global" or not _SERVICE_RE.match(cleaned):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid app service scope: {service!r}",
        )
    return cleaned


def ensure_scoped_permissions_allowed(
    service: str,
    requested_codes: list[str],
    perm_service_map: dict[str, str],
    *,
    is_superuser: bool,
) -> list[str]:
    """Validate requested direct permissions belong strictly to service."""
    unique_codes = sorted({c.strip() for c in requested_codes if c.strip()})
    missing = sorted(set(unique_codes) - set(perm_service_map))
    if missing:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown permission codes: {', '.join(missing)}",
        )
    cross_service = sorted(c for c in unique_codes if perm_service_map[c] != service)
    if cross_service:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permissions outside app scope '{service}': {', '.join(cross_service)}",
        )
    manage_code = manage_permission_code(service)
    if not is_superuser and manage_code in unique_codes:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Cannot grant delegated admin permission '{manage_code}' via app-scoped API",
        )
    return unique_codes


def ensure_scoped_roles_allowed(
    service: str,
    requested_codes: list[str],
    role_service_map: dict[str, str],
    role_perms_map: dict[str, set[str]],
    *,
    is_superuser: bool,
) -> list[str]:
    """Validate requested roles belong strictly to service and prevent escalation."""
    unique_codes = sorted({c.strip() for c in requested_codes if c.strip()})
    missing = sorted(set(unique_codes) - set(role_service_map))
    if missing:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown role codes: {', '.join(missing)}",
        )
    cross_service = sorted(c for c in unique_codes if role_service_map[c] != service)
    if cross_service:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Roles outside app scope '{service}': {', '.join(cross_service)}",
        )
    manage_code = manage_permission_code(service)
    if not is_superuser:
        escalating = sorted(c for c in unique_codes if manage_code in role_perms_map.get(c, set()))
        if escalating:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Cannot assign role containing '{manage_code}' via app-scoped API: "
                    f"{', '.join(escalating)}"
                ),
            )
    return unique_codes


def ensure_scoped_grants_allowed(service: str, grants: list[ResourceGrantInput]) -> None:
    """Reject any resource grant targeting a service outside the scoped app."""
    cross_service = sorted({g.service.strip() for g in grants if g.service.strip() != service})
    if cross_service:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Resource grants outside app scope '{service}': {', '.join(cross_service)}",
        )


def ensure_user_exclusive_to_service(
    service: str,
    *,
    target_is_superuser: bool,
    external_services: set[str],
) -> None:
    """Block app-scoped identity mutations on superusers or multi-app/global accounts."""
    if target_is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot modify a global superuser via app-scoped API",
        )
    others = sorted(s for s in external_services if s != service)
    if others:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"User belongs to other service scopes ({', '.join(others)}); "
                f"only '{service}' role bindings or revocation may be managed here"
            ),
        )


async def _authorize_app_admin(
    session: SessionDep,
    caller: UserRecord,
    service: str,
) -> str:
    scoped_service = validate_scoped_service(service)
    if caller.is_superuser:
        return scoped_service
    _, effective_perms, _ = await resolve_user_context(session, caller)
    manage_code = manage_permission_code(scoped_service)
    if manage_code not in effective_perms:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Missing delegated admin permission: {manage_code}",
        )
    return scoped_service


async def _load_role_perms(
    session: SessionDep,
    roles: list[RoleRecord],
) -> dict[UUID, list[str]]:
    if not roles:
        return {}
    role_ids = [r.id for r in roles]
    rows = (
        await session.execute(
            select(RolePermissionRecord.role_id, PermissionRecord.code)
            .join(PermissionRecord, PermissionRecord.id == RolePermissionRecord.permission_id)
            .where(RolePermissionRecord.role_id.in_(role_ids))
            .order_by(PermissionRecord.code.asc())
        )
    ).all()
    mapping: dict[UUID, list[str]] = {rid: [] for rid in role_ids}
    for rid, code in rows:
        mapping.setdefault(rid, []).append(code)
    return mapping


async def _build_app_user_view(
    session: SessionDep,
    user: UserRecord,
    service: str,
) -> AppUserView:
    scoped_roles = list(
        (
            await session.scalars(
                select(RoleRecord)
                .join(UserRoleRecord, UserRoleRecord.role_id == RoleRecord.id)
                .where(
                    UserRoleRecord.user_id == user.id,
                    RoleRecord.service == service,
                )
                .order_by(RoleRecord.code.asc())
            )
        ).all()
    )
    direct_perms = list(
        (
            await session.scalars(
                select(PermissionRecord.code)
                .join(
                    UserPermissionRecord,
                    UserPermissionRecord.permission_id == PermissionRecord.id,
                )
                .where(
                    UserPermissionRecord.user_id == user.id,
                    PermissionRecord.service == service,
                )
                .order_by(PermissionRecord.code.asc())
            )
        ).all()
    )
    all_user_role_ids = list(
        (
            await session.scalars(
                select(UserRoleRecord.role_id).where(UserRoleRecord.user_id == user.id)
            )
        ).all()
    )
    inherited_perms: set[str] = set()
    if all_user_role_ids:
        inherited_rows = (
            await session.scalars(
                select(PermissionRecord.code)
                .join(
                    RolePermissionRecord,
                    RolePermissionRecord.permission_id == PermissionRecord.id,
                )
                .where(
                    RolePermissionRecord.role_id.in_(all_user_role_ids),
                    PermissionRecord.service == service,
                )
            )
        ).all()
        inherited_perms.update(inherited_rows)

    grant_rows = (
        await session.scalars(
            select(UserResourceGrantRecord)
            .where(
                UserResourceGrantRecord.user_id == user.id,
                UserResourceGrantRecord.service == service,
            )
            .order_by(
                UserResourceGrantRecord.resource_type.asc(),
                UserResourceGrantRecord.resource_id.asc(),
                UserResourceGrantRecord.action.asc(),
            )
        )
    ).all()

    return AppUserView(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        organization=user.organization,
        job_title=user.job_title,
        is_active=user.is_active,
        roles=[r.code for r in scoped_roles],
        direct_permissions=direct_perms,
        effective_permissions=sorted(inherited_perms | set(direct_perms)),
        resource_grants=[
            ResourceGrantView(
                id=g.id,
                service=g.service,
                resource_type=g.resource_type,
                resource_id=g.resource_id,
                action=g.action,
                created_at=g.created_at,
            )
            for g in grant_rows
        ],
    )


@router.get("/{service}/roles", response_model=PaginatedResponse[RoleView])
async def list_app_roles_endpoint(
    service: str,
    caller: CurrentUserDep,
    session: SessionDep,
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=100),
) -> PaginatedResponse[RoleView]:
    scoped = await _authorize_app_admin(session, caller, service)
    all_roles = list(
        (
            await session.scalars(
                select(RoleRecord)
                .where(RoleRecord.service == scoped)
                .order_by(RoleRecord.code.asc())
            )
        ).all()
    )
    total = len(all_roles)
    page_roles = all_roles[(page - 1) * size : page * size]
    perms_map = await _load_role_perms(session, page_roles)
    return PaginatedResponse[RoleView](
        data=[
            RoleView(
                id=r.id,
                code=r.code,
                name=r.name,
                service=r.service,
                description=r.description,
                permissions=perms_map.get(r.id, []),
                created_at=r.created_at,
            )
            for r in page_roles
        ],
        total=total,
        page=page,
        size=size,
        pages=ceil(total / size) if total > 0 else 0,
    )


@router.get("/{service}/permissions", response_model=PaginatedResponse[PermissionView])
async def list_app_permissions_endpoint(
    service: str,
    caller: CurrentUserDep,
    session: SessionDep,
    page: int = Query(default=1, ge=1),
    size: int = Query(default=100, ge=1, le=200),
) -> PaginatedResponse[PermissionView]:
    scoped = await _authorize_app_admin(session, caller, service)
    all_perms = list(
        (
            await session.scalars(
                select(PermissionRecord)
                .where(PermissionRecord.service == scoped)
                .order_by(PermissionRecord.code.asc())
            )
        ).all()
    )
    total = len(all_perms)
    page_perms = all_perms[(page - 1) * size : page * size]
    return PaginatedResponse[PermissionView](
        data=[
            PermissionView(
                id=p.id,
                code=p.code,
                service=p.service,
                description=p.description,
            )
            for p in page_perms
        ],
        total=total,
        page=page,
        size=size,
        pages=ceil(total / size) if total > 0 else 0,
    )


@router.get("/{service}/users", response_model=PaginatedResponse[AppUserView])
async def list_app_users_endpoint(
    service: str,
    caller: CurrentUserDep,
    session: SessionDep,
    search: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
) -> PaginatedResponse[AppUserView]:
    scoped = await _authorize_app_admin(session, caller, service)
    role_user_ids = (
        select(UserRoleRecord.user_id)
        .join(RoleRecord, RoleRecord.id == UserRoleRecord.role_id)
        .where(RoleRecord.service == scoped)
    )
    inherited_user_ids = (
        select(UserRoleRecord.user_id)
        .join(RolePermissionRecord, RolePermissionRecord.role_id == UserRoleRecord.role_id)
        .join(PermissionRecord, PermissionRecord.id == RolePermissionRecord.permission_id)
        .where(PermissionRecord.service == scoped)
    )
    direct_perm_user_ids = (
        select(UserPermissionRecord.user_id)
        .join(PermissionRecord, PermissionRecord.id == UserPermissionRecord.permission_id)
        .where(PermissionRecord.service == scoped)
    )
    grant_user_ids = select(UserResourceGrantRecord.user_id).where(
        UserResourceGrantRecord.service == scoped
    )

    stmt = select(UserRecord).where(
        or_(
            UserRecord.id.in_(role_user_ids),
            UserRecord.id.in_(inherited_user_ids),
            UserRecord.id.in_(direct_perm_user_ids),
            UserRecord.id.in_(grant_user_ids),
        )
    )
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                UserRecord.username.ilike(pattern),
                UserRecord.full_name.ilike(pattern),
                UserRecord.email.ilike(pattern),
            )
        )
    users = list((await session.scalars(stmt.order_by(UserRecord.username.asc()))).all())
    total = len(users)
    page_users = users[(page - 1) * size : page * size]
    views = [await _build_app_user_view(session, u, scoped) for u in page_users]
    return PaginatedResponse[AppUserView](
        data=views,
        total=total,
        page=page,
        size=size,
        pages=ceil(total / size) if total > 0 else 0,
    )


@router.put("/{service}/users/{user_id}/roles", response_model=AppUserView)
async def replace_app_user_roles_endpoint(
    service: str,
    user_id: UUID,
    payload: AppUserRolesReplaceRequest,
    caller: CurrentUserDep,
    session: SessionDep,
) -> AppUserView:
    scoped = await _authorize_app_admin(session, caller, service)
    user = await session.get(UserRecord, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    unique_codes = sorted({c.strip() for c in payload.role_codes if c.strip()})
    all_roles = list(
        (
            await session.scalars(
                select(RoleRecord).where(RoleRecord.code.in_(unique_codes))
            )
        ).all()
        if unique_codes
        else []
    )
    role_perms_by_id = await _load_role_perms(session, all_roles)
    role_service_map = {r.code: r.service for r in all_roles}
    role_perms_map = {r.code: set(role_perms_by_id.get(r.id, [])) for r in all_roles}

    validated_codes = ensure_scoped_roles_allowed(
        scoped,
        unique_codes,
        role_service_map,
        role_perms_map,
        is_superuser=caller.is_superuser,
    )
    selected_roles = {r.code: r for r in all_roles if r.code in validated_codes}

    existing_scoped_roles = list(
        (
            await session.scalars(
                select(RoleRecord)
                .join(UserRoleRecord, UserRoleRecord.role_id == RoleRecord.id)
                .where(
                    UserRoleRecord.user_id == user_id,
                    RoleRecord.service == scoped,
                )
            )
        ).all()
    )
    existing_scoped_ids = [r.id for r in existing_scoped_roles]
    manage_code = manage_permission_code(scoped)
    if not caller.is_superuser and existing_scoped_ids:
        existing_perms = await _load_role_perms(session, existing_scoped_roles)
        protected_roles = sorted(
            r.code for r in existing_scoped_roles if manage_code in existing_perms.get(r.id, [])
        )
        if protected_roles and not set(protected_roles).issubset(set(validated_codes)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Cannot revoke delegated admin role(s): {', '.join(protected_roles)}",
            )

    if existing_scoped_ids:
        await session.execute(
            delete(UserRoleRecord).where(
                and_(
                    UserRoleRecord.user_id == user_id,
                    UserRoleRecord.role_id.in_(existing_scoped_ids),
                )
            )
        )
    for code in validated_codes:
        session.add(UserRoleRecord(user_id=user_id, role_id=selected_roles[code].id))

    add_audit_log(
        session,
        actor_user_id=caller.id,
        actor_username=caller.username,
        action="app.user.roles.replace",
        target_type="user",
        target_id=str(user_id),
        detail={
            "service": scoped,
            "before": sorted(r.code for r in existing_scoped_roles),
            "after": validated_codes,
        },
    )
    await session.commit()
    return await _build_app_user_view(session, user, scoped)


@router.put("/{service}/users/{user_id}/permissions", response_model=AppUserView)
async def replace_app_user_permissions_endpoint(
    service: str,
    user_id: UUID,
    payload: AppUserPermissionsReplaceRequest,
    caller: CurrentUserDep,
    session: SessionDep,
) -> AppUserView:
    scoped = await _authorize_app_admin(session, caller, service)
    user = await session.get(UserRecord, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    unique_codes = sorted({c.strip() for c in payload.permission_codes if c.strip()})
    perm_rows = list(
        (
            await session.scalars(
                select(PermissionRecord).where(PermissionRecord.code.in_(unique_codes))
            )
        ).all()
        if unique_codes
        else []
    )
    perm_service_map = {p.code: p.service for p in perm_rows}
    validated_codes = ensure_scoped_permissions_allowed(
        scoped,
        unique_codes,
        perm_service_map,
        is_superuser=caller.is_superuser,
    )
    selected_perms = {p.code: p for p in perm_rows if p.code in validated_codes}

    existing_scoped_perms = list(
        (
            await session.scalars(
                select(PermissionRecord)
                .join(
                    UserPermissionRecord,
                    UserPermissionRecord.permission_id == PermissionRecord.id,
                )
                .where(
                    UserPermissionRecord.user_id == user_id,
                    PermissionRecord.service == scoped,
                )
            )
        ).all()
    )
    manage_code = manage_permission_code(scoped)
    existing_codes = sorted(p.code for p in existing_scoped_perms)
    if (
        not caller.is_superuser
        and manage_code in existing_codes
        and manage_code not in validated_codes
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Cannot revoke delegated admin permission '{manage_code}' via app-scoped API",
        )

    existing_ids = [p.id for p in existing_scoped_perms]
    if existing_ids:
        await session.execute(
            delete(UserPermissionRecord).where(
                and_(
                    UserPermissionRecord.user_id == user_id,
                    UserPermissionRecord.permission_id.in_(existing_ids),
                )
            )
        )
    for code in validated_codes:
        session.add(UserPermissionRecord(user_id=user_id, permission_id=selected_perms[code].id))

    add_audit_log(
        session,
        actor_user_id=caller.id,
        actor_username=caller.username,
        action="app.user.permissions.replace",
        target_type="user",
        target_id=str(user_id),
        detail={
            "service": scoped,
            "before": existing_codes,
            "after": validated_codes,
        },
    )
    await session.commit()
    return await _build_app_user_view(session, user, scoped)


@router.put("/{service}/users/{user_id}/grants", response_model=AppUserView)
async def replace_app_user_grants_endpoint(
    service: str,
    user_id: UUID,
    payload: AppUserGrantsReplaceRequest,
    caller: CurrentUserDep,
    session: SessionDep,
) -> AppUserView:
    scoped = await _authorize_app_admin(session, caller, service)
    user = await session.get(UserRecord, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    ensure_scoped_grants_allowed(scoped, payload.grants)

    existing_grants = list(
        (
            await session.scalars(
                select(UserResourceGrantRecord).where(
                    UserResourceGrantRecord.user_id == user_id,
                    UserResourceGrantRecord.service == scoped,
                )
            )
        ).all()
    )
    await session.execute(
        delete(UserResourceGrantRecord).where(
            and_(
                UserResourceGrantRecord.user_id == user_id,
                UserResourceGrantRecord.service == scoped,
            )
        )
    )
    dedup: dict[tuple[str, str, str, str], ResourceGrantInput] = {}
    for g in payload.grants:
        key = (scoped, g.resource_type.strip(), g.resource_id.strip(), g.action.strip())
        dedup[key] = g
    for svc, rtype, rid, act in sorted(dedup):
        session.add(
            UserResourceGrantRecord(
                user_id=user_id,
                service=svc,
                resource_type=rtype,
                resource_id=rid,
                action=act,
            )
        )

    add_audit_log(
        session,
        actor_user_id=caller.id,
        actor_username=caller.username,
        action="app.user.grants.replace",
        target_type="user",
        target_id=str(user_id),
        detail={
            "service": scoped,
            "before_count": len(existing_grants),
            "after_count": len(dedup),
        },
    )
    await session.commit()
    return await _build_app_user_view(session, user, scoped)


@router.delete("/{service}/users/{user_id}", response_model=AppUserRemoveResponse)
async def remove_app_user_endpoint(
    service: str,
    user_id: UUID,
    caller: CurrentUserDep,
    session: SessionDep,
) -> AppUserRemoveResponse:
    scoped = await _authorize_app_admin(session, caller, service)
    user = await session.get(UserRecord, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    scoped_roles = list(
        (
            await session.scalars(
                select(RoleRecord)
                .join(UserRoleRecord, UserRoleRecord.role_id == RoleRecord.id)
                .where(
                    UserRoleRecord.user_id == user_id,
                    RoleRecord.service == scoped,
                )
            )
        ).all()
    )
    scoped_perms = list(
        (
            await session.scalars(
                select(PermissionRecord)
                .join(
                    UserPermissionRecord,
                    UserPermissionRecord.permission_id == PermissionRecord.id,
                )
                .where(
                    UserPermissionRecord.user_id == user_id,
                    PermissionRecord.service == scoped,
                )
            )
        ).all()
    )
    scoped_grants = list(
        (
            await session.scalars(
                select(UserResourceGrantRecord).where(
                    UserResourceGrantRecord.user_id == user_id,
                    UserResourceGrantRecord.service == scoped,
                )
            )
        ).all()
    )

    manage_code = manage_permission_code(scoped)
    if not caller.is_superuser:
        if any(p.code == manage_code for p in scoped_perms):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Cannot remove user holding delegated admin permission '{manage_code}'",
            )
        role_perms = await _load_role_perms(session, scoped_roles)
        if any(manage_code in role_perms.get(r.id, []) for r in scoped_roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Cannot remove user holding delegated admin role for '{scoped}'",
            )

    if scoped_roles:
        await session.execute(
            delete(UserRoleRecord).where(
                and_(
                    UserRoleRecord.user_id == user_id,
                    UserRoleRecord.role_id.in_([r.id for r in scoped_roles]),
                )
            )
        )
    if scoped_perms:
        await session.execute(
            delete(UserPermissionRecord).where(
                and_(
                    UserPermissionRecord.user_id == user_id,
                    UserPermissionRecord.permission_id.in_([p.id for p in scoped_perms]),
                )
            )
        )
    if scoped_grants:
        await session.execute(
            delete(UserResourceGrantRecord).where(
                and_(
                    UserResourceGrantRecord.user_id == user_id,
                    UserResourceGrantRecord.service == scoped,
                )
            )
        )

    removed_role_codes = sorted(r.code for r in scoped_roles)
    removed_perm_codes = sorted(p.code for p in scoped_perms)
    add_audit_log(
        session,
        actor_user_id=caller.id,
        actor_username=caller.username,
        action="app.user.remove",
        target_type="user",
        target_id=str(user_id),
        detail={
            "service": scoped,
            "removed_roles": removed_role_codes,
            "removed_permissions": removed_perm_codes,
            "removed_grants": len(scoped_grants),
        },
    )
    await session.commit()
    return AppUserRemoveResponse(
        service=scoped,
        user_id=user_id,
        removed_roles=removed_role_codes,
        removed_permissions=removed_perm_codes,
        removed_grants=len(scoped_grants),
    )


async def _collect_user_services(session: SessionDep, user_id: UUID) -> set[str]:
    role_services = (
        await session.scalars(
            select(RoleRecord.service)
            .join(UserRoleRecord, UserRoleRecord.role_id == RoleRecord.id)
            .where(UserRoleRecord.user_id == user_id)
        )
    ).all()
    perm_services = (
        await session.scalars(
            select(PermissionRecord.service)
            .join(UserPermissionRecord, UserPermissionRecord.permission_id == PermissionRecord.id)
            .where(UserPermissionRecord.user_id == user_id)
        )
    ).all()
    grant_services = (
        await session.scalars(
            select(UserResourceGrantRecord.service).where(
                UserResourceGrantRecord.user_id == user_id
            )
        )
    ).all()
    return set(role_services) | set(perm_services) | set(grant_services)


@router.post("/{service}/users", response_model=AppUserView, status_code=status.HTTP_201_CREATED)
async def create_app_user(
    service: str,
    payload: AppUserCreateRequest,
    caller: CurrentUserDep,
    session: SessionDep,
) -> AppUserView:
    scoped = await _authorize_app_admin(session, caller, service)
    username = payload.username.strip()
    existing = await session.scalar(select(UserRecord).where(UserRecord.username == username))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{username}' already exists in deepflow-iam",
        )

    all_roles = list((await session.scalars(select(RoleRecord))).all())
    role_by_code = {r.code: r for r in all_roles}
    role_service_map = {r.code: r.service for r in all_roles}
    role_perms_by_id = await _load_role_perms(session, all_roles)
    role_perms_map = {r.code: set(role_perms_by_id.get(r.id, [])) for r in all_roles}

    validated_roles = ensure_scoped_roles_allowed(
        scoped,
        payload.role_codes,
        role_service_map,
        role_perms_map,
        is_superuser=caller.is_superuser,
    )

    now = utc_now()
    user = UserRecord(
        username=username,
        email=payload.email.strip() if payload.email else None,
        full_name=payload.full_name.strip(),
        organization=payload.organization.strip() if payload.organization else None,
        job_title=payload.job_title.strip() if payload.job_title else None,
        phone=payload.phone.strip() if payload.phone else None,
        password_hash=hash_password(payload.password),
        is_active=True,
        is_superuser=False,
        created_at=now,
        updated_at=now,
    )
    session.add(user)
    await session.flush()

    for code in validated_roles:
        session.add(UserRoleRecord(user_id=user.id, role_id=role_by_code[code].id))

    add_audit_log(
        session,
        actor_user_id=caller.id,
        actor_username=caller.username,
        action="app.user.create",
        target_type="user",
        target_id=str(user.id),
        detail={"service": scoped, "username": username, "roles": validated_roles},
    )
    await session.commit()
    return await _build_app_user_view(session, user, scoped)


@router.patch("/{service}/users/{user_id}", response_model=AppUserView)
async def update_app_user(
    service: str,
    user_id: UUID,
    payload: AppUserUpdateRequest,
    caller: CurrentUserDep,
    session: SessionDep,
) -> AppUserView:
    scoped = await _authorize_app_admin(session, caller, service)
    user = await session.get(UserRecord, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    user_services = await _collect_user_services(session, user.id)
    ensure_user_exclusive_to_service(
        scoped,
        target_is_superuser=user.is_superuser,
        external_services=user_services,
    )

    changed: list[str] = []
    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
        changed.append("full_name")
    if payload.email is not None:
        user.email = payload.email.strip() or None
        changed.append("email")
    if payload.organization is not None:
        user.organization = payload.organization.strip() or None
        changed.append("organization")
    if payload.job_title is not None:
        user.job_title = payload.job_title.strip() or None
        changed.append("job_title")
    if payload.phone is not None:
        user.phone = payload.phone.strip() or None
        changed.append("phone")
    if payload.is_active is not None:
        user.is_active = payload.is_active
        changed.append("is_active")
    if payload.password is not None:
        user.password_hash = hash_password(payload.password)
        changed.append("password")

    user.updated_at = utc_now()
    add_audit_log(
        session,
        actor_user_id=caller.id,
        actor_username=caller.username,
        action="app.user.update",
        target_type="user",
        target_id=str(user.id),
        detail={"service": scoped, "fields": changed},
    )
    await session.commit()
    return await _build_app_user_view(session, user, scoped)


@router.post("/{service}/roles", response_model=RoleView, status_code=status.HTTP_201_CREATED)
async def create_app_role(
    service: str,
    payload: AppRoleUpsertRequest,
    caller: CurrentUserDep,
    session: SessionDep,
) -> RoleView:
    scoped = await _authorize_app_admin(session, caller, service)
    code = payload.code.strip()
    existing = await session.scalar(select(RoleRecord).where(RoleRecord.code == code))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Role code '{code}' already exists",
        )

    all_perms = list((await session.scalars(select(PermissionRecord))).all())
    perm_by_code = {p.code: p for p in all_perms}
    perm_service_map = {p.code: p.service for p in all_perms}
    validated_perms = ensure_scoped_permissions_allowed(
        scoped,
        payload.permission_codes,
        perm_service_map,
        is_superuser=caller.is_superuser,
    )

    role = RoleRecord(
        code=code,
        name=payload.name.strip(),
        service=scoped,
        description=payload.description.strip(),
        created_at=utc_now(),
    )
    session.add(role)
    await session.flush()
    for p_code in validated_perms:
        session.add(RolePermissionRecord(role_id=role.id, permission_id=perm_by_code[p_code].id))

    add_audit_log(
        session,
        actor_user_id=caller.id,
        actor_username=caller.username,
        action="app.role.create",
        target_type="role",
        target_id=str(role.id),
        detail={"service": scoped, "code": code, "permissions": validated_perms},
    )
    await session.commit()
    return RoleView(
        id=role.id,
        code=role.code,
        name=role.name,
        service=role.service,
        description=role.description,
        permissions=validated_perms,
    )


@router.put("/{service}/roles/{role_id}", response_model=RoleView)
async def update_app_role(
    service: str,
    role_id: UUID,
    payload: AppRoleUpsertRequest,
    caller: CurrentUserDep,
    session: SessionDep,
) -> RoleView:
    scoped = await _authorize_app_admin(session, caller, service)
    role = await session.get(RoleRecord, role_id)
    if role is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Role not found")
    if role.service != scoped:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Cannot modify role outside app scope '{scoped}'",
        )

    all_perms = list((await session.scalars(select(PermissionRecord))).all())
    perm_by_code = {p.code: p for p in all_perms}
    perm_service_map = {p.code: p.service for p in all_perms}
    validated_perms = ensure_scoped_permissions_allowed(
        scoped,
        payload.permission_codes,
        perm_service_map,
        is_superuser=caller.is_superuser,
    )

    role.name = payload.name.strip()
    role.description = payload.description.strip()
    await session.execute(
        delete(RolePermissionRecord).where(RolePermissionRecord.role_id == role.id)
    )
    for p_code in validated_perms:
        session.add(RolePermissionRecord(role_id=role.id, permission_id=perm_by_code[p_code].id))

    add_audit_log(
        session,
        actor_user_id=caller.id,
        actor_username=caller.username,
        action="app.role.update",
        target_type="role",
        target_id=str(role.id),
        detail={"service": scoped, "code": role.code, "permissions": validated_perms},
    )
    await session.commit()
    return RoleView(
        id=role.id,
        code=role.code,
        name=role.name,
        service=role.service,
        description=role.description,
        permissions=validated_perms,
    )


@router.delete("/{service}/roles/{role_id}")
async def delete_app_role(
    service: str,
    role_id: UUID,
    caller: CurrentUserDep,
    session: SessionDep,
) -> dict[str, bool]:
    scoped = await _authorize_app_admin(session, caller, service)
    role = await session.get(RoleRecord, role_id)
    if role is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Role not found")
    if role.service != scoped:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Cannot delete role outside app scope '{scoped}'",
        )
    role_perms = await _load_role_perms(session, [role])
    if not caller.is_superuser and manage_permission_code(scoped) in role_perms.get(role.id, []):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Cannot delete delegated admin role for '{scoped}'",
        )
    await session.delete(role)
    add_audit_log(
        session,
        actor_user_id=caller.id,
        actor_username=caller.username,
        action="app.role.delete",
        target_type="role",
        target_id=str(role_id),
        detail={"service": scoped, "code": role.code},
    )
    await session.commit()
    return {"deleted": True}
