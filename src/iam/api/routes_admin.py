"""Administrative routes for users, roles, permissions, catalog, and Turbine sync."""

from math import ceil
from uuid import UUID

import httpx
from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import delete, func, or_, select

from iam.api.deps import AdminUserDep, SessionDep, resolve_user_context
from iam.api.schemas import (
    AuditLogView,
    CatalogSyncResponse,
    PermissionCreateRequest,
    PermissionView,
    ResourceCatalogView,
    ResourceGrantView,
    RoleCreateRequest,
    RolePermissionsReplaceRequest,
    RoleView,
    UserCreateRequest,
    UserEffectivePermissionsView,
    UserGrantsReplaceRequest,
    UserPatchRequest,
    UserPermissionsReplaceRequest,
    UserPermissionsView,
    UserRolesReplaceRequest,
    UserView,
)
from iam.audit import add_audit_log
from iam.core.contracts import PaginatedResponse, utc_now
from iam.core.security import hash_password
from iam.models import (
    AuditLogRecord,
    PermissionRecord,
    ResourceCatalogRecord,
    RolePermissionRecord,
    RoleRecord,
    UserPermissionRecord,
    UserRecord,
    UserResourceGrantRecord,
    UserRoleRecord,
)
from iam.sync_turbine import sync_turbine_lakes

router = APIRouter(prefix="/api/v1", tags=["iam-admin"])


async def _load_role_view(session: SessionDep, role: RoleRecord) -> RoleView:
    perm_rows = (
        await session.scalars(
            select(PermissionRecord)
            .join(RolePermissionRecord, RolePermissionRecord.permission_id == PermissionRecord.id)
            .where(RolePermissionRecord.role_id == role.id)
            .order_by(PermissionRecord.code.asc())
        )
    ).all()
    return RoleView(
        id=role.id,
        code=role.code,
        name=role.name,
        service=role.service,
        description=role.description,
        permissions=[p.code for p in perm_rows],
        created_at=role.created_at,
    )


@router.get("/users", response_model=PaginatedResponse[UserView])
async def list_users_endpoint(
    _admin: AdminUserDep,
    session: SessionDep,
    search: str | None = Query(default=None),
    is_active: bool | None = Query(default=None),
    is_superuser: bool | None = Query(default=None),
    role_code: str | None = Query(default=None),
    service: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=100),
) -> PaginatedResponse[UserView]:
    stmt = select(UserRecord)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                UserRecord.username.ilike(pattern),
                UserRecord.full_name.ilike(pattern),
                UserRecord.email.ilike(pattern),
            )
        )
    if is_active is not None:
        stmt = stmt.where(UserRecord.is_active == is_active)
    if is_superuser is not None:
        stmt = stmt.where(UserRecord.is_superuser == is_superuser)
    if role_code and role_code.strip():
        rc_users = (
            select(UserRoleRecord.user_id)
            .join(RoleRecord, RoleRecord.id == UserRoleRecord.role_id)
            .where(RoleRecord.code == role_code.strip())
        )
        stmt = stmt.where(UserRecord.id.in_(rc_users))
    if service and service.strip():
        svc = service.strip()
        svc_role_users = (
            select(UserRoleRecord.user_id)
            .join(RoleRecord, RoleRecord.id == UserRoleRecord.role_id)
            .where(RoleRecord.service == svc)
        )
        svc_inherited_users = (
            select(UserRoleRecord.user_id)
            .join(RolePermissionRecord, RolePermissionRecord.role_id == UserRoleRecord.role_id)
            .join(PermissionRecord, PermissionRecord.id == RolePermissionRecord.permission_id)
            .where(PermissionRecord.service == svc)
        )
        svc_direct_users = (
            select(UserPermissionRecord.user_id)
            .join(PermissionRecord, PermissionRecord.id == UserPermissionRecord.permission_id)
            .where(PermissionRecord.service == svc)
        )
        svc_grant_users = select(UserResourceGrantRecord.user_id).where(
            UserResourceGrantRecord.service == svc
        )
        stmt = stmt.where(
            or_(
                UserRecord.id.in_(svc_role_users),
                UserRecord.id.in_(svc_inherited_users),
                UserRecord.id.in_(svc_direct_users),
                UserRecord.id.in_(svc_grant_users),
            )
        )

    count_stmt = select(func.count()).select_from(stmt.subquery())
    total = await session.scalar(count_stmt) or 0
    rows = (
        await session.scalars(
            stmt.order_by(UserRecord.username.asc())
            .offset((page - 1) * size)
            .limit(size)
        )
    ).all()
    views: list[UserView] = []
    for row in rows:
        user_view, _, _ = await resolve_user_context(session, row)
        views.append(user_view)
    pages = ceil(total / size) if total > 0 else 0
    return PaginatedResponse[UserView](
        data=views,
        total=total,
        page=page,
        size=size,
        pages=pages,
    )


@router.post("/users", response_model=UserView, status_code=status.HTTP_201_CREATED)
async def create_user_endpoint(
    payload: UserCreateRequest,
    admin: AdminUserDep,
    session: SessionDep,
) -> UserView:
    existing = await session.scalar(
        select(UserRecord).where(UserRecord.username == payload.username)
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists",
        )
    now = utc_now()
    user = UserRecord(
        username=payload.username,
        email=payload.email,
        full_name=payload.full_name,
        organization=payload.organization,
        job_title=payload.job_title,
        phone=payload.phone,
        notes=payload.notes,
        password_hash=hash_password(payload.password),
        is_active=payload.is_active,
        is_superuser=payload.is_superuser,
        created_at=now,
        updated_at=now,
    )
    session.add(user)
    await session.flush()

    if payload.role_codes:
        roles = (
            await session.scalars(
                select(RoleRecord).where(RoleRecord.code.in_(payload.role_codes))
            )
        ).all()
        found_codes = {r.code for r in roles}
        missing = sorted(set(payload.role_codes) - found_codes)
        if missing:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Unknown role codes: {', '.join(missing)}",
            )
        for role in roles:
            session.add(UserRoleRecord(user_id=user.id, role_id=role.id))

    add_audit_log(
        session,
        actor_user_id=admin.id,
        actor_username=admin.username,
        action="user.create",
        target_type="user",
        target_id=str(user.id),
        detail={"username": user.username, "roles": payload.role_codes},
    )
    await session.commit()
    await session.refresh(user)
    user_view, _, _ = await resolve_user_context(session, user)
    return user_view


@router.patch("/users/{user_id}", response_model=UserView)
async def patch_user_endpoint(
    user_id: UUID,
    payload: UserPatchRequest,
    admin: AdminUserDep,
    session: SessionDep,
) -> UserView:
    user = await session.get(UserRecord, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if payload.email is not None:
        user.email = payload.email
    if payload.full_name is not None:
        user.full_name = payload.full_name
    if payload.organization is not None:
        user.organization = payload.organization
    if payload.job_title is not None:
        user.job_title = payload.job_title
    if payload.phone is not None:
        user.phone = payload.phone
    if payload.notes is not None:
        user.notes = payload.notes
    if payload.password is not None:
        user.password_hash = hash_password(payload.password)
    if payload.is_active is not None:
        user.is_active = payload.is_active
    if payload.is_superuser is not None:
        user.is_superuser = payload.is_superuser
    user.updated_at = utc_now()
    add_audit_log(
        session,
        actor_user_id=admin.id,
        actor_username=admin.username,
        action="user.patch",
        target_type="user",
        target_id=str(user.id),
        detail={
            "is_active": user.is_active,
            "is_superuser": user.is_superuser,
            "password_reset": payload.password is not None,
        },
    )
    await session.commit()
    await session.refresh(user)
    user_view, _, _ = await resolve_user_context(session, user)
    return user_view


@router.put("/users/{user_id}/roles", response_model=UserView)
async def replace_user_roles_endpoint(
    user_id: UUID,
    payload: UserRolesReplaceRequest,
    admin: AdminUserDep,
    session: SessionDep,
) -> UserView:
    user = await session.get(UserRecord, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    roles = []
    if payload.role_codes:
        roles = (
            await session.scalars(
                select(RoleRecord).where(RoleRecord.code.in_(payload.role_codes))
            )
        ).all()
        missing = sorted(set(payload.role_codes) - {r.code for r in roles})
        if missing:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Unknown role codes: {', '.join(missing)}",
            )

    await session.execute(delete(UserRoleRecord).where(UserRoleRecord.user_id == user_id))
    for role in roles:
        session.add(UserRoleRecord(user_id=user_id, role_id=role.id))
    user.updated_at = utc_now()
    add_audit_log(
        session,
        actor_user_id=admin.id,
        actor_username=admin.username,
        action="user.roles.replace",
        target_type="user",
        target_id=str(user_id),
        detail={"role_codes": payload.role_codes},
    )
    await session.commit()
    await session.refresh(user)
    user_view, _, _ = await resolve_user_context(session, user)
    return user_view


@router.get("/users/{user_id}/grants", response_model=PaginatedResponse[ResourceGrantView])
async def list_user_grants_endpoint(
    user_id: UUID,
    _admin: AdminUserDep,
    session: SessionDep,
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
) -> PaginatedResponse[ResourceGrantView]:
    user = await session.get(UserRecord, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    total = (
        await session.scalar(
            select(func.count())
            .select_from(UserResourceGrantRecord)
            .where(UserResourceGrantRecord.user_id == user_id)
        )
        or 0
    )
    rows = (
        await session.scalars(
            select(UserResourceGrantRecord)
            .where(UserResourceGrantRecord.user_id == user_id)
            .order_by(
                UserResourceGrantRecord.service.asc(),
                UserResourceGrantRecord.resource_type.asc(),
                UserResourceGrantRecord.resource_id.asc(),
                UserResourceGrantRecord.action.asc(),
            )
            .offset((page - 1) * size)
            .limit(size)
        )
    ).all()
    pages = ceil(total / size) if total > 0 else 0
    return PaginatedResponse[ResourceGrantView](
        data=[
            ResourceGrantView(
                id=g.id,
                service=g.service,
                resource_type=g.resource_type,
                resource_id=g.resource_id,
                action=g.action,
                created_at=g.created_at,
            )
            for g in rows
        ],
        total=total,
        page=page,
        size=size,
        pages=pages,
    )


@router.put("/users/{user_id}/grants", response_model=PaginatedResponse[ResourceGrantView])
async def replace_user_grants_endpoint(
    user_id: UUID,
    payload: UserGrantsReplaceRequest,
    admin: AdminUserDep,
    session: SessionDep,
) -> PaginatedResponse[ResourceGrantView]:
    user = await session.get(UserRecord, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    await session.execute(
        delete(UserResourceGrantRecord).where(UserResourceGrantRecord.user_id == user_id)
    )
    now = utc_now()
    dedup: dict[tuple[str, str, str, str], UserResourceGrantRecord] = {}
    for g in payload.grants:
        key = (g.service, g.resource_type, g.resource_id, g.action)
        if key not in dedup:
            dedup[key] = UserResourceGrantRecord(
                user_id=user_id,
                service=g.service,
                resource_type=g.resource_type,
                resource_id=g.resource_id,
                action=g.action,
                created_at=now,
            )
    records = list(dedup.values())
    session.add_all(records)
    add_audit_log(
        session,
        actor_user_id=admin.id,
        actor_username=admin.username,
        action="user.grants.replace",
        target_type="user",
        target_id=str(user_id),
        detail={"count": len(records)},
    )
    await session.commit()
    for rec in records:
        await session.refresh(rec)

    total = len(records)
    return PaginatedResponse[ResourceGrantView](
        data=[
            ResourceGrantView(
                id=rec.id,
                service=rec.service,
                resource_type=rec.resource_type,
                resource_id=rec.resource_id,
                action=rec.action,
                created_at=rec.created_at,
            )
            for rec in records
        ],
        total=total,
        page=1,
        size=max(total, 1),
        pages=1 if total > 0 else 0,
    )


@router.get("/users/{user_id}/permissions", response_model=UserPermissionsView)
async def list_user_direct_permissions_endpoint(
    user_id: UUID,
    _admin: AdminUserDep,
    session: SessionDep,
) -> UserPermissionsView:
    user = await session.get(UserRecord, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    rows = (
        await session.scalars(
            select(PermissionRecord)
            .join(
                UserPermissionRecord,
                UserPermissionRecord.permission_id == PermissionRecord.id,
            )
            .where(UserPermissionRecord.user_id == user_id)
            .order_by(PermissionRecord.code.asc())
        )
    ).all()
    return UserPermissionsView(user_id=user_id, permission_codes=[p.code for p in rows])


@router.put("/users/{user_id}/permissions", response_model=UserPermissionsView)
async def replace_user_direct_permissions_endpoint(
    user_id: UUID,
    payload: UserPermissionsReplaceRequest,
    admin: AdminUserDep,
    session: SessionDep,
) -> UserPermissionsView:
    user = await session.get(UserRecord, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    unique_codes = sorted({c.strip() for c in payload.permission_codes if c.strip()})
    perms = (
        (
            await session.scalars(
                select(PermissionRecord).where(PermissionRecord.code.in_(unique_codes))
            )
        ).all()
        if unique_codes
        else []
    )
    missing = sorted(set(unique_codes) - {p.code for p in perms})
    if missing:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown permission codes: {', '.join(missing)}",
        )
    await session.execute(
        delete(UserPermissionRecord).where(UserPermissionRecord.user_id == user_id)
    )
    for perm in perms:
        session.add(UserPermissionRecord(user_id=user_id, permission_id=perm.id))
    add_audit_log(
        session,
        actor_user_id=admin.id,
        actor_username=admin.username,
        action="user.permissions.replace",
        target_type="user",
        target_id=str(user_id),
        detail={"permission_codes": unique_codes},
    )
    await session.commit()
    return UserPermissionsView(user_id=user_id, permission_codes=unique_codes)


@router.get(
    "/users/{user_id}/effective-permissions",
    response_model=UserEffectivePermissionsView,
)
async def get_user_effective_permissions_endpoint(
    user_id: UUID,
    _admin: AdminUserDep,
    session: SessionDep,
) -> UserEffectivePermissionsView:
    user = await session.get(UserRecord, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    role_rows = (
        await session.scalars(
            select(RoleRecord)
            .join(UserRoleRecord, UserRoleRecord.role_id == RoleRecord.id)
            .where(UserRoleRecord.user_id == user_id)
            .order_by(RoleRecord.code.asc())
        )
    ).all()
    role_ids = [r.id for r in role_rows]
    role_perms: list[str] = []
    if role_ids:
        role_perms = sorted(
            {
                code
                for code in (
                    await session.scalars(
                        select(PermissionRecord.code)
                        .join(
                            RolePermissionRecord,
                            RolePermissionRecord.permission_id == PermissionRecord.id,
                        )
                        .where(RolePermissionRecord.role_id.in_(role_ids))
                    )
                ).all()
            }
        )
    direct_perms = sorted(
        {
            code
            for code in (
                await session.scalars(
                    select(PermissionRecord.code)
                    .join(
                        UserPermissionRecord,
                        UserPermissionRecord.permission_id == PermissionRecord.id,
                    )
                    .where(UserPermissionRecord.user_id == user_id)
                )
            ).all()
        }
    )
    if user.is_superuser:
        all_codes = list(
            (
                await session.scalars(
                    select(PermissionRecord.code).order_by(PermissionRecord.code.asc())
                )
            ).all()
        )
        effective = all_codes
    else:
        effective = sorted(set(role_perms) | set(direct_perms))
    return UserEffectivePermissionsView(
        user_id=user.id,
        username=user.username,
        is_superuser=user.is_superuser,
        role_codes=[r.code for r in role_rows],
        role_permissions=role_perms,
        direct_permissions=direct_perms,
        effective_permissions=effective,
    )


@router.get("/permissions", response_model=PaginatedResponse[PermissionView])
async def list_permissions_endpoint(
    _admin: AdminUserDep,
    session: SessionDep,
    service: str | None = Query(default=None),
    search: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
) -> PaginatedResponse[PermissionView]:
    stmt = select(PermissionRecord)
    if service:
        stmt = stmt.where(PermissionRecord.service == service)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                PermissionRecord.code.ilike(pattern),
                PermissionRecord.description.ilike(pattern),
            )
        )
    count_stmt = select(func.count()).select_from(stmt.subquery())
    total = await session.scalar(count_stmt) or 0
    rows = (
        await session.scalars(
            stmt.order_by(PermissionRecord.code.asc())
            .offset((page - 1) * size)
            .limit(size)
        )
    ).all()
    pages = ceil(total / size) if total > 0 else 0
    return PaginatedResponse[PermissionView](
        data=[
            PermissionView(
                id=p.id,
                code=p.code,
                service=p.service,
                description=p.description,
            )
            for p in rows
        ],
        total=total,
        page=page,
        size=size,
        pages=pages,
    )


@router.post("/permissions", response_model=PermissionView, status_code=status.HTTP_201_CREATED)
async def create_permission_endpoint(
    payload: PermissionCreateRequest,
    admin: AdminUserDep,
    session: SessionDep,
) -> PermissionView:
    existing = await session.scalar(
        select(PermissionRecord).where(PermissionRecord.code == payload.code)
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Permission code already exists",
        )
    rec = PermissionRecord(
        code=payload.code,
        service=payload.service,
        description=payload.description,
    )
    session.add(rec)
    add_audit_log(
        session,
        actor_user_id=admin.id,
        actor_username=admin.username,
        action="permission.create",
        target_type="permission",
        target_id=rec.code,
        detail={"service": rec.service},
    )
    await session.commit()
    await session.refresh(rec)
    return PermissionView(
        id=rec.id,
        code=rec.code,
        service=rec.service,
        description=rec.description,
    )


@router.get("/roles", response_model=PaginatedResponse[RoleView])
async def list_roles_endpoint(
    _admin: AdminUserDep,
    session: SessionDep,
    service: str | None = Query(default=None),
    search: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=100),
) -> PaginatedResponse[RoleView]:
    stmt = select(RoleRecord)
    if service:
        stmt = stmt.where(RoleRecord.service == service)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                RoleRecord.code.ilike(pattern),
                RoleRecord.name.ilike(pattern),
                RoleRecord.description.ilike(pattern),
            )
        )
    count_stmt = select(func.count()).select_from(stmt.subquery())
    total = await session.scalar(count_stmt) or 0
    rows = (
        await session.scalars(
            stmt.order_by(RoleRecord.code.asc())
            .offset((page - 1) * size)
            .limit(size)
        )
    ).all()
    views = [await _load_role_view(session, r) for r in rows]
    pages = ceil(total / size) if total > 0 else 0
    return PaginatedResponse[RoleView](
        data=views,
        total=total,
        page=page,
        size=size,
        pages=pages,
    )


@router.post("/roles", response_model=RoleView, status_code=status.HTTP_201_CREATED)
async def create_role_endpoint(
    payload: RoleCreateRequest,
    admin: AdminUserDep,
    session: SessionDep,
) -> RoleView:
    existing = await session.scalar(select(RoleRecord).where(RoleRecord.code == payload.code))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Role code already exists",
        )
    role = RoleRecord(
        code=payload.code,
        name=payload.name,
        service=payload.service,
        description=payload.description,
        created_at=utc_now(),
    )
    session.add(role)
    await session.flush()

    if payload.permission_codes:
        perms = (
            await session.scalars(
                select(PermissionRecord).where(PermissionRecord.code.in_(payload.permission_codes))
            )
        ).all()
        missing = sorted(set(payload.permission_codes) - {p.code for p in perms})
        if missing:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Unknown permission codes: {', '.join(missing)}",
            )
        for perm in perms:
            session.add(RolePermissionRecord(role_id=role.id, permission_id=perm.id))

    add_audit_log(
        session,
        actor_user_id=admin.id,
        actor_username=admin.username,
        action="role.create",
        target_type="role",
        target_id=role.code,
        detail={"permissions": payload.permission_codes},
    )
    await session.commit()
    await session.refresh(role)
    return await _load_role_view(session, role)


@router.put("/roles/{role_id}/permissions", response_model=RoleView)
async def replace_role_permissions_endpoint(
    role_id: UUID,
    payload: RolePermissionsReplaceRequest,
    admin: AdminUserDep,
    session: SessionDep,
) -> RoleView:
    role = await session.get(RoleRecord, role_id)
    if role is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Role not found")

    perms = []
    if payload.permission_codes:
        perms = (
            await session.scalars(
                select(PermissionRecord).where(PermissionRecord.code.in_(payload.permission_codes))
            )
        ).all()
        missing = sorted(set(payload.permission_codes) - {p.code for p in perms})
        if missing:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Unknown permission codes: {', '.join(missing)}",
            )

    await session.execute(
        delete(RolePermissionRecord).where(RolePermissionRecord.role_id == role_id)
    )
    for perm in perms:
        session.add(RolePermissionRecord(role_id=role_id, permission_id=perm.id))
    add_audit_log(
        session,
        actor_user_id=admin.id,
        actor_username=admin.username,
        action="role.permissions.replace",
        target_type="role",
        target_id=role.code,
        detail={"permissions": payload.permission_codes},
    )
    await session.commit()
    return await _load_role_view(session, role)


@router.get("/catalog/resources", response_model=PaginatedResponse[ResourceCatalogView])
async def list_catalog_resources_endpoint(
    _admin: AdminUserDep,
    session: SessionDep,
    service: str | None = Query(default=None),
    resource_type: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
) -> PaginatedResponse[ResourceCatalogView]:
    stmt = select(ResourceCatalogRecord)
    count_stmt = select(func.count()).select_from(ResourceCatalogRecord)
    if service:
        stmt = stmt.where(ResourceCatalogRecord.service == service)
        count_stmt = count_stmt.where(ResourceCatalogRecord.service == service)
    if resource_type:
        stmt = stmt.where(ResourceCatalogRecord.resource_type == resource_type)
        count_stmt = count_stmt.where(ResourceCatalogRecord.resource_type == resource_type)

    total = await session.scalar(count_stmt) or 0
    rows = (
        await session.scalars(
            stmt.order_by(
                ResourceCatalogRecord.service.asc(),
                ResourceCatalogRecord.resource_type.asc(),
                ResourceCatalogRecord.resource_id.asc(),
            )
            .offset((page - 1) * size)
            .limit(size)
        )
    ).all()
    pages = ceil(total / size) if total > 0 else 0
    return PaginatedResponse[ResourceCatalogView](
        data=[
            ResourceCatalogView(
                id=r.id,
                service=r.service,
                resource_type=r.resource_type,
                resource_id=r.resource_id,
                display_name=r.display_name,
                metadata_json=r.metadata_json,
                synced_at=r.synced_at,
            )
            for r in rows
        ],
        total=total,
        page=page,
        size=size,
        pages=pages,
    )


@router.post("/catalog/sync/turbine", response_model=CatalogSyncResponse)
async def sync_turbine_catalog_endpoint(
    admin: AdminUserDep,
    session: SessionDep,
) -> CatalogSyncResponse:
    try:
        synced_count = await sync_turbine_lakes(session)
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to sync from deepflow-turbine: {exc}",
        ) from exc
    add_audit_log(
        session,
        actor_user_id=admin.id,
        actor_username=admin.username,
        action="catalog.sync",
        target_type="service",
        target_id="turbine",
        detail={"synced_count": synced_count},
    )
    await session.commit()
    return CatalogSyncResponse(service="turbine", synced_count=synced_count)


@router.get("/audit-logs", response_model=PaginatedResponse[AuditLogView])
async def list_audit_logs_endpoint(
    _admin: AdminUserDep,
    session: SessionDep,
    action: str | None = Query(default=None),
    actor_username: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=100),
) -> PaginatedResponse[AuditLogView]:
    stmt = select(AuditLogRecord)
    count_stmt = select(func.count()).select_from(AuditLogRecord)
    if action:
        stmt = stmt.where(AuditLogRecord.action == action)
        count_stmt = count_stmt.where(AuditLogRecord.action == action)
    if actor_username:
        stmt = stmt.where(AuditLogRecord.actor_username == actor_username)
        count_stmt = count_stmt.where(AuditLogRecord.actor_username == actor_username)

    total = await session.scalar(count_stmt) or 0
    rows = (
        await session.scalars(
            stmt.order_by(AuditLogRecord.created_at.desc())
            .offset((page - 1) * size)
            .limit(size)
        )
    ).all()
    pages = ceil(total / size) if total > 0 else 0
    return PaginatedResponse[AuditLogView](
        data=[
            AuditLogView(
                id=row.id,
                actor_user_id=row.actor_user_id,
                actor_username=row.actor_username,
                action=row.action,
                target_type=row.target_type,
                target_id=row.target_id,
                detail=row.detail,
                created_at=row.created_at,
            )
            for row in rows
        ],
        total=total,
        page=page,
        size=size,
        pages=pages,
    )
