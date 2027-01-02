"""Idempotent startup seeding for default permissions, roles, and bootstrap superuser."""

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from iam.core.config import get_settings
from iam.core.contracts import utc_now
from iam.core.security import hash_password
from iam.models import PermissionRecord, RolePermissionRecord, RoleRecord, UserRecord

DEFAULT_PERMISSIONS: list[tuple[str, str, str]] = [
    ("lake:read", "turbine", "Read lake metadata, telemetry, Z-F-V, and dispatch rules"),
    ("lake:write", "turbine", "Create or update lake sources and sensor profiles"),
    ("lake:zfv:write", "turbine", "Replace lake Z-F-V characteristic curves"),
    ("lake:dispatch:write", "turbine", "Replace 12-month lake dispatch rules"),
    ("lake:month:reopen", "turbine", "Reopen finalized monthly telemetry rollups"),
    ("task:dispatch", "turbine", "Dispatch manual tasks to worker queues"),
    ("schedule:manage", "turbine", "Create, update, toggle, or delete schedules"),
    ("prolecturer:own:read", "prolecturer", "Read own ProLecturer profile, workload, and evidence"),
    ("prolecturer:own:write", "prolecturer", "Manage own ProLecturer teaching and research"),
    ("prolecturer:all:read", "prolecturer", "View workload and evidence across all lecturers"),
    ("prolecturer:all:write", "prolecturer", "Manage and finalize workload across all lecturers"),
    ("prolecturer:report:export", "prolecturer", "Export Excel, Word, and PDF workload reports"),
    ("prolecturer:admin", "prolecturer", "Administer ProLecturer catalogs and profiles"),
    ("prolecturer:iam:manage", "prolecturer", "Manage ProLecturer app-scoped users and roles"),
    ("sfincs:project:read", "sfincs", "Read SFINCS projects, configs, runs, and comparisons"),
    ("sfincs:project:write", "sfincs", "Create or edit SFINCS projects, DEM grids, and structures"),
    ("sfincs:project:delete", "sfincs", "Delete SFINCS projects or simulation runs"),
    ("sfincs:run:create", "sfincs", "Execute SFINCS hydraulic simulations"),
    ("sfincs:run:publish", "sfincs", "Publish SFINCS flood maps to shared portals and TNNMap"),
    ("sfincs:admin", "sfincs", "Administer all SFINCS Studio projects and settings"),
]

DEFAULT_ROLES: list[tuple[str, str, str, list[str]]] = [
    (
        "admin",
        "Administrator",
        "Full operational permissions across registered services",
        [p[0] for p in DEFAULT_PERMISSIONS],
    ),
    (
        "operator",
        "Reservoir Operator",
        "Read telemetry and manage Z-F-V, dispatch rules, and tasks",
        ["lake:read", "lake:zfv:write", "lake:dispatch:write", "task:dispatch"],
    ),
    (
        "viewer",
        "Viewer",
        "Read-only access to granted resources",
        ["lake:read"],
    ),
    (
        "prolecturer_admin",
        "ProLecturer Administrator",
        "Full TLU ProLecturer access across all lecturers and reports",
        [
            "prolecturer:own:read",
            "prolecturer:own:write",
            "prolecturer:all:read",
            "prolecturer:all:write",
            "prolecturer:report:export",
            "prolecturer:admin",
            "prolecturer:iam:manage",
        ],
    ),
    (
        "prolecturer_moderator",
        "ProLecturer Moderator",
        "Department head / moderator access to review all lecturers and export reports",
        [
            "prolecturer:own:read",
            "prolecturer:own:write",
            "prolecturer:all:read",
            "prolecturer:report:export",
        ],
    ),
    (
        "prolecturer_lecturer",
        "ProLecturer Lecturer",
        "Standard TLU lecturer managing own teaching, research, evidence, and reports",
        [
            "prolecturer:own:read",
            "prolecturer:own:write",
            "prolecturer:report:export",
        ],
    ),
    (
        "prolecturer_guest",
        "ProLecturer Guest",
        "Read-only TLU ProLecturer access to own workspace",
        ["prolecturer:own:read"],
    ),
    (
        "sfincs_admin",
        "SFINCS Administrator",
        "Full administrative access across SFINCS Studio projects, runs, and publishing",
        [
            "sfincs:project:read",
            "sfincs:project:write",
            "sfincs:project:delete",
            "sfincs:run:create",
            "sfincs:run:publish",
            "sfincs:admin",
        ],
    ),
    (
        "sfincs_engineer",
        "SFINCS Hydraulic Engineer",
        "Build SFINCS domains, place hydraulic structures, run simulations, and publish results",
        [
            "sfincs:project:read",
            "sfincs:project:write",
            "sfincs:run:create",
            "sfincs:run:publish",
        ],
    ),
    (
        "sfincs_viewer",
        "SFINCS Viewer",
        "Read-only access to SFINCS projects, flood maps, hydrographs, and A/B comparisons",
        ["sfincs:project:read"],
    ),
]


async def seed_defaults(session: AsyncSession) -> None:
    """Ensure baseline permissions, roles, and bootstrap admin exist."""
    perm_by_code: dict[str, PermissionRecord] = {}
    existing_perms = (await session.scalars(select(PermissionRecord))).all()
    for p in existing_perms:
        perm_by_code[p.code] = p

    for code, service, description in DEFAULT_PERMISSIONS:
        if code not in perm_by_code:
            rec = PermissionRecord(code=code, service=service, description=description)
            session.add(rec)
            perm_by_code[code] = rec
    await session.flush()

    existing_roles = {r.code: r for r in (await session.scalars(select(RoleRecord))).all()}
    now = utc_now()
    for code, name, description, perm_codes in DEFAULT_ROLES:
        role = existing_roles.get(code)
        if role is None:
            if code.startswith("prolecturer_"):
                role_service = "prolecturer"
            elif code.startswith("sfincs_"):
                role_service = "sfincs"
            else:
                role_service = "global"
            role = RoleRecord(
                code=code,
                name=name,
                service=role_service,
                description=description,
                created_at=now,
            )
            session.add(role)
            await session.flush()
            for p_code in perm_codes:
                session.add(
                    RolePermissionRecord(role_id=role.id, permission_id=perm_by_code[p_code].id)
                )
        else:
            existing_rp_ids = set(
                (
                    await session.scalars(
                        select(RolePermissionRecord.permission_id).where(
                            RolePermissionRecord.role_id == role.id
                        )
                    )
                ).all()
            )
            for p_code in perm_codes:
                pid = perm_by_code[p_code].id
                if pid not in existing_rp_ids:
                    session.add(RolePermissionRecord(role_id=role.id, permission_id=pid))
                    existing_rp_ids.add(pid)

    user_count = await session.scalar(select(func.count()).select_from(UserRecord)) or 0
    if user_count == 0:
        settings = get_settings()
        session.add(
            UserRecord(
                username=settings.bootstrap_admin_username,
                full_name=settings.bootstrap_admin_full_name,
                password_hash=hash_password(settings.bootstrap_admin_password),
                is_active=True,
                is_superuser=True,
                created_at=now,
                updated_at=now,
            )
        )

    await session.commit()
