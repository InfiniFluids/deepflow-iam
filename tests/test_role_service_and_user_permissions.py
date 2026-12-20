"""Unit tests for additive Role.service scope and UserPermissionRecord metadata."""

from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlmodel import SQLModel

from iam.api.schemas import RoleCreateRequest, RoleView, UserPermissionsView
from iam.models import RoleRecord, UserPermissionRecord


def test_alembic_single_head_and_additive_schema() -> None:
    alembic_ini = Path(__file__).resolve().parent.parent / "alembic.ini"
    cfg = Config(str(alembic_ini))
    cfg.set_main_option("script_location", str(alembic_ini.parent / "alembic"))
    script = ScriptDirectory.from_config(cfg)
    assert script.get_heads() == ["0003_role_service_user_perms"]
    assert all(len(r) <= 32 for r in script.get_heads())

    assert UserPermissionRecord.__tablename__ in SQLModel.metadata.tables
    role = RoleRecord(code="viewer", name="Viewer")
    assert role.service == "global"


def test_role_and_user_permission_schemas_backward_compatible() -> None:
    req = RoleCreateRequest(code="tide_viewer", name="Tide Viewer")
    assert req.service == "global"

    from datetime import UTC, datetime
    from uuid import uuid4

    view = RoleView(
        id=uuid4(),
        code="tide_viewer",
        name="Tide Viewer",
        description="",
        permissions=[],
        created_at=datetime.now(UTC),
    )
    assert view.service == "global"

    up = UserPermissionsView(user_id=uuid4(), permission_codes=["tide_control:camera:read"])
    assert up.permission_codes == ["tide_control:camera:read"]
