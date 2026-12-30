"""Unit tests for delegated app-scoped IAM administration guards and routes."""

import pytest
from fastapi import HTTPException

from iam.api.app import create_iam_app
from iam.api.routes_apps import (
    ensure_scoped_grants_allowed,
    ensure_scoped_permissions_allowed,
    ensure_scoped_roles_allowed,
    ensure_user_exclusive_to_service,
    validate_scoped_service,
)
from iam.api.schemas import ResourceGrantInput


def test_ensure_user_exclusive_to_service_blocks_superuser_and_multi_app() -> None:
    # Exclusive user (only in prolecturer or newly created) is allowed
    ensure_user_exclusive_to_service(
        "prolecturer", target_is_superuser=False, external_services={"prolecturer"}
    )
    ensure_user_exclusive_to_service(
        "prolecturer", target_is_superuser=False, external_services=set()
    )

    # Global superuser is always blocked
    with pytest.raises(HTTPException) as su_exc:
        ensure_user_exclusive_to_service(
            "prolecturer", target_is_superuser=True, external_services={"prolecturer"}
        )
    assert su_exc.value.status_code == 403

    # Multi-app or global-role user is blocked
    for services in ({"prolecturer", "turbine"}, {"global"}, {"turbine"}):
        with pytest.raises(HTTPException) as multi_exc:
            ensure_user_exclusive_to_service(
                "prolecturer", target_is_superuser=False, external_services=services
            )
        assert multi_exc.value.status_code == 403


def test_validate_scoped_service() -> None:
    assert validate_scoped_service("tide_control") == "tide_control"
    assert validate_scoped_service("deepflow-traffic") == "deepflow-traffic"
    assert validate_scoped_service("turbine") == "turbine"

    for bad in ("global", "", "TideControl", "../admin", "tide control"):
        with pytest.raises(HTTPException) as exc:
            validate_scoped_service(bad)
        assert exc.value.status_code == 400


def test_ensure_scoped_permissions_blocks_cross_service_and_escalation() -> None:
    perm_map = {
        "tide_control:app:access": "tide_control",
        "tide_control:documents:read": "tide_control",
        "tide_control:iam:manage": "tide_control",
        "turbine:lake:read": "turbine",
    }

    assert ensure_scoped_permissions_allowed(
        "tide_control",
        ["tide_control:documents:read", "tide_control:app:access"],
        perm_map,
        is_superuser=False,
    ) == ["tide_control:app:access", "tide_control:documents:read"]

    with pytest.raises(HTTPException) as cross_exc:
        ensure_scoped_permissions_allowed(
            "tide_control",
            ["turbine:lake:read"],
            perm_map,
            is_superuser=False,
        )
    assert cross_exc.value.status_code == 403

    with pytest.raises(HTTPException) as esc_exc:
        ensure_scoped_permissions_allowed(
            "tide_control",
            ["tide_control:iam:manage"],
            perm_map,
            is_superuser=False,
        )
    assert esc_exc.value.status_code == 403

    # Superuser may delegate <service>:iam:manage inside the app scope
    assert ensure_scoped_permissions_allowed(
        "tide_control",
        ["tide_control:iam:manage"],
        perm_map,
        is_superuser=True,
    ) == ["tide_control:iam:manage"]

    with pytest.raises(HTTPException) as missing_exc:
        ensure_scoped_permissions_allowed(
            "tide_control",
            ["tide_control:unknown"],
            perm_map,
            is_superuser=False,
        )
    assert missing_exc.value.status_code == 422


def test_ensure_scoped_roles_blocks_global_cross_service_and_escalation() -> None:
    role_service = {
        "tide_viewer": "tide_control",
        "tide_app_admin": "tide_control",
        "global_viewer": "global",
        "turbine_op": "turbine",
    }
    role_perms = {
        "tide_viewer": {"tide_control:app:access"},
        "tide_app_admin": {"tide_control:iam:manage"},
        "global_viewer": set(),
        "turbine_op": {"turbine:lake:read"},
    }

    assert ensure_scoped_roles_allowed(
        "tide_control",
        ["tide_viewer"],
        role_service,
        role_perms,
        is_superuser=False,
    ) == ["tide_viewer"]

    for forbidden in ("global_viewer", "turbine_op", "tide_app_admin"):
        with pytest.raises(HTTPException) as exc:
            ensure_scoped_roles_allowed(
                "tide_control",
                [forbidden],
                role_service,
                role_perms,
                is_superuser=False,
            )
        assert exc.value.status_code == 403

    with pytest.raises(HTTPException) as missing_exc:
        ensure_scoped_roles_allowed(
            "tide_control",
            ["nonexistent"],
            role_service,
            role_perms,
            is_superuser=False,
        )
    assert missing_exc.value.status_code == 422


def test_ensure_scoped_grants_blocks_cross_service() -> None:
    ensure_scoped_grants_allowed(
        "tide_control",
        [
            ResourceGrantInput(
                service="tide_control",
                resource_type="document",
                resource_id="doc-1",
                action="read",
            )
        ],
    )
    with pytest.raises(HTTPException) as exc:
        ensure_scoped_grants_allowed(
            "tide_control",
            [
                ResourceGrantInput(
                    service="turbine",
                    resource_type="lake",
                    resource_id="*",
                    action="read",
                )
            ],
        )
    assert exc.value.status_code == 403


def test_app_scoped_routes_registered() -> None:
    app = create_iam_app()
    spec_paths = app.openapi()["paths"]
    expected = {
        ("/api/v1/apps/{service}/roles", "get"),
        ("/api/v1/apps/{service}/permissions", "get"),
        ("/api/v1/apps/{service}/users", "get"),
        ("/api/v1/apps/{service}/users/{user_id}/roles", "put"),
        ("/api/v1/apps/{service}/users/{user_id}/permissions", "put"),
        ("/api/v1/apps/{service}/users/{user_id}/grants", "put"),
        ("/api/v1/apps/{service}/users/{user_id}", "delete"),
    }
    for path, method in expected:
        assert path in spec_paths and method in spec_paths[path], f"Missing {method.upper()} {path}"
