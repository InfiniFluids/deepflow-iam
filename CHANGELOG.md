# Changelog

All notable changes to `deepflow-iam` are documented in this file.

## [Unreleased]

- Seeded idempotent `prolecturer` app-scoped permissions (`prolecturer:{own:read,own:write,all:read,all:write,report:export,admin}`) and roles (`prolecturer_admin`, `prolecturer_moderator`, `prolecturer_lecturer`, `prolecturer_guest`) in `src/iam/bootstrap.py` for the external `tlu-prolecturer` companion application.
- Added query filters (`search`, `is_active`, `is_superuser`, `role_code`, `service`) to `GET /api/v1/users`, `search` to `GET /api/v1/roles` and `GET /api/v1/permissions`, and `GET /api/v1/users/{user_id}/effective-permissions`. Upgraded `UsersPanel.vue` (filter bar, page-size selector, `BpConfirmDialog` on deactivate, Effective Permissions modal), `RolesPanel.vue` (remote search & pagination on both tabs), and `AuditLogsPanel.vue` (pretty JSON detail modal).
- Added delegated app-scoped administration API (`/api/v1/apps/{service}/...`) authorized by `<service>:iam:manage` or `is_superuser`: list app users/roles/permissions, replace app-scoped roles, direct permissions, and resource grants without touching other apps, and revoke app access via `DELETE /api/v1/apps/{service}/users/{user_id}` without deleting the global user record. Blocks cross-service mutations, `global` delegation, and `<service>:iam:manage` privilege escalation.
- Archived `deepflow-iam` brand logos under `assets/logos/{svg,png}` and integrated theme-aware SVG marks (`web/public/logos/`) into `web/index.html` favicon, login card header, and sidebar header in `web/src/App.vue`.
- Upgraded `@deepflow/blueprint` to `0.3.2` (bundles offline `.woff2` subsets for `Space Grotesk`, `IBM Plex Sans`, and `IBM Plex Mono` including Vietnamese, loaded automatically by `components.css`).
- Upgraded `@deepflow/blueprint` to `0.3.1` (default accent aligned to `#111844` light / `#4f6ef7` dark with hover/pressed states), removed legacy `web/src/styles/theme.ts`, and refactored `App.vue`, `UsersPanel.vue`, `RolesPanel.vue`, `CatalogPanel.vue`, and `AuditLogsPanel.vue` to use Blueprint components (`BpAlert`, `BpBadge`, `BpCheckbox`, `BpDataTable`, `BpEmptyState`, `BpInput`, `BpSelect`, `BpSwitch`, `BpTextarea`, `BpToolbar`).
- Integrated `@deepflow/blueprint` (`0.3.0` vendored tarball in `web/vendor/deepflow-blueprint-0.3.0.tgz`): loaded `@deepflow/blueprint/components.css` in `web/src/main.ts`, replaced `NConfigProvider` theme overrides in `web/src/App.vue` with `<BpProvider>` synced to `data-theme`, and updated `deploy/Dockerfile.web` to copy `web/vendor` before `bun install`.

- Added `service` filter dropdown, `Service` tag column, and `Service / App` field to `RolesPanel.vue`, plus **Direct Permissions** (`Perms`) modal on `UsersPanel.vue` backed by `GET`/`PUT /api/v1/users/{user_id}/permissions`.
- Added nullable user profile fields (`organization`, `job_title`, `phone`, `notes`) via migration `0004_user_profile_fields` and added an **Edit User & Reset Password** modal plus profile summary column in `UsersPanel.vue` (100% backward compatible).
- Added backward-compatible `Role.service` scope column (default `"global"`), optional `?service=` filters on `GET /api/v1/roles` and `GET /api/v1/permissions`, and additive `user_permissions` direct per-user permission grants (`GET`/`PUT /api/v1/users/{user_id}/permissions`, unioned in `resolve_user_context` without changing `/api/v1/auth/me` or `/api/v1/auth/authorize`). Migration: `0003_role_service_user_perms`.
- Standardized repository DoD artifacts (`CHANGELOG.md`) per `deepflow-docs/standards/ssot-and-dod.md`.
