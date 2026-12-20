# Changelog

All notable changes to `deepflow-iam` are documented in this file.

## [Unreleased]

- Added backward-compatible `Role.service` scope column (default `"global"`), optional `?service=` filters on `GET /api/v1/roles` and `GET /api/v1/permissions`, and additive `user_permissions` direct per-user permission grants (`GET`/`PUT /api/v1/users/{user_id}/permissions`, unioned in `resolve_user_context` without changing `/api/v1/auth/me` or `/api/v1/auth/authorize`). Migration: `0003_role_service_and_user_permissions`.
- Standardized repository DoD artifacts (`CHANGELOG.md`) per `deepflow-docs/standards/ssot-and-dod.md`.
