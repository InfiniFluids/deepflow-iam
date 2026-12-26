<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logos/svg/deepflow-iam-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logos/svg/deepflow-iam-light.svg" />
    <img alt="deepflow-iam logo" src="assets/logos/svg/deepflow-iam-dark.svg" width="64" height="64" />
  </picture>
</p>

# deepflow-iam

Centralized Authentication (JWT), Role-Based Access Control (RBAC), and Resource Scope Management for DeepFlow platforms (`deepflow-turbine` and domain applications).

## Architecture

- **AuthN**: Password hashing (`Argon2`), JWT access/refresh tokens, `/api/v1/auth/login`, `/api/v1/auth/refresh`, `/api/v1/auth/me`.
- **AuthZ**: Roles + functional Permissions (`lake:read`, `lake:zfv:write`, `task:dispatch`, ...) + per-user Resource Grants (`service`, `resource_type`, `resource_id`, `action`), verified via `/api/v1/auth/authorize`.
- **Resource Catalog Sync**: Syncs dynamic resources (such as reservoirs from `deepflow-turbine` `GET /api/v1/lakes`) into PostgreSQL so administrators assign resource permissions without manual ID typos.
- **Admin UI**: Vue 3 + Naive UI console for managing users, roles, permissions, resource grants, and catalog sync.
- **Delegated App-Scoped Admin API**: Per-app user/role/permission/grant management under `/api/v1/apps/{service}/...` (see [docs/app-scoped-admin.md](docs/app-scoped-admin.md)).

## Quick Start

```sh
cp .env.example .env
uv sync
make migrate
make run-api
```
