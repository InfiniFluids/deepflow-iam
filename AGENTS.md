# Engineering Rules (`deepflow-iam`)

<!-- deepflow-docs:constitution:start -->
## Ecosystem Constitution (Mandatory Fail-Closed Gate)

Before planning, editing code, or answering architecture/deploy questions:
1. Verify the sibling constitution repository `../deepflow-docs` exists (`https://github.com/InfiniFluids/deepflow-docs.git`), is clean/synced with `origin/main` (run `git -C ../deepflow-docs status --short` and, when online, `git -C ../deepflow-docs fetch --quiet origin main` to ensure local `HEAD` is not behind `origin/main`), and passes `make check`.
2. **FAIL-CLOSED REFUSAL**: If `../deepflow-docs` is missing, outdated, drifted, or fails `make check`, **STOP IMMEDIATELY and REFUSE to modify code** — ask the user to clone or update `deepflow-docs` first.
3. Read `../deepflow-docs/CHECKPOINT.md`, `../deepflow-docs/standards/AGENTS.md`, `../deepflow-docs/standards/ssot-and-dod.md`, `../deepflow-docs/registry/services.md`, and `../deepflow-docs/registry/servers.md` before coding, and return to `../deepflow-docs/CHECKPOINT.md` (`make check`) before marking any slice Done.
<!-- deepflow-docs:constitution:end -->

## Repository-Specific Rules

1. **SSOT Ownership**: Single source of truth for user accounts, Argon2 passwords, JWT access/refresh tokens (with rotation/revocation), functional permissions, per-resource grants (`POST /api/v1/auth/authorize`), audit logs, and `deepflow_iam` PostgreSQL Alembic migrations.
2. **Isolation Boundary**: Never duplicate hydrological/domain telemetry tables or downstream BFF business logic inside `deepflow-iam`.
3. **Quality Gate**: Run `make check && git diff --check` (and `make gen-types` on schema edits) before committing.
