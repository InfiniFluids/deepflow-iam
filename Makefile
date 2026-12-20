-include .env
export

IAM_API_PORT ?= 8301
IAM_WEB_PORT ?= 8300

.PHONY: help dev migrate gen-types check-ssot check check-all run-api run-web

help: ## Show available targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-20s %s\n", $$1, $$2}'

migrate: ## Run Alembic database migrations
	uv run alembic upgrade head

gen-types: ## Generate TypeScript types from OpenAPI schema
	uv run python scripts/ssot.py --generate

check-ssot: ## Verify OpenAPI -> TypeScript SSOT sync
	uv run python scripts/ssot.py --check

check: check-ssot ## Run SSOT checks, lint, unit tests, and web build
	uv run ruff check src tests alembic scripts
	uv run pytest -v
	cd web && bun run build

check-all: check-ssot ## Run SSOT checks, lint, live integration tests, and web build
	uv run ruff check src tests alembic scripts
	IAM_RUN_INTEGRATION=1 uv run pytest -v
	cd web && bun run build

dev: ## Start IAM API and Admin Web UI dev servers together
	@trap 'kill 0' EXIT INT TERM; \
	uv run uvicorn iam.api.app:app --host 0.0.0.0 --port $(IAM_API_PORT) --reload & \
	(cd web && IAM_API_PORT=$(IAM_API_PORT) IAM_WEB_PORT=$(IAM_WEB_PORT) bun run dev) & \
	wait

run-api: ## Start IAM API server
	uv run uvicorn iam.api.app:app --host 0.0.0.0 --port $(IAM_API_PORT) --reload

run-web: ## Start IAM Admin Web UI dev server
	cd web && IAM_API_PORT=$(IAM_API_PORT) IAM_WEB_PORT=$(IAM_WEB_PORT) bun run dev
