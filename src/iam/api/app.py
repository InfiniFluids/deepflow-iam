"""FastAPI application factory for deepflow-iam."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from deepflow_iam_sdk import install_error_handlers
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from iam import __version__
from iam.api.routes_admin import router as admin_router
from iam.api.routes_apps import router as apps_router
from iam.api.routes_auth import router as auth_router
from iam.bootstrap import seed_defaults
from iam.core.db import get_engine


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    async with AsyncSession(get_engine(), expire_on_commit=False) as session:
        await seed_defaults(session)
    yield


def create_iam_app() -> FastAPI:
    """Create the deepflow-iam FastAPI application."""
    app = FastAPI(title="deepflow-iam", version=__version__, lifespan=_lifespan)
    install_error_handlers(app, service="deepflow-iam")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "deepflow-iam", "version": __version__}

    app.include_router(auth_router)
    app.include_router(admin_router)
    app.include_router(apps_router)
    return app


app = create_iam_app()
