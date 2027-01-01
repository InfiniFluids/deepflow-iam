"""Canonical DeepFlow HTTP Error Envelope, X-Request-Id middleware, and ComputeError contract."""

from __future__ import annotations

import logging
import uuid
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

logger = logging.getLogger("deepflow.errors")

DEFAULT_STATUS_CODES: dict[int, str] = {
    400: "VALIDATION_ERROR",
    401: "AUTH_REQUIRED",
    403: "AUTH_FORBIDDEN",
    404: "NOT_FOUND",
    409: "CONFLICT",
    422: "VALIDATION_ERROR",
    429: "RATE_LIMITED",
    502: "UPSTREAM_UNAVAILABLE",
    503: "UPSTREAM_UNAVAILABLE",
    504: "UPSTREAM_UNAVAILABLE",
}


class DeepFlowError(HTTPException):
    """Structured HTTP exception carrying a stable machine error code and i18n params."""

    def __init__(
        self,
        status_code: int,
        code: str,
        detail: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(status_code=status_code, detail=detail, headers=headers)
        self.code = code
        self.params = params or {}


class ComputeError(BaseModel):
    """Canonical structured error payload for background simulation, ML, and worker engines."""

    code: str
    stage: Literal["validate", "prepare", "forcing", "solve", "postprocess", "persist"]
    retryable: bool = False
    service: str
    detail: str
    request_id: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)


def get_request_id(request: Request) -> str:
    rid = getattr(request.state, "request_id", None)
    if rid:
        return str(rid)
    incoming = (request.headers.get("x-request-id") or "").strip()
    rid = incoming[:64] if incoming else f"req_{uuid.uuid4().hex[:12]}"
    request.state.request_id = rid
    return rid


def _infer_code(status_code: int, detail: Any) -> str:
    if status_code == 401 and isinstance(detail, str):
        low = detail.lower()
        if any(k in low for k in ("invalid", "expired", "revoked", "inactive")):
            return "AUTH_INVALID_TOKEN"
    return DEFAULT_STATUS_CODES.get(status_code, "INTERNAL_ERROR")


def install_error_handlers(app: FastAPI, *, service: str) -> None:
    """Attach X-Request-Id middleware and canonical backward-compatible error handlers."""

    @app.middleware("http")
    async def _request_id_middleware(request: Request, call_next: Any) -> Any:
        rid = get_request_id(request)
        response = await call_next(request)
        response.headers.setdefault("X-Request-Id", rid)
        return response

    @app.exception_handler(DeepFlowError)
    async def _handle_deepflow_error(request: Request, exc: DeepFlowError) -> JSONResponse:
        rid = get_request_id(request)
        body: dict[str, Any] = {
            "detail": str(exc.detail),
            "code": exc.code,
            "service": service,
            "request_id": rid,
        }
        if exc.params:
            body["params"] = exc.params
        headers = {**(exc.headers or {}), "X-Request-Id": rid}
        return JSONResponse(status_code=exc.status_code, content=body, headers=headers)

    @app.exception_handler(HTTPException)
    async def _handle_http_exception(request: Request, exc: HTTPException) -> JSONResponse:
        rid = get_request_id(request)
        detail = exc.detail
        code = getattr(exc, "code", None) or _infer_code(exc.status_code, detail)
        body: dict[str, Any] = {
            "detail": detail,
            "code": code,
            "service": service,
            "request_id": rid,
        }
        headers = {**(exc.headers or {}), "X-Request-Id": rid}
        return JSONResponse(status_code=exc.status_code, content=body, headers=headers)

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        rid = get_request_id(request)
        body: dict[str, Any] = {
            "detail": exc.errors(),
            "code": "VALIDATION_ERROR",
            "service": service,
            "request_id": rid,
        }
        return JSONResponse(status_code=422, content=body, headers={"X-Request-Id": rid})

    @app.exception_handler(Exception)
    async def _handle_unhandled_error(request: Request, exc: Exception) -> JSONResponse:
        rid = get_request_id(request)
        logger.exception("Unhandled error in %s [request_id=%s]: %s", service, rid, exc)
        body: dict[str, Any] = {
            "detail": "Internal server error",
            "code": "INTERNAL_ERROR",
            "service": service,
            "request_id": rid,
        }
        return JSONResponse(status_code=500, content=body, headers={"X-Request-Id": rid})
