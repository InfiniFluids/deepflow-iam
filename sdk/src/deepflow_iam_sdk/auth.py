"""Fail-closed IAM session verification (HttpOnly cookie + Bearer JWT) with short TTL cache."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from typing import Any

import httpx
from fastapi import Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

DEFAULT_ACCESS_COOKIE = "deepflow_access"
PRIVATE_HEADERS = {"Cache-Control": "private, no-store"}


class IAMSession(BaseModel):
    """Verified user identity and effective capabilities returned by deepflow-iam."""

    user_id: str
    username: str
    full_name: str = ""
    is_active: bool = True
    is_superuser: bool = False
    roles: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)

    def can(self, capability: str, *, allow_superuser: bool = True) -> bool:
        if allow_superuser and self.is_superuser:
            return True
        return capability in self.permissions


def _fail(code: int, detail: str) -> HTTPException:
    return HTTPException(status_code=code, detail=detail, headers=PRIVATE_HEADERS)


class IAMVerifier:
    """Verify Bearer JWTs or HttpOnly access cookies against deepflow-iam /api/v1/auth/me."""

    def __init__(
        self,
        iam_api_url: str | Callable[[], str],
        *,
        access_cookie_name: str = DEFAULT_ACCESS_COOKIE,
        cache_ttl_seconds: float = 15.0,
        cache_max_entries: int = 256,
        timeout_seconds: float = 4.0,
    ) -> None:
        self._url_source = iam_api_url
        self.access_cookie_name = access_cookie_name
        self.cache_ttl_seconds = max(0.0, cache_ttl_seconds)
        self.cache_max_entries = max(16, cache_max_entries)
        self.timeout_seconds = timeout_seconds
        self._cache: dict[str, tuple[float, IAMSession]] = {}

    def _base_url(self) -> str:
        raw = self._url_source() if callable(self._url_source) else self._url_source
        return str(raw or "").strip().rstrip("/")

    def extract_token(self, request: Request) -> str | None:
        auth = (request.headers.get("authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            tok = auth[7:].strip()
            return tok or None
        if request.headers.get("sec-fetch-site") == "cross-site":
            raise _fail(status.HTTP_403_FORBIDDEN, "Cross-site cookie request denied")
        cookie_tok = (request.cookies.get(self.access_cookie_name) or "").strip()
        return cookie_tok or None

    async def verify_token(self, token: str) -> IAMSession:
        base_url = self._base_url()
        if not base_url:
            raise _fail(status.HTTP_503_SERVICE_UNAVAILABLE, "IAM service URL is not configured")

        now = time.monotonic()
        cache_key = hashlib.sha256(f"{base_url}:{token}".encode()).hexdigest()
        if self.cache_ttl_seconds > 0:
            cached = self._cache.get(cache_key)
            if cached is not None and cached[0] > now:
                return cached[1]

        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                resp = await client.get(
                    f"{base_url}/api/v1/auth/me",
                    headers={"Authorization": f"Bearer {token}"},
                )
        except httpx.HTTPError as exc:
            raise _fail(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "Identity service is unavailable",
            ) from exc

        if resp.status_code == 401:
            raise _fail(status.HTTP_401_UNAUTHORIZED, "Invalid or expired IAM session")
        if resp.status_code == 403:
            raise _fail(status.HTTP_403_FORBIDDEN, "IAM account is disabled or forbidden")
        if not resp.is_success:
            raise _fail(status.HTTP_503_SERVICE_UNAVAILABLE, "Identity service verification failed")

        try:
            data: dict[str, Any] = resp.json()
            user = data.get("user") or {}
            username = str(user.get("username") or "").strip()
            user_id = str(user.get("id") or "").strip()
            if not username or not user_id:
                raise ValueError("Missing user identity fields")
            if user.get("is_active") is False:
                raise _fail(status.HTTP_401_UNAUTHORIZED, "IAM user account is inactive")
            session = IAMSession(
                user_id=user_id,
                username=username,
                full_name=str(user.get("full_name") or ""),
                is_active=bool(user.get("is_active", True)),
                is_superuser=bool(user.get("is_superuser", False)),
                roles=[str(r) for r in (user.get("roles") or [])],
                permissions=[str(p) for p in (data.get("permissions") or [])],
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise _fail(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "Identity service returned an invalid payload",
            ) from exc

        if self.cache_ttl_seconds > 0:
            if len(self._cache) >= self.cache_max_entries:
                self._cache.clear()
            self._cache[cache_key] = (now + self.cache_ttl_seconds, session)
        return session

    async def verify_request(self, request: Request, *, required: bool = True) -> IAMSession | None:
        token = self.extract_token(request)
        if not token:
            if required:
                raise _fail(status.HTTP_401_UNAUTHORIZED, "DeepFlow IAM authentication required")
            return None
        return await self.verify_token(token)


def make_iam_dependencies(
    iam_api_url: str | Callable[[], str],
    *,
    access_cookie_name: str = DEFAULT_ACCESS_COOKIE,
    cache_ttl_seconds: float = 15.0,
) -> tuple[
    Callable[..., Any],
    Callable[..., Callable[..., Any]],
    Callable[..., Any],
]:
    """Create `(require_iam_user, require_capability, optional_iam_user)` FastAPI dependencies."""
    verifier = IAMVerifier(
        iam_api_url,
        access_cookie_name=access_cookie_name,
        cache_ttl_seconds=cache_ttl_seconds,
    )

    async def require_iam_user(request: Request) -> IAMSession:
        session = await verifier.verify_request(request, required=True)
        assert session is not None
        return session

    async def optional_iam_user(request: Request) -> IAMSession | None:
        return await verifier.verify_request(request, required=False)

    def require_capability(
        capability: str,
        *,
        allow_superuser: bool = True,
    ) -> Callable[..., Any]:
        async def _enforce(session: IAMSession = Depends(require_iam_user)) -> IAMSession:
            if not session.can(capability, allow_superuser=allow_superuser):
                raise _fail(
                    status.HTTP_403_FORBIDDEN,
                    f"Missing required capability: {capability}",
                )
            return session

        return _enforce

    return require_iam_user, require_capability, optional_iam_user
