"""Authentication, session rotation/revocation, and policy routes (/api/v1/auth)."""

from uuid import UUID

import jwt
from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import select, update

from iam.api.deps import CurrentUserDep, SessionDep, resolve_user_context
from iam.api.schemas import (
    AuthMeResponse,
    AuthorizeRequest,
    AuthorizeResponse,
    ChangePasswordRequest,
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    StatusMessageResponse,
    TokenResponse,
)
from iam.audit import add_audit_log
from iam.core.config import get_settings
from iam.core.contracts import utc_now
from iam.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from iam.models import RefreshTokenRecord, UserRecord

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
PRIVATE_AUTH_HEADERS = {"Cache-Control": "private, no-store"}


def _enforce_cookie_origin(request: Request) -> None:
    if request.headers.get("sec-fetch-site") == "cross-site":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-site request denied",
            headers=PRIVATE_AUTH_HEADERS,
        )
    allowed_raw = get_settings().cookie_allowed_origins.strip()
    if not allowed_raw:
        return
    allowed = {o.strip().rstrip("/") for o in allowed_raw.split(",") if o.strip()}
    origin = (request.headers.get("origin") or "").rstrip("/")
    if origin and origin not in allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Origin not allowed for cookie authentication",
            headers=PRIVATE_AUTH_HEADERS,
        )


@router.post("/login", response_model=TokenResponse)
async def login_endpoint(payload: LoginRequest, session: SessionDep) -> TokenResponse:
    user = await session.scalar(
        select(UserRecord).where(UserRecord.username == payload.username)
    )
    if user is None or not verify_password(payload.password, user.password_hash):
        add_audit_log(
            session,
            actor_user_id=user.id if user else None,
            actor_username=payload.username,
            action="auth.login_failed",
            target_type="user",
            target_id=payload.username,
        )
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled",
        )
    user_view, perm_codes, grants = await resolve_user_context(session, user)
    access_token, expires_in = create_access_token(
        user_id=user.id,
        username=user.username,
        is_superuser=user.is_superuser,
        roles=user_view.roles,
        permissions=perm_codes,
    )
    refresh_token, jti, refresh_exp = create_refresh_token(
        user_id=user.id,
        username=user.username,
    )
    session.add(
        RefreshTokenRecord(
            id=jti,
            user_id=user.id,
            expires_at=refresh_exp,
            created_at=utc_now(),
        )
    )
    add_audit_log(
        session,
        actor_user_id=user.id,
        actor_username=user.username,
        action="auth.login",
        target_type="user",
        target_id=str(user.id),
    )
    await session.commit()
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=expires_in,
        user=user_view,
        permissions=perm_codes,
        resource_grants=grants,
    )


@router.post("/refresh", response_model=TokenResponse)
async def refresh_endpoint(payload: RefreshRequest, session: SessionDep) -> TokenResponse:
    try:
        claims = decode_token(payload.refresh_token, expected_type="refresh")
        user_id = UUID(str(claims["sub"]))
        jti = UUID(str(claims["jti"]))
    except (jwt.InvalidTokenError, KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        ) from exc

    stored_token = await session.get(RefreshTokenRecord, jti)
    now = utc_now()
    if (
        stored_token is None
        or stored_token.user_id != user_id
        or stored_token.revoked_at is not None
        or stored_token.expires_at <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has been revoked or expired",
        )

    user = await session.get(UserRecord, user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User inactive or not found",
        )

    stored_token.revoked_at = now
    user_view, perm_codes, grants = await resolve_user_context(session, user)
    access_token, expires_in = create_access_token(
        user_id=user.id,
        username=user.username,
        is_superuser=user.is_superuser,
        roles=user_view.roles,
        permissions=perm_codes,
    )
    new_refresh, new_jti, new_exp = create_refresh_token(
        user_id=user.id,
        username=user.username,
    )
    session.add(
        RefreshTokenRecord(
            id=new_jti,
            user_id=user.id,
            expires_at=new_exp,
            created_at=now,
        )
    )
    await session.commit()
    return TokenResponse(
        access_token=access_token,
        refresh_token=new_refresh,
        expires_in=expires_in,
        user=user_view,
        permissions=perm_codes,
        resource_grants=grants,
    )


@router.post("/logout", response_model=StatusMessageResponse)
async def logout_endpoint(payload: LogoutRequest, session: SessionDep) -> StatusMessageResponse:
    try:
        claims = decode_token(payload.refresh_token, expected_type="refresh")
        jti = UUID(str(claims["jti"]))
        username = str(claims.get("username", ""))
        user_id = UUID(str(claims["sub"]))
    except (jwt.InvalidTokenError, KeyError, ValueError):
        return StatusMessageResponse(ok=True, message="Signed out")

    stored_token = await session.get(RefreshTokenRecord, jti)
    if stored_token is not None and stored_token.revoked_at is None:
        stored_token.revoked_at = utc_now()
        add_audit_log(
            session,
            actor_user_id=user_id,
            actor_username=username,
            action="auth.logout",
            target_type="user",
            target_id=str(user_id),
        )
        await session.commit()
    return StatusMessageResponse(ok=True, message="Signed out")


@router.post("/change-password", response_model=StatusMessageResponse)
async def change_password_endpoint(
    payload: ChangePasswordRequest,
    user: CurrentUserDep,
    session: SessionDep,
) -> StatusMessageResponse:
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        )
    now = utc_now()
    user.password_hash = hash_password(payload.new_password)
    user.updated_at = now
    await session.execute(
        update(RefreshTokenRecord)
        .where(
            RefreshTokenRecord.user_id == user.id,
            RefreshTokenRecord.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    add_audit_log(
        session,
        actor_user_id=user.id,
        actor_username=user.username,
        action="auth.change_password",
        target_type="user",
        target_id=str(user.id),
    )
    await session.commit()
    return StatusMessageResponse(ok=True, message="Password updated")


@router.get("/me", response_model=AuthMeResponse)
async def me_endpoint(
    user: CurrentUserDep,
    session: SessionDep,
    response: Response,
) -> AuthMeResponse:
    response.headers.update(PRIVATE_AUTH_HEADERS)
    user_view, perm_codes, grants = await resolve_user_context(session, user)
    return AuthMeResponse(user=user_view, permissions=perm_codes, resource_grants=grants)


@router.get("/session", response_model=AuthMeResponse)
async def cookie_session_endpoint(
    user: CurrentUserDep,
    session: SessionDep,
    response: Response,
) -> AuthMeResponse:
    """Return current authenticated session (HttpOnly cookie or Bearer) with no-store headers."""
    response.headers.update(PRIVATE_AUTH_HEADERS)
    user_view, perm_codes, grants = await resolve_user_context(session, user)
    return AuthMeResponse(user=user_view, permissions=perm_codes, resource_grants=grants)


@router.post("/cookie-login", response_model=AuthMeResponse)
async def cookie_login_endpoint(
    payload: LoginRequest,
    request: Request,
    response: Response,
    session: SessionDep,
) -> AuthMeResponse:
    """Issue HttpOnly SameSite=Strict access & refresh cookies without exposing tokens to JS."""
    _enforce_cookie_origin(request)
    token_resp = await login_endpoint(payload, session)
    settings = get_settings()
    response.headers.update(PRIVATE_AUTH_HEADERS)
    response.set_cookie(
        settings.cookie_access_name,
        token_resp.access_token,
        max_age=token_resp.expires_in,
        path="/",
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
    )
    response.set_cookie(
        settings.cookie_refresh_name,
        token_resp.refresh_token,
        max_age=settings.refresh_token_expire_days * 86400,
        path="/api/v1/auth",
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
    )
    return AuthMeResponse(
        user=token_resp.user,
        permissions=token_resp.permissions,
        resource_grants=token_resp.resource_grants,
    )


@router.post("/cookie-logout", response_model=StatusMessageResponse)
async def cookie_logout_endpoint(
    request: Request,
    response: Response,
    session: SessionDep,
) -> StatusMessageResponse:
    """Revoke refresh cookie at IAM and clear both HttpOnly session cookies."""
    _enforce_cookie_origin(request)
    settings = get_settings()
    refresh_token = request.cookies.get(settings.cookie_refresh_name)
    if refresh_token:
        await logout_endpoint(LogoutRequest(refresh_token=refresh_token), session)
    response.headers.update(PRIVATE_AUTH_HEADERS)
    response.delete_cookie(settings.cookie_access_name, path="/")
    response.delete_cookie(settings.cookie_refresh_name, path="/api/v1/auth")
    return StatusMessageResponse(ok=True, message="Signed out")


@router.post("/authorize", response_model=AuthorizeResponse)
async def authorize_endpoint(
    payload: AuthorizeRequest,
    user: CurrentUserDep,
    session: SessionDep,
) -> AuthorizeResponse:
    if user.is_superuser:
        return AuthorizeResponse(
            allowed=True,
            reason="superuser",
            user_id=user.id,
            username=user.username,
        )

    _, perm_codes, grants = await resolve_user_context(session, user)
    if payload.permission and payload.permission not in perm_codes:
        return AuthorizeResponse(
            allowed=False,
            reason=f"Missing permission: {payload.permission}",
            user_id=user.id,
            username=user.username,
        )

    if payload.resource_type and payload.resource_id:
        target_service = payload.service or "turbine"
        target_action = payload.action or "read"
        matched = any(
            g.service == target_service
            and g.resource_type == payload.resource_type
            and g.resource_id in (payload.resource_id, "*")
            and g.action in (target_action, "*")
            for g in grants
        )
        if not matched:
            return AuthorizeResponse(
                allowed=False,
                reason=f"Missing resource grant for {payload.resource_type}:{payload.resource_id}",
                user_id=user.id,
                username=user.username,
            )

    return AuthorizeResponse(
        allowed=True,
        reason="authorized",
        user_id=user.id,
        username=user.username,
    )
