"""Authentication & session lifecycle endpoints.

Security controls:
- Strict login rate limiting + 15-minute account lockout after 5 failed attempts.
- Generic invalid-credentials error (prevents account enumeration).
- Argon2id password verification + automatic rehash if parameters upgrade.
- HttpOnly, SameSite, Secure-configurable cookies + double-submit CSRF cookie.
- Refresh token rotation and access token JTI revocation on logout.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.audit import record_audit_event
from app.core.config import get_settings
from app.core.rate_limit import rate_limit_dependency
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_csrf_token,
    hash_password,
    hash_token_id,
    needs_rehash,
    verify_password,
)
from app.db.database import get_db
from app.db.models import (
    ConsentRecord,
    Feeder,
    RefreshToken,
    RevokedAccessToken,
    SecurityEvent,
    User,
)
from app.schemas.schemas import (
    AuthResponse,
    ChangePasswordRequest,
    LoginRequest,
    RegisterRequest,
    UserPublic,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])

MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15


def _set_auth_cookies(
    response: Response,
    access_token: str,
    refresh_token: str,
    csrf_token: str,
) -> None:
    settings = get_settings()
    response.set_cookie(
        key="voltnexa_access",
        value=access_token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/",
    )
    response.set_cookie(
        key="voltnexa_refresh",
        value=refresh_token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        path="/api/v1/auth",
    )
    # Non-HttpOnly cookie readable by frontend JS to echo in X-CSRF-Token header
    response.set_cookie(
        key="voltnexa_csrf",
        value=csrf_token,
        httponly=False,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/",
    )


def _clear_auth_cookies(response: Response) -> None:
    response.delete_cookie("voltnexa_access", path="/")
    response.delete_cookie("voltnexa_refresh", path="/api/v1/auth")
    response.delete_cookie("voltnexa_csrf", path="/")


@router.post("/login", response_model=AuthResponse)
def login(
    body: LoginRequest,
    response: Response,
    request: Request,
    db: Session = Depends(get_db),
    _rl: None = Depends(
        rate_limit_dependency("auth_login", get_settings().RATE_LIMIT_LOGIN_PER_MINUTE, 60)
    ),
) -> AuthResponse:
    email_norm = body.email.strip().lower()
    user = db.execute(select(User).where(User.email == email_norm)).scalar_one_or_none()
    now = datetime.now(timezone.utc)

    if user and user.locked_until:
        locked_until = user.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until > now:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account temporarily locked due to repeated failed login attempts. Try again later.",
            )

    if user is None or not user.is_active or not verify_password(body.password, user.password_hash):
        if user is not None:
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= MAX_FAILED_LOGINS:
                user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
                db.add(
                    SecurityEvent(
                        event_type="auth_lockout",
                        severity="high",
                        source_id=email_norm,
                        details=f"Account locked for {LOCKOUT_MINUTES}m after {MAX_FAILED_LOGINS} consecutive failed logins.",
                        blocked=True,
                    )
                )
            db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    # Reset failed attempts and upgrade hash if parameters changed
    user.failed_login_attempts = 0
    user.locked_until = None
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)

    access_token, _, _ = create_access_token(str(user.id), user.role, user.email)
    refresh_token, refresh_jti, refresh_exp = create_refresh_token(str(user.id))
    csrf_token = generate_csrf_token()

    db.add(
        RefreshToken(
            user_id=user.id,
            jti_hash=hash_token_id(refresh_jti),
            expires_at=refresh_exp,
            revoked=False,
        )
    )
    record_audit_event(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="user_login",
        resource="auth/session",
        details="Authenticated successfully via Argon2id verification.",
    )
    db.commit()

    _set_auth_cookies(response, access_token, refresh_token, csrf_token)
    return AuthResponse(
        access_token=access_token,
        csrf_token=csrf_token,
        user=UserPublic.model_validate(user),
    )


@router.post("/register", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
def register_consumer(
    body: RegisterRequest,
    db: Session = Depends(get_db),
    _rl: None = Depends(rate_limit_dependency("auth_register", 3, 60)),
) -> UserPublic:
    """Self-registration strictly creates low-privilege `consumer` accounts only."""
    email_norm = body.email.strip().lower()
    existing = db.execute(select(User).where(User.email == email_norm)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    # Assign consumer to a residential feeder by default
    residential_feeder = db.execute(
        select(Feeder).where(Feeder.priority_tier == 3).order_by(Feeder.id.asc()).limit(1)
    ).scalar_one_or_none()

    user = User(
        email=email_norm,
        full_name=body.full_name,
        password_hash=hash_password(body.password),
        role="consumer",  # Hardcoded: self-registration can NEVER assign admin/operator
        assigned_feeder_id=residential_feeder.id if residential_feeder else None,
        is_active=True,
    )
    db.add(user)
    db.flush()
    db.add(
        ConsentRecord(
            user_id=user.id,
            smart_meter_analytics=True,
            outage_notifications=True,
            anonymized_research_sharing=False,
        )
    )
    record_audit_event(
        db,
        actor_email=user.email,
        actor_role="consumer",
        action="consumer_registered",
        resource=f"user/{user.id}",
        details="Registered new consumer portal account.",
    )
    db.commit()
    return UserPublic.model_validate(user)


@router.post("/refresh", response_model=AuthResponse)
def refresh_session(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    _rl: None = Depends(rate_limit_dependency("auth_refresh", 20, 60)),
) -> AuthResponse:
    refresh_raw = request.cookies.get("voltnexa_refresh")
    if not refresh_raw:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token missing.")

    try:
        payload = decode_token(refresh_raw, expected_type="refresh")
    except jwt.InvalidTokenError:
        _clear_auth_cookies(response)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token.")

    jti_hash = hash_token_id(str(payload["jti"]))
    stored = db.execute(
        select(RefreshToken).where(RefreshToken.jti_hash == jti_hash)
    ).scalar_one_or_none()

    if stored is None or stored.revoked:
        _clear_auth_cookies(response)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token revoked.")

    user = db.execute(select(User).where(User.id == stored.user_id)).scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account unavailable.")

    # Rotate refresh token
    stored.revoked = True
    access_token, _, _ = create_access_token(str(user.id), user.role, user.email)
    new_refresh, new_jti, new_exp = create_refresh_token(str(user.id))
    csrf_token = generate_csrf_token()

    db.add(
        RefreshToken(
            user_id=user.id,
            jti_hash=hash_token_id(new_jti),
            expires_at=new_exp,
            revoked=False,
        )
    )
    db.commit()

    _set_auth_cookies(response, access_token, new_refresh, csrf_token)
    return AuthResponse(
        access_token=access_token,
        csrf_token=csrf_token,
        user=UserPublic.model_validate(user),
    )


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    # Revoke current access token JTI
    jti = getattr(request.state, "token_jti", None)
    exp = getattr(request.state, "token_exp", None)
    if jti and exp:
        jti_hash = hash_token_id(str(jti))
        exists = db.execute(
            select(RevokedAccessToken).where(RevokedAccessToken.jti_hash == jti_hash)
        ).scalar_one_or_none()
        if exists is None:
            db.add(
                RevokedAccessToken(
                    jti_hash=jti_hash,
                    expires_at=datetime.fromtimestamp(int(exp), tz=timezone.utc),
                )
            )

    # Revoke refresh cookie if present
    refresh_raw = request.cookies.get("voltnexa_refresh")
    if refresh_raw:
        try:
            payload = decode_token(refresh_raw, expected_type="refresh")
            r_hash = hash_token_id(str(payload["jti"]))
            stored = db.execute(
                select(RefreshToken).where(RefreshToken.jti_hash == r_hash)
            ).scalar_one_or_none()
            if stored:
                stored.revoked = True
        except jwt.InvalidTokenError:
            pass

    record_audit_event(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="user_logout",
        resource="auth/session",
        details="Signed out and revoked active session tokens.",
    )
    db.commit()
    _clear_auth_cookies(response)
    return {"message": "Signed out cleanly."}


@router.get("/me", response_model=UserPublic)
def get_me(current_user: User = Depends(get_current_user)) -> UserPublic:
    return UserPublic.model_validate(current_user)


@router.post("/change-password")
def change_password(
    body: ChangePasswordRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    if not verify_password(body.current_password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        )

    current_user.password_hash = hash_password(body.new_password)
    record_audit_event(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="password_changed",
        resource=f"user/{current_user.id}",
        details="User updated account password with Argon2id hashing.",
    )
    db.commit()
    return {"message": "Password updated successfully."}
