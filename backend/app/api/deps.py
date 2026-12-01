"""Authentication, RBAC authorization, token revocation, and CSRF dependencies.

Enforces least-privilege access server-side on every protected endpoint:
- Supports HttpOnly cookie sessions (with double-submit CSRF token validation
  on mutating requests) AND Authorization: Bearer tokens.
- Checks RevokedAccessToken table so logged-out JWTs cannot be reused.
- Logs unauthorized RBAC escalation attempts into SecurityEvent.
"""

from __future__ import annotations

import hmac
from typing import Callable, Iterable, Optional

import jwt
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import decode_token, hash_token_id
from app.db.database import get_db
from app.db.models import RevokedAccessToken, SecurityEvent, User


def _extract_token(request: Request) -> tuple[Optional[str], bool]:
    """Return (token, came_from_cookie)."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        if token:
            return token, False

    cookie_token = request.cookies.get("voltnexa_access")
    if cookie_token:
        return cookie_token, True

    return None, False


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    """Authenticate caller from Bearer token or HttpOnly cookie and enforce CSRF on cookie mutations."""
    token, from_cookie = _extract_token(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Double-submit CSRF defense when browser authenticates via HttpOnly cookie on state-changing methods
    if from_cookie and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        csrf_cookie = request.cookies.get("voltnexa_csrf", "")
        csrf_header = request.headers.get("X-CSRF-Token", "")
        if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF verification failed.",
            )

    try:
        payload = decode_token(token, expected_type="access")
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    jti_hash = hash_token_id(str(payload["jti"]))
    revoked = db.execute(
        select(RevokedAccessToken).where(RevokedAccessToken.jti_hash == jti_hash)
    ).scalar_one_or_none()
    if revoked is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        user_id = int(payload["sub"])
    except (TypeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed token subject.",
        )

    user = db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or unavailable.",
        )

    # Store token metadata for logout revocation
    request.state.token_jti = payload["jti"]
    request.state.token_exp = payload["exp"]
    return user


def require_roles(*allowed_roles: str) -> Callable:
    """Dependency enforcing strict server-side Role-Based Access Control (RBAC)."""
    allowed_set = set(allowed_roles)

    def _guard(
        request: Request,
        user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        if user.role not in allowed_set:
            db.add(
                SecurityEvent(
                    event_type="unauthorized_access",
                    severity="high",
                    source_id=user.email,
                    details=(
                        f"Blocked role '{user.role}' from accessing restricted endpoint "
                        f"{request.method} {request.url.path} (requires {', '.join(sorted(allowed_set))})."
                    ),
                    blocked=True,
                )
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this resource.",
            )
        return user

    return _guard
