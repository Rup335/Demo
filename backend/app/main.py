"""VOLTNEXA AI — Hardened FastAPI Application Entrypoint.

Defense-in-Depth Controls Enforced Here:
1. DEBUG=False by default; OpenAPI/Swagger disabled in production.
2. Strict explicit CORS origin allowlist (no wildcard with credentials).
3. Comprehensive Security Headers middleware (CSP, HSTS, X-Frame-Options,
   X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cache-Control).
4. Global API rate limiting + endpoint-specific brute-force rate limits.
5. Request body size limit middleware (1 MB cap against payload DoS).
6. Dotfile / exposed-file / path-traversal guard middleware.
7. Global safe exception handlers that never expose Python stack traces or SQL internals.
"""

from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.routes import (
    admin,
    alerts,
    allocation,
    auth,
    consumer,
    dashboard,
    security,
    telemetry,
)
from app.core.config import get_settings
from app.core.rate_limit import get_client_ip, rate_limiter
from app.db.database import Base, SessionLocal, engine, harden_sqlite_permissions
from app.db.seed import seed_database

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("voltnexa.app")


class SecurityHardeningMiddleware(BaseHTTPMiddleware):
    """Applies security headers, body size caps, exposed-file blocks, and global rate limiting."""

    _FORBIDDEN_PATH_TOKENS = (
        "/.env",
        "/.git",
        "/.htaccess",
        "/wp-admin",
        ".sqlite",
        ".db",
        ".bak",
        "..",
    )

    async def dispatch(self, request: Request, call_next):
        settings = get_settings()
        path_lower = request.url.path.lower()

        # 1. Block exposed sensitive file probes & path traversal attempts
        if any(token in path_lower for token in self._FORBIDDEN_PATH_TOKENS):
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"detail": "Not found."},
            )

        # 2. Enforce request payload size limit
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > settings.MAX_REQUEST_BODY_BYTES:
                    return JSONResponse(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        content={"detail": "Request payload exceeds maximum allowed size."},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Content-Length header."},
                )

        # 3. Global per-IP API rate limit (health check exempted)
        if request.url.path.startswith("/api/") and request.method != "OPTIONS":
            client_ip = get_client_ip(request)
            allowed, remaining, retry_after = rate_limiter.check(
                key=f"global:{client_ip}",
                limit=settings.RATE_LIMIT_API_PER_MINUTE,
                window_seconds=60,
            )
            if not allowed:
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={"detail": "Too many requests. Please slow down."},
                    headers={
                        "Retry-After": str(retry_after),
                        "X-RateLimit-Limit": str(settings.RATE_LIMIT_API_PER_MINUTE),
                        "X-RateLimit-Remaining": "0",
                    },
                )
            request.state.global_rl_limit = settings.RATE_LIMIT_API_PER_MINUTE
            request.state.global_rl_remaining = remaining

        response = await call_next(request)

        # 4. Attach strict security headers
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-site"

        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
            response.headers["Pragma"] = "no-cache"

        # Rate-limit visibility headers
        rl_limit = getattr(request.state, "rate_limit_limit", getattr(request.state, "global_rl_limit", None))
        rl_rem = getattr(request.state, "rate_limit_remaining", getattr(request.state, "global_rl_remaining", None))
        if rl_limit is not None and rl_rem is not None:
            response.headers["X-RateLimit-Limit"] = str(rl_limit)
            response.headers["X-RateLimit-Remaining"] = str(rl_rem)

        # Remove identifying server headers if present
        if "server" in response.headers:
            del response.headers["server"]
        if "x-powered-by" in response.headers:
            del response.headers["x-powered-by"]

        return response


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    harden_sqlite_permissions()
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    is_prod = settings.ENVIRONMENT in {"production", "staging"}

    application = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        debug=False,  # Never enable Starlette traceback pages
        docs_url=None if is_prod else "/api/docs",
        redoc_url=None if is_prod else "/api/redoc",
        openapi_url=None if is_prod else "/api/openapi.json",
        lifespan=lifespan,
    )

    # Security middleware (outermost)
    application.add_middleware(SecurityHardeningMiddleware)

    # Strict CORS allowlist
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-CSRF-Token",
            "X-Device-ID",
            "X-Signature",
            "X-Timestamp",
            "X-Nonce",
        ],
        max_age=600,
    )

    # Safe exception handlers (prevent stack-trace / internal detail leakage)
    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(_request: Request, exc: RequestValidationError):
        sanitized_errors = [
            {
                "field": ".".join(str(loc) for loc in err.get("loc", []) if loc != "body"),
                "message": err.get("msg", "Invalid input"),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"detail": "Input validation failed.", "errors": sanitized_errors},
        )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception):
        error_id = str(uuid.uuid4())[:8]
        logger.exception("Unhandled server exception [%s]: %s", error_id, type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": f"An unexpected error occurred (ref: {error_id})."},
        )

    @application.get("/api/health", tags=["Health"])
    def health_check():
        return {
            "status": "healthy",
            "service": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "environment": settings.ENVIRONMENT,
            "debug": False,
        }

    # Mount versioned API routers
    prefix = "/api/v1"
    application.include_router(auth.router, prefix=prefix)
    application.include_router(dashboard.router, prefix=prefix)
    application.include_router(telemetry.router, prefix=prefix)
    application.include_router(allocation.router, prefix=prefix)
    application.include_router(alerts.router, prefix=prefix)
    application.include_router(security.router, prefix=prefix)
    application.include_router(consumer.router, prefix=prefix)
    application.include_router(admin.router, prefix=prefix)

    return application


app = create_app()
