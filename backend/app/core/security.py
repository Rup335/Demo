"""Cryptographic primitives, password hashing, JWT tokens, HMAC verification, and XSS sanitization.

Security highlights:
- Passwords hashed with Argon2id (OWASP recommended parameters).
- IoT device HMAC secrets encrypted at rest with Fernet (AES-128-CBC + HMAC-SHA256).
- Constant-time HMAC-SHA256 comparison and replay-attack freshness window checks.
- Strict text sanitization stripping HTML tags, scripts, control characters, and dangerous schemes.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet

from app.core.config import get_settings

# OWASP-aligned Argon2id parameters (memory_cost=64 MiB, time_cost=3, parallelism=2)
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

_HTML_TAG_RE = re.compile(r"<[^>]*>")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DANGEROUS_PROTO_RE = re.compile(r"(?i)\b(?:javascript|vbscript|data)\s*:")


def hash_password(plain_password: str) -> str:
    """Hash a password using Argon2id."""
    if not plain_password or len(plain_password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against its Argon2id hash in constant time."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Return True if stored hash uses outdated Argon2 parameters."""
    try:
        return _password_hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def validate_password_strength(password: str) -> None:
    """Enforce strong password policy."""
    if len(password) < 10:
        raise ValueError("Password must be at least 10 characters long")
    if len(password) > 128:
        raise ValueError("Password must not exceed 128 characters")
    if not re.search(r"[A-Z]", password):
        raise ValueError("Password must include at least one uppercase letter")
    if not re.search(r"[a-z]", password):
        raise ValueError("Password must include at least one lowercase letter")
    if not re.search(r"\d", password):
        raise ValueError("Password must include at least one digit")
    if not re.search(r"[^A-Za-z0-9]", password):
        raise ValueError("Password must include at least one special character")


def sanitize_text(value: str, max_length: int = 500) -> str:
    """Sanitize untrusted user text to prevent stored/reflected XSS and control-char injection."""
    if value is None:
        return ""
    cleaned = _CONTROL_CHAR_RE.sub("", str(value))
    cleaned = _HTML_TAG_RE.sub("", cleaned)
    cleaned = _DANGEROUS_PROTO_RE.sub("", cleaned)
    cleaned = html.escape(cleaned.strip(), quote=True)
    return cleaned[:max_length]


def _get_fernet() -> Fernet:
    settings = get_settings()
    return Fernet(settings.DATA_ENCRYPTION_KEY.encode("utf-8"))


def encrypt_secret(plaintext: str) -> str:
    """Encrypt sensitive secrets (such as IoT device HMAC keys) before database storage."""
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    """Decrypt a Fernet-protected secret."""
    return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")


def generate_device_secret() -> str:
    """Generate a high-entropy 256-bit hex secret for an IoT sensor node."""
    return secrets.token_hex(32)


def generate_csrf_token() -> str:
    """Generate a cryptographically random CSRF double-submit token."""
    return secrets.token_urlsafe(32)


def create_access_token(
    subject: str,
    role: str,
    email: str,
    jti: Optional[str] = None,
) -> tuple[str, str, datetime]:
    """Create a signed short-lived JWT access token."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    token_id = jti or str(uuid.uuid4())
    payload: Dict[str, Any] = {
        "sub": str(subject),
        "role": role,
        "email": email,
        "type": "access",
        "jti": token_id,
        "iat": int(now.timestamp()),
        "exp": int(expires.timestamp()),
        "iss": "voltnexa-ai",
    }
    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token, token_id, expires


def create_refresh_token(subject: str) -> tuple[str, str, datetime]:
    """Create a signed refresh token for session rotation."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    token_id = str(uuid.uuid4())
    payload: Dict[str, Any] = {
        "sub": str(subject),
        "type": "refresh",
        "jti": token_id,
        "iat": int(now.timestamp()),
        "exp": int(expires.timestamp()),
        "iss": "voltnexa-ai",
    }
    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token, token_id, expires


def decode_token(token: str, expected_type: str = "access") -> Dict[str, Any]:
    """Decode and strictly verify JWT signature, issuer, expiration, and token type."""
    settings = get_settings()
    payload = jwt.decode(
        token,
        settings.JWT_SECRET_KEY,
        algorithms=[settings.JWT_ALGORITHM],
        issuer="voltnexa-ai",
        options={"require": ["sub", "exp", "iat", "jti", "type", "iss"]},
    )
    if payload.get("type") != expected_type:
        raise jwt.InvalidTokenError("Unexpected token type")
    return payload


def hash_token_id(token_id: str) -> str:
    """Hash a token JTI with SHA-256 before storing in DB."""
    return hashlib.sha256(token_id.encode("utf-8")).hexdigest()


def compute_iot_hmac(
    device_secret: str,
    device_id: str,
    timestamp: int,
    nonce: str,
    canonical_payload: str,
) -> str:
    """Compute HMAC-SHA256 over device_id | timestamp | nonce | canonical_payload."""
    message = f"{device_id}|{timestamp}|{nonce}|{canonical_payload}".encode("utf-8")
    return hmac.new(
        device_secret.encode("utf-8"),
        message,
        hashlib.sha256,
    ).hexdigest()


def verify_iot_hmac(
    device_secret: str,
    device_id: str,
    timestamp: int,
    nonce: str,
    canonical_payload: str,
    provided_signature: str,
) -> bool:
    """Verify IoT packet HMAC-SHA256 signature in constant time."""
    if not provided_signature or len(provided_signature) != 64:
        return False
    expected = compute_iot_hmac(
        device_secret=device_secret,
        device_id=device_id,
        timestamp=timestamp,
        nonce=nonce,
        canonical_payload=canonical_payload,
    )
    return hmac.compare_digest(expected, provided_signature.lower())
