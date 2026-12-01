"""Thread-safe sliding-window rate limiter for API, auth, and IoT endpoints.

Protects against brute-force login attacks, credential stuffing, and API DoS.
Returns standard RFC-aligned X-RateLimit-* and Retry-After headers.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Tuple

from fastapi import HTTPException, Request, status


class SlidingWindowRateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window_seconds: int = 60) -> Tuple[bool, int, int]:
        """Return (allowed, remaining, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            dq = self._buckets[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= limit:
                retry_after = max(1, int(window_seconds - (now - dq[0])) + 1)
                return False, 0, retry_after

            dq.append(now)
            remaining = max(0, limit - len(dq))
            return True, remaining, 0

    def reset(self) -> None:
        """Clear all counters (used in automated tests)."""
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()


def get_client_ip(request: Request) -> str:
    """Extract client IP safely (only trust direct client host by default)."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def rate_limit_dependency(bucket: str, limit: int, window_seconds: int = 60):
    """FastAPI dependency factory enforcing per-IP sliding-window rate limits."""

    def _enforce(request: Request) -> None:
        client_ip = get_client_ip(request)
        key = f"{bucket}:{client_ip}"
        allowed, remaining, retry_after = rate_limiter.check(
            key=key,
            limit=limit,
            window_seconds=window_seconds,
        )
        request.state.rate_limit_limit = limit
        request.state.rate_limit_remaining = remaining
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please wait before retrying.",
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(limit),
                    "X-RateLimit-Remaining": "0",
                },
            )

    return _enforce
