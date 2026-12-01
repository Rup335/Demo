"""Pytest fixtures providing an isolated in-memory SQLite database and TestClient."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Generator

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

# Configure isolated test environment BEFORE importing app modules
os.environ["ENVIRONMENT"] = "test"
os.environ["DEBUG"] = "false"
os.environ["JWT_SECRET_KEY"] = "test-only-super-strong-signing-secret-key-9876543210-abcdef"
os.environ["DATA_ENCRYPTION_KEY"] = Fernet.generate_key().decode("utf-8")
os.environ["ALLOWED_ORIGINS"] = "http://localhost:5173,https://voltnexa.example.com"
os.environ["SEED_DEMO_DATA"] = "true"
os.environ["RATE_LIMIT_LOGIN_PER_MINUTE"] = "5"
os.environ["RATE_LIMIT_API_PER_MINUTE"] = "200"

_TEST_DB = Path(__file__).resolve().parent / "test_voltnexa.sqlite"
os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DB}"

from app.core.config import get_settings  # noqa: E402
from app.core.rate_limit import rate_limiter  # noqa: E402
from app.db.database import Base, SessionLocal, engine  # noqa: E402
from app.db.seed import seed_database  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture(scope="function")
def client() -> Generator[TestClient, None, None]:
    get_settings.cache_clear()
    rate_limiter.reset()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()

    app = create_app()
    with TestClient(app) as tc:
        yield tc

    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{_TEST_DB}{suffix}")
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass


def login_as(client: TestClient, email: str, password: str) -> dict:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, f"Login failed: {resp.text}"
    return resp.json()
