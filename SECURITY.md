# Security Policy & Hardening Architecture — VOLTNEXA AI

VOLTNEXA AI is built with defense-in-depth across web, API, database, AI pipeline, and IoT sensor node layers.

## Implemented Security Controls

| Layer | Control | Implementation |
|---|---|---|
| **Secrets & Config** | No hardcoded API keys or secrets; strict environment validation | `backend/app/core/config.py`, `.env.example`, strict `.gitignore` |
| **Password Security** | OWASP Argon2id hashing (`memory=64MiB, time=3, parallelism=2`) + strong policy | `backend/app/core/security.py` |
| **Authentication & Sessions** | Short-lived JWTs + HttpOnly/SameSite cookies + refresh rotation + JTI revocation + 5-strike account lockout | `backend/app/api/routes/auth.py`, `backend/app/api/deps.py` |
| **Authorization (RBAC & IDOR)** | Server-side role guards (`admin`, `operator`, `consumer`) + JWT-scoped consumer portal | `backend/app/api/deps.py`, `backend/app/api/routes/consumer.py` |
| **CSRF Protection** | Double-submit `voltnexa_csrf` cookie + `X-CSRF-Token` constant-time header check | `backend/app/api/deps.py`, `frontend/src/api/client.js` |
| **XSS & Input Sanitization** | Strict Pydantic v2 `extra="forbid"`, HTML tag/protocol stripping + escaping, strict CSP, zero `dangerouslySetInnerHTML` | `backend/app/schemas/schemas.py`, `backend/app/main.py` |
| **SQL Injection Defense** | SQLAlchemy 2.0 parameterized ORM queries only; SQLite `PRAGMA foreign_keys=ON` & `0600` file perms | `backend/app/db/database.py` |
| **Rate Limiting & DoS** | Sliding-window rate limits (login 5/min, register 3/min, IoT 90/min, API 120/min) + 1 MB request body cap | `backend/app/core/rate_limit.py`, `backend/app/main.py` |
| **CORS & Security Headers** | Explicit `ALLOWED_ORIGINS` allowlist; CSP, HSTS, X-Frame-Options: DENY, nosniff, Referrer-Policy, Permissions-Policy, `Cache-Control: no-store` | `backend/app/main.py` |
| **Production Debug Lock** | `DEBUG=False` enforced, OpenAPI docs disabled in production, generic error ref IDs without stack traces, Vite `sourcemap: false` | `backend/app/main.py`, `frontend/vite.config.js` |
| **IoT Device Integrity** | Registered ESP32 device auth, Fernet-encrypted 256-bit HMAC-SHA256 keys at rest, ±60s freshness window, unique nonce replay blocking | `backend/app/services/telemetry_pipeline.py`, `firmware/esp32_sensor_node/esp32_sensor_node.ino` |
| **Audit Transparency** | Tamper-evident SHA-256 hash-chained audit ledger with live integrity verifier | `backend/app/core/audit.py` |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to the **Team_Wizards** maintainers before public disclosure. Do not post live credentials or exploit payloads in public issues.
