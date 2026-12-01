# VOLTNEXA AI — A Smart, Secure and Fair Electricity Distribution System

**Team Name:** `Team_Wizards`

| Team Member | Role |
|---|---|
| **Md. Mohtasim Billah Zim** | Team Leader; Project Planning & System Architecture |
| **Farhad Ali** | AI, Machine Learning & Data Analysis |
| **Rup Poddar** | Frontend Development & Dashboard Design |
| **Joy Karmoker** | IoT Hardware, Cybersecurity & System Integration |

---

## Overview

Electricity distribution networks face interconnected challenges—uneven supply during shortages, illegal connections and meter tampering, electrical safety hazards (earth leakage, overheating, voltage faults), and cyber risks targeting smart meters. Monitoring these issues in isolation leaves operators with an incomplete view.

**VOLTNEXA AI** unifies five core capabilities inside one hardened, explainable control-room platform:

1. **Fair Power Allocation (`scipy.optimize` SLSQP)**: Constrained convex optimization that distributes limited electricity supply by balancing real-time demand, Tier-1 critical infrastructure floors (hospitals, water pumping), and 7-day historical shortage equity—paired with Jain's Fairness Index and per-feeder explainability rationales.
2. **Power-Loss & Theft Detection (`scikit-learn` Isolation Forest + Rule Verification)**: Hybrid ML + electrical engineering anomaly detection comparing supplied feeder energy against aggregated smart-meter consumption to flag illegal tapping and meter tampering while minimizing false alarms.
3. **Electrical Safety Monitoring**: Continuous low-voltage hazard analysis for earth/residual leakage current (>18 mA warning, >30 mA critical RCD threshold), conductor/transformer overheating (>68°C warning, >82°C critical), voltage sag/swell, and feeder overcurrent.
4. **Cybersecurity & Data Integrity Firewall**: *"Verify before analyzing."* Every incoming ESP32 sensor packet must pass device registry authentication, ±60s timestamp freshness validation, constant-time HMAC-SHA256 verification (Fernet-encrypted 256-bit keys at rest), and unique nonce replay-attack detection before touching AI models.
5. **Data Trust & Transparency**: Tamper-evident SHA-256 hash-chained audit ledger, consumer-scoped transparency & privacy consent controls, explainable recommendations, and explicit labeling of simulated prototype data.

---

## Architecture & Repository Layout

```text
Demo/
├── backend/
│   ├── app/
│   │   ├── main.py                       # Hardened FastAPI app (CSP, HSTS, CORS, rate limit, body cap)
│   │   ├── core/
│   │   │   ├── config.py                 # Strict env validation (DEBUG=False default, fail-closed prod)
│   │   │   ├── security.py               # Argon2id hashing, Fernet encryption, JWT, HMAC-SHA256, XSS sanitizer
│   │   │   ├── rate_limit.py             # Sliding-window per-IP rate limiter
│   │   │   └── audit.py                  # SHA-256 hash-chained audit logger & chain verifier
│   │   ├── db/
│   │   │   ├── database.py               # SQLAlchemy 2.0 ORM, SQLite PRAGMA foreign_keys & 0600 perms
│   │   │   ├── models.py                 # Users, RBAC, Feeders, IoTDevices, Telemetry, Alerts, AuditLogs
│   │   │   └── seed.py                   # Idempotent simulated low-voltage prototype grid bootstrapper
│   │   ├── services/
│   │   │   ├── ai_engine.py              # Isolation Forest theft detector + 12h time-series demand forecaster
│   │   │   ├── safety_monitor.py         # Leakage, overheating, voltage & overcurrent hazard rules
│   │   │   ├── allocator.py              # Constrained Fair Power Allocator + Jain's Fairness Index
│   │   │   ├── telemetry_pipeline.py     # Zero-trust HMAC/replay verification -> AI -> safety pipeline
│   │   │   └── simulator.py              # Controlled grid fault, theft & cyber-attack scenario runner
│   │   └── api/
│   │       ├── deps.py                   # JWT/Cookie auth, CSRF double-submit check, server-side RBAC
│   │       └── routes/                   # auth, dashboard, telemetry, allocation, alerts, security, consumer, admin
│   ├── tests/
│   │   ├── test_security.py              # Automated security test suite (RBAC, XSS, SQLi, CORS, HMAC, replay)
│   │   └── test_ai_and_grid.py           # AI anomaly, safety, fair allocation & audit chain tests
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── api/client.js                 # Zero-secret API client (HttpOnly cookies + X-CSRF-Token)
│   │   ├── context/AuthContext.jsx
│   │   └── components/                   # LoginView, Sidebar, OverviewPanel, TheftSafetyPanel,
│   │                                     # AllocationPanel, CyberTrustPanel, ConsumerPortal, AdminPanel
│   ├── vite.config.js                    # Production sourcemaps disabled
│   ├── nginx.conf                        # Security headers & dotfile blocking
│   └── Dockerfile
├── firmware/
│   └── esp32_sensor_node/
│       └── esp32_sensor_node.ino         # Low-voltage ESP32 firmware with NVS keys, TRNG nonce & mbedTLS HMAC
├── scripts/
│   └── security_audit.py                 # Full automated security audit & git history secret scanner
├── .env.example                          # Documented environment variable template (zero real secrets)
├── docker-compose.yml                    # Hardened multi-container deployment
├── SECURITY.md                           # Security architecture & policy
└── SECURITY_AUDIT.md                     # Full verification & audit report
```

---

## Security Hardening Summary

Every layer of VOLTNEXA AI is hardened against common web, API, database, and IoT attacks (see [`SECURITY.md`](SECURITY.md) and [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) for full details):

- **Secrets & Environment Hygiene**: Zero API keys or credentials in source code or frontend bundles. Strict `.env.example` and `.gitignore`; production mode refuses startup on weak/placeholder secrets or `DEBUG=true`.
- **Authentication & Password Hashing**: Argon2id (`memory=64MiB, time=3, parallelism=2`), strong password complexity rules, 5-attempt account lockout, HttpOnly/SameSite cookies, refresh token rotation, and immediate JWT JTI revocation on logout.
- **Role-Based Access Control (RBAC) & IDOR Defense**: Server-side role checks enforce strict isolation across `admin`, `operator`, and `consumer` routes. Consumer endpoints derive feeder/consent scope solely from the verified JWT subject.
- **XSS, CSRF & SQLi Protection**: Strict Pydantic v2 validation (`extra="forbid"`), HTML/protocol stripping + escaping on all text fields, double-submit CSRF token enforcement, SQLAlchemy parameterized queries only, and strict Content-Security-Policy (CSP).
- **Rate Limiting, CORS & Headers**: Sliding-window rate limits (login 5/min, register 3/min, IoT 90/min, API 120/min), explicit `ALLOWED_ORIGINS` allowlist, 1 MB payload cap, dotfile/exposed-file 404 blocking, HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and `DEBUG=False`.
- **IoT Cryptography**: Fernet-encrypted 256-bit device HMAC keys at rest, constant-time HMAC-SHA256 verification, ±60s freshness window, and unique nonce replay blocking.

---

## Quick Start (Local Development)

### 1. Configure Environment Variables

```bash
cp .env.example .env
# Generate strong local keys and place them in .env (never commit .env)
python3 -c "import secrets; print('JWT_SECRET_KEY=' + secrets.token_urlsafe(48))"
python3 -c "from cryptography.fernet import Fernet; print('DATA_ENCRYPTION_KEY=' + Fernet.generate_key().decode())"
```

Set `ENVIRONMENT=development` in `.env` for local sandbox testing (keep `DEBUG=false`).

### 2. Run the Backend API (FastAPI + Scikit-learn + SciPy)

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header
```

### 3. Run the Frontend Control Room (React + Vite)

```bash
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173`.

### Local Development Sandbox Accounts

When `ENVIRONMENT=development` and `SEED_DEMO_DATA=true` (and no custom `SEED_*_PASSWORD` env vars are set), the backend seeds three isolated low-voltage prototype accounts:

| Role | Email | Default Dev Password | Scope |
|---|---|---|---|
| **Admin** | `admin@voltnexa.ai` | `VoltNexa!Admin2026` | Full control, RBAC directory, ESP32 provisioning, live attack/fault simulator |
| **Operator** | `operator@voltnexa.ai` | `VoltNexa!Oper2026` | Grid overview, Isolation Forest alerts, safety workflow, Fair Power Allocator, audit log |
| **Consumer** | `consumer@voltnexa.ai` | `VoltNexa!User2026` | Strictly scoped to Feeder `FDR-04` transparency & personal privacy consent |

> **Production Notice:** In `ENVIRONMENT=production`, default sandbox passwords are disabled automatically. Provide strong passwords via environment variables and disable `SEED_DEMO_DATA` after initial provisioning.

---

## Running Tests & Full Security Audit

```bash
# Run full automated security audit (git secret scan, exposed files, XSS scan, Bandit, pytest, npm audit, pip-audit)
python3 scripts/security_audit.py

# Or run backend tests directly
cd backend && .venv/bin/pytest -v
```

---

## Hardware Safety Notice (ESP32 Prototype)

All hardware integration uses **low-voltage isolated sensor modules** (ZMPT101B voltage transformer, ACS712/SCT-013 current sensor, residual leakage current sensor, thermal probe) and stores Wi-Fi and 256-bit HMAC keys in ESP32 NVS flash rather than firmware source code. See [`firmware/esp32_sensor_node/esp32_sensor_node.ino`](firmware/esp32_sensor_node/esp32_sensor_node.ino).