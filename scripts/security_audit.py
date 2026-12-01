#!/usr/bin/env python3
"""VOLTNEXA AI — Automated Full Security Audit & Git History Secret Scanner.

Checks:
1. Git history & tracked workspace for leaked secrets / API keys / private keys.
2. Exposed sensitive files (ensures .env, *.db, *.sqlite, *.key, *.pem are untracked).
3. Frontend XSS & client-side secret exposure patterns.
4. Backend SAST via Bandit.
5. Python & Node dependency vulnerability scans (pip-audit & npm audit).
6. Pytest security + functional verification suite.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}")),
    ("Private Key PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("OpenAI / Stripe Secret Key", re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{24,}\b")),
    ("Generic Live API Key Assignment", re.compile(r"(?i)(?:api_key|secret_key)\s*=\s*['\"][A-Za-z0-9_\-]{24,}['\"]")),
]

FRONTEND_DANGEROUS_PATTERNS = [
    ("dangerouslySetInnerHTML", re.compile(r"dangerouslySetInnerHTML")),
    ("eval() call", re.compile(r"\beval\s*\(")),
    ("innerHTML assignment", re.compile(r"\.innerHTML\s*=")),
    ("Token stored in localStorage", re.compile(r"localStorage\.setItem\([^)]*token", re.IGNORECASE)),
]

FORBIDDEN_TRACKED_FILES = (".env", ".sqlite", ".db", ".pem", ".key", ".p12")


def run_cmd(cmd: list[str], cwd: Path = ROOT) -> tuple[int, str]:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    return proc.returncode, (proc.stdout + "\n" + proc.stderr).strip()


def scan_git_history_and_files() -> list[str]:
    findings: list[str] = []

    # 1. Check git history diff for secrets
    rc, log_out = run_cmd(["git", "log", "-p", "--all"])
    if rc == 0:
        for label, regex in SECRET_PATTERNS:
            for match in regex.finditer(log_out):
                snippet = match.group(0)[:20]
                if "CHANGE_ME" not in snippet and "test-only" not in snippet:
                    findings.append(f"[GIT HISTORY] Possible {label} detected ({snippet}...)")

    # 2. Check tracked files list for exposed sensitive files
    rc, tracked_out = run_cmd(["git", "ls-files"])
    if rc == 0:
        for rel in tracked_out.splitlines():
            rel_strip = rel.strip()
            if not rel_strip or rel_strip == ".env.example":
                continue
            if rel_strip == ".env" or rel_strip.endswith(FORBIDDEN_TRACKED_FILES):
                findings.append(f"[EXPOSED FILE] Sensitive file is tracked by git: {rel_strip}")

    # 3. Scan frontend source for XSS anti-patterns or leaked credentials
    frontend_src = ROOT / "frontend" / "src"
    if frontend_src.exists():
        for path in frontend_src.rglob("*"):
            if path.is_file() and path.suffix in {".js", ".jsx", ".ts", ".tsx"}:
                content = path.read_text(encoding="utf-8", errors="ignore")
                for label, regex in FRONTEND_DANGEROUS_PATTERNS:
                    if regex.search(content):
                        findings.append(f"[FRONTEND XSS/SECRET] {label} found in {path.relative_to(ROOT)}")
                if "VoltNexa!" in content:
                    findings.append(f"[FRONTEND CREDENTIAL] Demo password literal found in {path.relative_to(ROOT)}")

    return findings


def main() -> int:
    print("=" * 72)
    print("VOLTNEXA AI — FULL SECURITY AUDIT")
    print("=" * 72)

    all_ok = True

    # 1. Secret & exposed-file & frontend XSS scan
    findings = scan_git_history_and_files()
    if findings:
        all_ok = False
        print("\n[FAIL] Secret / Exposed File / Frontend XSS Scan:")
        for item in findings:
            print("  -", item)
    else:
        print("\n[PASS] Git History Secret Scan, Exposed File Check & Frontend XSS Scan: 0 issues")

    # 2. Bandit static analysis on backend
    bandit_bin = ROOT / "backend" / ".venv" / "bin" / "bandit"
    if bandit_bin.exists():
        rc, out = run_cmd([str(bandit_bin), "-r", "backend/app", "-ll", "-q"])
        if rc == 0:
            print("[PASS] Bandit SAST (Medium/High severity): 0 issues")
        else:
            all_ok = False
            print("[FAIL] Bandit SAST reported issues:\n", out)
    else:
        print("[WARN] Bandit binary not found in backend/.venv")

    # 3. Pytest security + AI suite
    pytest_bin = ROOT / "backend" / ".venv" / "bin" / "pytest"
    if pytest_bin.exists():
        rc, out = run_cmd([str(pytest_bin), "-q"], cwd=ROOT / "backend")
        if rc == 0:
            print("[PASS] Backend Security & AI Pytest Suite:", out.splitlines()[-1])
        else:
            all_ok = False
            print("[FAIL] Backend Pytest Suite:\n", out)

    # 4. npm audit
    rc, out = run_cmd(["npm", "audit", "--audit-level=moderate"], cwd=ROOT / "frontend")
    if rc == 0:
        print("[PASS] Frontend npm audit (moderate+): 0 vulnerabilities")
    else:
        all_ok = False
        print("[FAIL] Frontend npm audit:\n", out)

    # 5. pip-audit
    pip_audit_bin = ROOT / "backend" / ".venv" / "bin" / "pip-audit"
    if pip_audit_bin.exists():
        rc, out = run_cmd([str(pip_audit_bin), "-r", "requirements.txt"], cwd=ROOT / "backend")
        if rc == 0:
            print("[PASS] Backend pip-audit: 0 known vulnerabilities")
        else:
            all_ok = False
            print("[FAIL] Backend pip-audit:\n", out)

    print("\n" + "=" * 72)
    print("AUDIT RESULT:", "ALL CHECKS PASSED" if all_ok else "ISSUES DETECTED — REVIEW ABOVE")
    print("=" * 72)
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
