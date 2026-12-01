"""Tamper-evident hash-chained audit logging for Data Trust & Transparency.

Every operator action, allocation approval, device revocation, consent change,
and rejected security incident is chained via SHA-256 to the previous log entry,
allowing instant cryptographic verification of audit integrity.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import sanitize_text
from app.db.models import AuditLog

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    prev_hash: str,
    actor_email: str,
    actor_role: str,
    action: str,
    resource: str,
    details: str,
    timestamp_iso: str,
) -> str:
    payload = f"{prev_hash}|{actor_email}|{actor_role}|{action}|{resource}|{details}|{timestamp_iso}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record_audit_event(
    db: Session,
    actor_email: str,
    actor_role: str,
    action: str,
    resource: str,
    details: str,
) -> AuditLog:
    """Append a tamper-evident hash-chained audit entry."""
    last_entry = db.execute(
        select(AuditLog).order_by(AuditLog.id.desc()).limit(1)
    ).scalar_one_or_none()
    prev_hash = last_entry.entry_hash if last_entry else GENESIS_HASH

    now = datetime.now(timezone.utc).replace(microsecond=0)
    clean_details = sanitize_text(details, max_length=1000)
    clean_resource = sanitize_text(resource, max_length=160)
    clean_action = sanitize_text(action, max_length=120)

    entry_hash = _compute_entry_hash(
        prev_hash=prev_hash,
        actor_email=actor_email,
        actor_role=actor_role,
        action=clean_action,
        resource=clean_resource,
        details=clean_details,
        timestamp_iso=now.isoformat(),
    )

    log = AuditLog(
        actor_email=actor_email,
        actor_role=actor_role,
        action=clean_action,
        resource=clean_resource,
        details=clean_details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=now,
    )
    db.add(log)
    db.flush()
    return log


def verify_audit_chain(db: Session) -> Dict[str, Any]:
    """Cryptographically verify the entire audit log hash chain."""
    entries = db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries):
        created = entry.created_at
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        recomputed = _compute_entry_hash(
            prev_hash=entry.prev_hash,
            actor_email=entry.actor_email,
            actor_role=entry.actor_role,
            action=entry.action,
            resource=entry.resource,
            details=entry.details,
            timestamp_iso=created.replace(microsecond=0).isoformat(),
        )
        if entry.prev_hash != expected_prev or entry.entry_hash != recomputed:
            return {
                "valid": False,
                "checked_entries": idx + 1,
                "total_entries": len(entries),
                "broken_at_id": entry.id,
            }
        expected_prev = entry.entry_hash

    return {
        "valid": True,
        "checked_entries": len(entries),
        "total_entries": len(entries),
        "head_hash": expected_prev,
        "broken_at_id": None,
    }
