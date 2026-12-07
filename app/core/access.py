"""Authorization: one policy, enforced server-side on every operation.

Model = RBAC (system role: admin/user) + DAC (per-document ACL: owner/editor/viewer)
       + one attribute rule (grants may expire).  Least privilege throughout:
       an administrator manages accounts and storage health but holds NO document
       permission and NO document key, so cannot read anyone's documents.

Denials: a missing/revoked/expired grant answers 404 (indistinguishable from a
non-existent id, defeats enumeration); a grant that exists but lacks the role
answers 403. Every denial is written to the audit log.
"""
from __future__ import annotations

import re
import time
from typing import Optional

from . import AccessDenied, audit
from .db import DB

DOC_ID_RE = re.compile(r"^[0-9a-f]{32}$")

DOC_PERMISSIONS = {
    "owner": {"doc.read", "doc.update", "doc.delete", "doc.share", "doc.activity"},
    "editor": {"doc.read", "doc.update"},
    "viewer": {"doc.read"},
}

SYSTEM_PERMISSIONS = {
    "admin": {"user.list", "user.manage", "audit.read", "audit.verify", "storage.scan", "doc.list_metadata", "doc.purge"},
    "user": set(),
}


def check_system(user: dict, permission: str) -> None:
    if user["status"] != "active":
        raise AccessDenied(403, "account_disabled", permission)
    if permission not in SYSTEM_PERMISSIONS.get(user["role"], set()):
        raise AccessDenied(403, "insufficient_system_role", permission)


def authorize_doc(db: DB, user: dict, doc_id: str, permission: str, now: Optional[float] = None):
    """Return (document row, grant row) or raise AccessDenied. Pure read; never logs by itself."""
    now = time.time() if now is None else now
    if not isinstance(doc_id, str) or not DOC_ID_RE.match(doc_id):
        raise AccessDenied(404, "malformed_id", permission, str(doc_id)[:40])
    if user["status"] != "active":
        raise AccessDenied(403, "account_disabled", permission, doc_id)
    doc = db.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
    if doc is None or doc["deleted_at"] is not None:
        raise AccessDenied(404, "not_found", permission, doc_id)
    grant = db.execute("SELECT * FROM doc_access WHERE doc_id=? AND user_id=?", (doc_id, user["id"])).fetchone()
    if grant is None:
        raise AccessDenied(404, "no_grant", permission, doc_id)
    if grant["expires_at"] is not None and grant["expires_at"] <= now:
        raise AccessDenied(404, "grant_expired", permission, doc_id)
    if permission not in DOC_PERMISSIONS.get(grant["role"], set()):
        raise AccessDenied(403, "insufficient_role", permission, doc_id)
    return doc, grant


def log_denial(db: DB, user: Optional[dict], err: AccessDenied, ip: Optional[str]) -> None:
    """Record a denial. Call OUTSIDE any transaction that was rolled back."""
    audit.append(
        db, "ACCESS_DENIED", "DENIED",
        actor_id=user["id"] if user else None, actor_name=user["username"] if user else None,
        doc_id=err.doc_id, ip=ip,
        details={"permission": err.permission, "reason": err.reason, "http": err.status},
    )


def require_system(db: DB, ctx, permission: str) -> None:
    """Check a system permission and audit the denial."""
    try:
        check_system(ctx.user, permission)
    except AccessDenied as err:
        log_denial(db, ctx.user, err, ctx.ip)
        raise
