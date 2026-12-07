"""Administrator operations on ACCOUNTS. Admins hold no document key and no document permission."""
from __future__ import annotations

import time
from typing import List

from . import ValidationError, access, audit
from .auth import SessionContext, revoke_sessions
from .crypto import fingerprint
from .db import DB, tx


def _actor(ctx: SessionContext) -> dict:
    return {"actor_id": ctx.user_id, "actor_name": ctx.user["username"], "ip": ctx.ip}


def list_users(db: DB, ctx: SessionContext) -> List[dict]:
    access.require_system(db, ctx, "user.list")
    now = time.time()
    rows = db.execute(
        "SELECT u.*, (SELECT COUNT(*) FROM sessions s WHERE s.user_id=u.id AND s.expires_at>?) AS sessions,"
        " (SELECT COUNT(*) FROM documents d WHERE d.owner_id=u.id AND d.deleted_at IS NULL) AS docs"
        " FROM users u ORDER BY u.id", (now,)).fetchall()
    return [{"id": r["id"], "username": r["username"], "role": r["role"], "status": r["status"],
             "created_at": r["created_at"], "last_login": r["last_login"], "failed_logins": r["failed_logins"],
             "locked": r["locked_until"] > now, "sessions": r["sessions"], "docs": r["docs"],
             "fingerprint": fingerprint(bytes(r["enc_pub"]), bytes(r["sig_pub"])), "key_id": r["key_id"]} for r in rows]


def _target(db: DB, user_id: int):
    row = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if row is None:
        raise ValidationError("User not found.")
    return row


def set_user_status(db: DB, ctx: SessionContext, user_id: int, status: str) -> None:
    access.require_system(db, ctx, "user.manage")
    if status not in ("active", "disabled"):
        raise ValidationError("Invalid status.")
    if user_id == ctx.user_id:
        raise ValidationError("You cannot change your own status.")
    with tx(db):
        row = _target(db, user_id)
        db.execute("UPDATE users SET status=? WHERE id=?", (status, user_id))
        killed = revoke_sessions(db, user_id) if status == "disabled" else 0
        audit.append(db, "ADMIN_USER_STATUS", "SUCCESS", target=row["username"],
                     details={"status": status, "sessions_revoked": killed}, **_actor(ctx))


def set_user_role(db: DB, ctx: SessionContext, user_id: int, role: str) -> None:
    access.require_system(db, ctx, "user.manage")
    if role not in ("admin", "user"):
        raise ValidationError("Invalid role.")
    if user_id == ctx.user_id:
        raise ValidationError("You cannot change your own role.")
    with tx(db):
        row = _target(db, user_id)
        db.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
        audit.append(db, "ADMIN_USER_ROLE", "SUCCESS", target=row["username"], details={"role": role}, **_actor(ctx))


def unlock_user(db: DB, ctx: SessionContext, user_id: int) -> None:
    access.require_system(db, ctx, "user.manage")
    with tx(db):
        row = _target(db, user_id)
        db.execute("UPDATE users SET failed_logins=0, locked_until=0 WHERE id=?", (user_id,))
        audit.append(db, "ADMIN_USER_UNLOCK", "SUCCESS", target=row["username"], **_actor(ctx))


def revoke_user_sessions(db: DB, ctx: SessionContext, user_id: int) -> int:
    access.require_system(db, ctx, "user.manage")
    with tx(db):
        row = _target(db, user_id)
        n = revoke_sessions(db, user_id)
        audit.append(db, "ADMIN_SESSIONS_REVOKE", "SUCCESS", target=row["username"], details={"sessions": n}, **_actor(ctx))
    return n
