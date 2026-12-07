"""Identity: registration, login, sessions, password change, recovery.

Passwords are never stored or logged. At login the server runs Argon2id once and
splits the output (HKDF) into a verifier (compared in constant time) and a KEK
(unlocks the user's private keys). Private keys live in the DB only encrypted.
"""
from __future__ import annotations

import re
import secrets
import time
from dataclasses import dataclass
from typing import Optional

from . import AuthError, ValidationError, audit, crypto
from .config import Config
from .db import DB, tx

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
GENERIC_LOGIN_ERROR = "Invalid username or password, or the account is temporarily locked."
_DUMMY_SALT = b"dms-dummy-salt-0"

# Tiny blocklist for the prototype; production would query a breached-password corpus.
_COMMON_BASES = {
    "password", "passw0rd", "qwerty", "qwertyuiop", "letmein", "welcome", "admin", "administrator", "iloveyou",
    "football", "monkey", "dragon", "abc", "abcdef", "abcdefgh", "login", "master", "sunshine", "princess",
    "trustno", "changeme", "secret", "computer", "internet", "whatever", "freedom", "baseball", "superman",
    "asdfgh", "asdfghjkl", "zxcvbn", "zxcvbnm", "pakistan", "fastnuces", "university",
}


@dataclass
class SessionContext:
    user: dict
    keys: crypto.UserKeys
    sid: bytes = b""
    wrap_key: bytes = b""
    ip: Optional[str] = None

    @property
    def user_id(self) -> int:
        return self.user["id"]


def _public_user(row) -> dict:
    return {k: row[k] for k in ("id", "username", "role", "status", "enc_pub", "sig_pub", "key_id")}


# ---------------------------------------------------------------- validation
def normalize_username(name: str) -> str:
    return (name or "").strip().lower()


def validate_username(name: str) -> str:
    name = normalize_username(name)
    if not USERNAME_RE.match(name):
        raise ValidationError("Username must be 3-32 characters: letters, digits, dot, dash or underscore.")
    return name


def validate_password(password: str, username: str, cfg: Config) -> None:
    if not isinstance(password, str) or len(password) < cfg.min_password_length:
        raise ValidationError(f"Password must be at least {cfg.min_password_length} characters (a passphrase works well).")
    if len(password) > 128:
        raise ValidationError("Password must be at most 128 characters.")
    letters = re.sub(r"[^a-z]", "", password.lower())
    if letters in _COMMON_BASES or len(set(password)) < 5:
        raise ValidationError("That password is too common or too repetitive.")
    if len(username) >= 4 and username in password.lower():
        raise ValidationError("Password must not contain your username.")


# ------------------------------------------------------------------ throttling
def _recent(db: DB, event: str, ip: Optional[str], seconds: int) -> int:
    return audit.count_recent(db, event, ip, int((time.time() - seconds) * 1000))


# ------------------------------------------------------------------ register
def register(db: DB, cfg: Config, username: str, password: str, ip: Optional[str] = None, role: str = "user"):
    """Create an account. Returns (user_id, recovery_key_to_show_once)."""
    username = validate_username(username)
    validate_password(password, username, cfg)
    if role == "user" and _recent(db, "REGISTER", ip, cfg.register_window) >= cfg.register_limit:
        raise AuthError("Too many registrations from this address. Try again later.", 429)
    salt = secrets.token_bytes(16)
    params = cfg.kdf_params()
    kek, verifier = crypto.derive_credentials(password, salt, params)
    keys = crypto.generate_user_keys()
    rec_raw, rec_display = crypto.new_recovery_key()
    try:
        with tx(db):
            cur = db.execute(
                "INSERT INTO users (username, role, kdf_salt, kdf_params, verifier, enc_pub, sig_pub, key_id,"
                " enc_priv, rec_priv, created_at) VALUES (?,?,?,?,?,?,?,1,?,?,?)",
                (username, role, salt, params.to_json(), verifier, keys.enc_pub, keys.sig_pub,
                 crypto.wrap_private(kek, username, keys, "pw"),
                 crypto.wrap_private(crypto.recovery_kek(rec_raw), username, keys, "rec"), time.time()),
            )
            uid = cur.lastrowid
            audit.append(db, "REGISTER", "SUCCESS", actor_id=uid, actor_name=username, ip=ip, details={"role": role})
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise ValidationError("That username is already taken.") from None
        raise
    return uid, rec_display


# --------------------------------------------------------------------- login
def _user_row(db: DB, username: str):
    return db.execute("SELECT * FROM users WHERE username=?", (normalize_username(username),)).fetchone()


def _check_password(row, password: str):
    """Return the KEK if the password is right, else None. Constant-time verifier compare."""
    kek, verifier = crypto.derive_credentials(password, bytes(row["kdf_salt"]), crypto.KdfParams.from_json(row["kdf_params"]))
    return kek if crypto.constant_time_equal(verifier, bytes(row["verifier"])) else None


def login(db: DB, cfg: Config, username: str, password: str, ip: Optional[str] = None):
    """Verify credentials and start a session. Returns (cookie_token, user_dict)."""
    username = normalize_username(username)[:64]
    now = time.time()
    if _recent(db, "LOGIN_FAIL", ip, cfg.ip_fail_window) >= cfg.ip_fail_limit:
        audit.append(db, "LOGIN_THROTTLED", "DENIED", actor_name=username or None, target=username, ip=ip)
        raise AuthError("Too many failed attempts from this address. Wait a few minutes.", 429)
    row = _user_row(db, username)
    if row is None:
        crypto.derive_credentials(password or "", _DUMMY_SALT, cfg.kdf_params())  # equalise timing: no user enumeration
        audit.append(db, "LOGIN_FAIL", "FAILURE", target=username, ip=ip, details={"reason": "unknown_user"})
        raise AuthError(GENERIC_LOGIN_ERROR)
    if row["locked_until"] > now:
        audit.append(db, "LOGIN_FAIL", "DENIED", actor_id=row["id"], actor_name=row["username"], target=username, ip=ip,
                     details={"reason": "locked"})
        raise AuthError(GENERIC_LOGIN_ERROR)
    kek = _check_password(row, password or "")
    if kek is None:
        failures = row["failed_logins"] + 1
        with tx(db):
            locked = failures >= cfg.lockout_threshold
            db.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?",
                       (0 if locked else failures, now + cfg.lockout_seconds if locked else 0, row["id"]))
            audit.append(db, "LOGIN_FAIL", "FAILURE", actor_id=row["id"], actor_name=row["username"], target=username,
                         ip=ip, details={"reason": "bad_password", "attempt": failures})
            if locked:
                audit.append(db, "ACCOUNT_LOCKED", "DENIED", actor_id=row["id"], actor_name=row["username"],
                             target=username, ip=ip, details={"seconds": cfg.lockout_seconds})
        raise AuthError(GENERIC_LOGIN_ERROR)
    if row["status"] != "active":
        audit.append(db, "LOGIN_FAIL", "DENIED", actor_id=row["id"], actor_name=row["username"], target=username, ip=ip,
                     details={"reason": "disabled"})
        raise AuthError("This account has been disabled by an administrator.", 403)
    keys = crypto.unwrap_private(kek, row["username"], bytes(row["enc_priv"]), "pw")
    token = secrets.token_urlsafe(32)
    sid, wrap_key = crypto.derive_session_keys(token)
    with tx(db):
        db.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
        db.execute("UPDATE users SET failed_logins=0, locked_until=0, last_login=? WHERE id=?", (now, row["id"]))
        db.execute("INSERT INTO sessions (sid, user_id, created_at, last_seen, expires_at, ip, key_blob) VALUES (?,?,?,?,?,?,?)",
                   (sid, row["id"], now, now, now + cfg.session_absolute_seconds, ip,
                    crypto.seal_session_keys(wrap_key, sid, keys)))
        audit.append(db, "LOGIN_SUCCESS", "SUCCESS", actor_id=row["id"], actor_name=row["username"], ip=ip)
    return token, _public_user(row)


def unlock_context(db: DB, cfg: Config, username: str, password: str, ip: Optional[str] = None) -> SessionContext:
    """Unlock keys without creating a cookie session (CLI seeding and tests)."""
    row = _user_row(db, username)
    kek = _check_password(row, password) if row else None
    if kek is None:
        raise AuthError(GENERIC_LOGIN_ERROR)
    return SessionContext(_public_user(row), crypto.unwrap_private(kek, row["username"], bytes(row["enc_priv"]), "pw"), ip=ip)


def load_session(db: DB, cfg: Config, token: str, ip: Optional[str] = None) -> Optional[SessionContext]:
    if not token or len(token) > 200:
        return None
    sid, wrap_key = crypto.derive_session_keys(token)
    row = db.execute("SELECT * FROM sessions WHERE sid=?", (sid,)).fetchone()
    if row is None:
        return None
    now = time.time()
    user = db.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
    reason = None
    if row["expires_at"] <= now:
        reason = "absolute_timeout"
    elif now - row["last_seen"] > cfg.session_idle_seconds:
        reason = "idle_timeout"
    elif user is None or user["status"] != "active":
        reason = "account_disabled"
    if reason:
        with tx(db):
            db.execute("DELETE FROM sessions WHERE sid=?", (sid,))
            audit.append(db, "SESSION_EXPIRED", "INFO", actor_id=row["user_id"],
                         actor_name=user["username"] if user else None, ip=ip, details={"reason": reason})
        return None
    try:
        keys = crypto.open_session_keys(wrap_key, sid, bytes(row["key_blob"]))
    except crypto.CryptoError:
        return None
    if now - row["last_seen"] > 30:
        db.execute("UPDATE sessions SET last_seen=? WHERE sid=?", (now, sid))
    return SessionContext(_public_user(user), keys, sid, wrap_key, ip)


def logout(db: DB, ctx: SessionContext) -> None:
    with tx(db):
        db.execute("DELETE FROM sessions WHERE sid=?", (ctx.sid,))
        audit.append(db, "LOGOUT", "SUCCESS", actor_id=ctx.user_id, actor_name=ctx.user["username"], ip=ctx.ip)


def revoke_sessions(db: DB, user_id: int, keep_sid: Optional[bytes] = None) -> int:
    cur = db.execute("DELETE FROM sessions WHERE user_id=? AND sid IS NOT ?", (user_id, keep_sid))
    return cur.rowcount


def list_sessions(db: DB, ctx: SessionContext):
    return [dict(r) | {"current": bytes(r["sid"]) == ctx.sid} for r in
            db.execute("SELECT * FROM sessions WHERE user_id=? ORDER BY created_at DESC", (ctx.user_id,))]


# ------------------------------------------------- password change / recovery
def verify_password_for(db: DB, ctx: SessionContext, password: str, ip: Optional[str] = None):
    """Re-authenticate the logged-in user. Returns (row, kek). Counts failures against the throttle."""
    if _recent(db, "LOGIN_FAIL", ip, 600) >= 10:
        raise AuthError("Too many failed attempts. Wait a few minutes.", 429)
    row = db.execute("SELECT * FROM users WHERE id=?", (ctx.user_id,)).fetchone()
    kek = _check_password(row, password or "")
    if kek is None:
        audit.append(db, "LOGIN_FAIL", "FAILURE", actor_id=ctx.user_id, actor_name=ctx.user["username"],
                     target=ctx.user["username"], ip=ip, details={"reason": "reauth_failed"})
        raise AuthError("Current password is incorrect.", 403)
    return row, kek


def change_password(db: DB, cfg: Config, ctx: SessionContext, current: str, new: str) -> None:
    row, _ = verify_password_for(db, ctx, current, ctx.ip)
    validate_password(new, row["username"], cfg)
    salt, params = secrets.token_bytes(16), cfg.kdf_params()
    kek, verifier = crypto.derive_credentials(new, salt, params)
    with tx(db):
        db.execute("UPDATE users SET kdf_salt=?, kdf_params=?, verifier=?, enc_priv=?, failed_logins=0 WHERE id=?",
                   (salt, params.to_json(), verifier, crypto.wrap_private(kek, row["username"], ctx.keys, "pw"), row["id"]))
        revoked = revoke_sessions(db, row["id"], keep_sid=ctx.sid)
        audit.append(db, "PASSWORD_CHANGE", "SUCCESS", actor_id=row["id"], actor_name=row["username"], ip=ctx.ip,
                     details={"other_sessions_revoked": revoked})


def recover_account(db: DB, cfg: Config, username: str, recovery_key: str, new_password: str, ip: Optional[str] = None) -> str:
    """Reset a forgotten password with the recovery key. Returns a NEW recovery key (old one is retired)."""
    username = normalize_username(username)
    if _recent(db, "RECOVERY_FAIL", ip, 3600) >= 10:
        raise AuthError("Too many failed recovery attempts. Try again later.", 429)
    row = _user_row(db, username)
    fail = AuthError("Username or recovery key is not valid.")
    if row is None or row["status"] != "active":
        audit.append(db, "RECOVERY_FAIL", "FAILURE", target=username, ip=ip)
        raise fail
    try:
        keys = crypto.unwrap_private(crypto.recovery_kek(crypto.parse_recovery_key(recovery_key)),
                                     row["username"], bytes(row["rec_priv"]), "rec")
    except crypto.CryptoError:
        audit.append(db, "RECOVERY_FAIL", "FAILURE", actor_id=row["id"], actor_name=row["username"], target=username, ip=ip)
        raise fail from None
    validate_password(new_password, row["username"], cfg)
    salt, params = secrets.token_bytes(16), cfg.kdf_params()
    kek, verifier = crypto.derive_credentials(new_password, salt, params)
    new_raw, new_display = crypto.new_recovery_key()
    with tx(db):
        db.execute("UPDATE users SET kdf_salt=?, kdf_params=?, verifier=?, enc_priv=?, rec_priv=?, failed_logins=0,"
                   " locked_until=0 WHERE id=?",
                   (salt, params.to_json(), verifier, crypto.wrap_private(kek, row["username"], keys, "pw"),
                    crypto.wrap_private(crypto.recovery_kek(new_raw), row["username"], keys, "rec"), row["id"]))
        revoke_sessions(db, row["id"])
        audit.append(db, "RECOVERY_RESET", "SUCCESS", actor_id=row["id"], actor_name=row["username"], ip=ip)
    return new_display
