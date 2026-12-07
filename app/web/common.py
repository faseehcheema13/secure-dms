"""Request helpers: client IP, CSRF tokens, login decorator, safe redirects, download headers."""
from __future__ import annotations

import functools
import hmac
import os
import re
from datetime import datetime, timezone
from urllib.parse import quote

from flask import g, redirect, request, url_for
from markupsafe import Markup, escape

from ..core import crypto

SESSION_COOKIE = "dms_session"
ANON_COOKIE = "dms_anon"
_ANON_RE = re.compile(r"^[0-9a-f]{32}$")


def client_ip() -> str:
    return request.remote_addr or "-"


# ------------------------------------------------------------------ CSRF
def anon_id() -> str:
    """Per-browser random id used to bind CSRF tokens before login (prevents login CSRF)."""
    if getattr(g, "anon", None):
        return g.anon
    cookie = request.cookies.get(ANON_COOKIE, "")
    if _ANON_RE.match(cookie):
        g.anon = cookie
    else:
        g.anon, g.set_anon_cookie = os.urandom(16).hex(), True
    return g.anon


def csrf_token() -> str:
    ctx = getattr(g, "ctx", None)
    seed = b"s|" + ctx.sid if ctx is not None else b"a|" + anon_id().encode()
    return crypto.hmac_sha256(g.srv.csrf, b"dms/csrf/v1|" + seed).hex()


def csrf_valid() -> bool:
    if g.ctx is None and not _ANON_RE.match(request.cookies.get(ANON_COOKIE, "")):
        return False
    supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
    return hmac.compare_digest(supplied, csrf_token())


def csrf_input() -> Markup:
    return Markup('<input type="hidden" name="csrf_token" value="%s">') % csrf_token()


# ------------------------------------------------------------- decorators
def login_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        if g.ctx is None:
            target = request.path if request.method == "GET" else None
            return redirect(url_for("auth.login", next=target) if target else url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapper


def safe_next(target):
    """Only same-site relative paths: blocks open redirects."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return None


def set_session_cookie(resp, token: str) -> None:
    secure = g.cfg.cookie_secure if g.cfg.cookie_secure is not None else request.is_secure
    resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="Strict", secure=bool(secure), path="/")


def content_disposition(filename: str) -> str:
    fallback = re.sub(r"[^A-Za-z0-9._ -]", "_", filename) or "download"
    return f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(filename, safe='')}"


# ------------------------------------------------------ template filters
def fmt_ts(value, empty="never"):
    if not value:
        return empty
    return datetime.fromtimestamp(float(value), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def fmt_ms(value):
    return datetime.fromtimestamp(value / 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def fmt_size(value):
    if value is None:
        return "-"
    n = float(value)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
