"""Secure Document Management System - Flask application factory."""
from __future__ import annotations

import io
import time
import types
from typing import Optional

from flask import Flask, Request, g, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix

from .core import AccessDenied, DMSError, IntegrityViolation, audit, auth, documents
from .core import db as dbm
from .core.config import Config, load_server_keys
from .web import admin_routes, auth_routes, doc_routes
from .web.common import (ANON_COOKIE, SESSION_COOKIE, client_ip, csrf_input, csrf_valid, fmt_ms, fmt_size, fmt_ts)

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; "
       "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class MemoryOnlyRequest(Request):
    """Keep uploaded files in RAM so plaintext is never spooled to a temporary file on disk."""

    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        return io.BytesIO()


def create_app(cfg: Optional[Config] = None) -> Flask:
    cfg = cfg or Config.from_env()
    cfg.ensure_dirs()
    srv = load_server_keys(cfg.secrets_dir)
    dbm.init_schema(cfg.db_path)

    app = Flask(__name__)
    app.request_class = MemoryOnlyRequest
    app.config.update(
        SECRET_KEY=srv.flask,  # signs only the non-sensitive flash-message cookie
        MAX_CONTENT_LENGTH=cfg.max_upload_bytes + 256 * 1024,
        SESSION_COOKIE_NAME="dms_flash", SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=bool(cfg.cookie_secure),
    )
    if cfg.trust_proxy:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    app.extensions["dms"] = types.SimpleNamespace(cfg=cfg, srv=srv)
    app.jinja_env.globals["csrf_input"] = csrf_input
    app.jinja_env.filters.update(ts=fmt_ts, ms=fmt_ms, size=fmt_size)
    cleanup_clock = [0.0]

    @app.context_processor
    def _inject():
        ctx = getattr(g, "ctx", None)
        return {"me": ctx.user if ctx else None}

    @app.before_request
    def _begin():
        if request.endpoint == "static":
            return None
        g.cfg, g.srv, g.ctx, g.drop_session = cfg, srv, None, False
        g.db = dbm.connect(cfg.db_path, srv.audit, cfg.anchor_path)
        token = request.cookies.get(SESSION_COOKIE)
        if token:
            g.ctx = auth.load_session(g.db, cfg, token, ip=client_ip())
            g.drop_session = g.ctx is None
        if time.time() - cleanup_clock[0] > 30:  # expire grants + flag documents for re-keying
            cleanup_clock[0] = time.time()
            documents.cleanup_expired_grants(g.db)
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and not csrf_valid():
            audit.append(g.db, "CSRF_FAILURE", "DENIED", actor_id=g.ctx.user_id if g.ctx else None,
                         actor_name=g.ctx.user["username"] if g.ctx else None, ip=client_ip(),
                         details={"path": request.path, "method": request.method})
            return _error(400, "Security check failed",
                          "This form expired or was submitted from another site. Reload the page and try again.")
        return None

    @app.after_request
    def _finish(resp):
        for key, value in SECURITY_HEADERS.items():
            resp.headers.setdefault(key, value)
        if request.endpoint != "static":
            resp.headers.setdefault("Cache-Control", "no-store")
            resp.headers.setdefault("Pragma", "no-cache")
        secure = cfg.cookie_secure if cfg.cookie_secure is not None else request.is_secure
        if getattr(g, "set_anon_cookie", False):
            resp.set_cookie(ANON_COOKIE, g.anon, httponly=True, samesite="Strict", secure=bool(secure), path="/")
        if getattr(g, "drop_session", False):
            resp.delete_cookie(SESSION_COOKIE, path="/")
        if cfg.tls or secure:
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return resp

    @app.teardown_appcontext
    def _close(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def _error(status, title, message):
        return render_template("error.html", status=status, title=title, message=message), status

    @app.errorhandler(AccessDenied)
    def _denied(err):  # the denial was already written to the audit log where it was raised
        if err.status == 404:
            return _error(404, "Not found", "This item does not exist, or you do not have access to it.")
        return _error(403, "Not allowed", "Your role does not permit this action.")

    @app.errorhandler(IntegrityViolation)
    def _integrity(err):
        return _error(409, "Integrity check failed",
                      "This document failed verification and was NOT released. The event was logged for the administrators.")

    @app.errorhandler(DMSError)
    def _dms(err):
        return _error(err.status, "Request rejected", str(err))

    @app.errorhandler(RequestEntityTooLarge)
    def _too_large(_err):
        return _error(413, "File too large", f"Uploads are limited to {cfg.max_upload_bytes // (1024 * 1024)} MB.")

    @app.errorhandler(404)
    def _not_found(_err):
        return _error(404, "Not found", "This page does not exist.")

    @app.errorhandler(405)
    def _bad_method(_err):
        return _error(405, "Method not allowed", "That action is not available here.")

    @app.errorhandler(500)
    def _crash(_err):
        return _error(500, "Something went wrong", "The server hit an unexpected error. Nothing was disclosed.")

    for bp in (auth_routes.bp, doc_routes.bp, admin_routes.bp):
        app.register_blueprint(bp)
    return app
