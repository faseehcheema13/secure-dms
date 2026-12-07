from __future__ import annotations

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from ..core import AuthError, Conflict, ValidationError, access, admin, audit, documents
from .common import client_ip, login_required

bp = Blueprint("admin", __name__, url_prefix="/admin")
_USER_ERRORS = (ValidationError, AuthError, Conflict)
PAGE = 100


@bp.get("/")
@login_required
def home():
    return redirect(url_for("admin.users"))


@bp.get("/users")
@login_required
def users():
    return render_template("admin/users.html", users=admin.list_users(g.db, g.ctx))


def _do(action, *args):
    try:
        action(g.db, g.ctx, *args)
        flash("Done.", "ok")
    except _USER_ERRORS as err:
        flash(str(err), "error")
    return redirect(url_for("admin.users"))


@bp.post("/users/<int:user_id>/status")
@login_required
def user_status(user_id):
    return _do(admin.set_user_status, user_id, request.form.get("status", ""))


@bp.post("/users/<int:user_id>/role")
@login_required
def user_role(user_id):
    return _do(admin.set_user_role, user_id, request.form.get("role", ""))


@bp.post("/users/<int:user_id>/unlock")
@login_required
def user_unlock(user_id):
    return _do(admin.unlock_user, user_id)


@bp.post("/users/<int:user_id>/sessions")
@login_required
def user_sessions(user_id):
    return _do(admin.revoke_user_sessions, user_id)


@bp.get("/documents")
@login_required
def documents_meta():
    return render_template("admin/docs.html", docs=documents.list_documents_meta(g.db, g.ctx))


@bp.post("/documents/<doc_id>/purge")
@login_required
def purge(doc_id):
    try:
        documents.admin_purge_document(g.db, g.cfg, g.ctx, doc_id)
        flash("Document purged (keys destroyed, ciphertext removed).", "ok")
    except _USER_ERRORS as err:
        flash(str(err), "error")
    return redirect(url_for("admin.documents_meta"))


def _audit_page(verify=None):
    access.require_system(g.db, g.ctx, "audit.read")
    f = {k: request.args.get(k, "").strip() for k in ("event", "actor", "outcome", "doc")}
    page = max(0, request.args.get("page", 0, type=int))
    rows = audit.query(g.db, event=f["event"], actor=f["actor"], outcome=f["outcome"], doc_id=f["doc"],
                       limit=PAGE + 1, offset=page * PAGE)
    return render_template("admin/audit.html", rows=rows[:PAGE], more=len(rows) > PAGE, page=page, f=f,
                           events=audit.EVENTS, verify=verify)


@bp.get("/audit")
@login_required
def audit_view():
    return _audit_page()


@bp.post("/audit/verify")
@login_required
def audit_verify():
    access.require_system(g.db, g.ctx, "audit.verify")
    result = audit.verify_chain(g.db)
    audit.append(g.db, "ADMIN_AUDIT_VERIFY", "SUCCESS" if result["ok"] else "FAILURE", actor_id=g.ctx.user_id,
                 actor_name=g.ctx.user["username"], ip=client_ip(), details={"entries": result["entries"], "problems": len(result["problems"])})
    return _audit_page(verify=result)


@bp.get("/security")
@login_required
def security():
    access.require_system(g.db, g.ctx, "audit.read")
    return render_template("admin/security.html", alerts=audit.suspicious_activity(g.db), scan=None)


@bp.post("/security/scan")
@login_required
def scan():
    result = documents.scan_storage(g.db, g.cfg, g.srv, g.ctx)
    return render_template("admin/security.html", alerts=audit.suspicious_activity(g.db), scan=result)
