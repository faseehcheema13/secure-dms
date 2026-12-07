from __future__ import annotations

from flask import Blueprint, Response, flash, g, redirect, render_template, request, url_for

from ..core import AuthError, Conflict, ValidationError, documents
from ..core.config import ALLOWED_EXTENSIONS
from .common import client_ip, content_disposition, login_required

bp = Blueprint("docs", __name__)
_USER_ERRORS = (ValidationError, AuthError, Conflict)
EXPIRY_CHOICES = {"never": None, "1": 3600, "24": 86400, "168": 7 * 86400, "720": 30 * 86400}


def _limits():
    return {"max_mb": g.cfg.max_upload_bytes // (1024 * 1024), "extensions": ", ".join(sorted(ALLOWED_EXTENSIONS))}


@bp.get("/")
def home():
    return redirect(url_for("docs.index") if g.ctx else url_for("auth.login"))


@bp.get("/docs")
@login_required
def index():
    items = documents.list_documents(g.db, g.ctx)
    return render_template("docs/list.html", mine=[d for d in items if d["role"] == "owner"],
                           shared=[d for d in items if d["role"] != "owner"], **_limits())


@bp.post("/docs/upload")
@login_required
def upload():
    f = request.files.get("file")
    if f is None or not f.filename:
        flash("Choose a file to upload.", "error")
        return redirect(url_for("docs.index"))
    try:
        doc_id = documents.create_document(g.db, g.cfg, g.srv, g.ctx, f.filename, f.read(),
                                           title=request.form.get("title"), client_sha256=request.form.get("client_sha256"))
    except _USER_ERRORS as err:
        flash(str(err), "error")
        return redirect(url_for("docs.index"))
    flash("Encrypted, signed and stored.", "ok")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.get("/docs/<doc_id>")
@login_required
def detail(doc_id):
    d = documents.get_document_detail(g.db, g.cfg, g.srv, g.ctx, doc_id)
    return render_template("docs/detail.html", d=d, expiry_choices=list(EXPIRY_CHOICES), **_limits())


@bp.get("/docs/<doc_id>/download")
@login_required
def download(doc_id):
    dl = documents.read_document(g.db, g.cfg, g.srv, g.ctx, doc_id)
    resp = Response(dl.data, mimetype=dl.mime)
    resp.headers["Content-Disposition"] = content_disposition(dl.filename)
    resp.headers["Cache-Control"] = "no-store, max-age=0"
    resp.headers["X-Document-SHA256"] = dl.sha256
    return resp


@bp.post("/docs/<doc_id>/update")
@login_required
def update(doc_id):
    f = request.files.get("file")
    if f is None or not f.filename:
        flash("Choose the new version of the file.", "error")
        return redirect(url_for("docs.detail", doc_id=doc_id))
    try:
        version = documents.update_document(g.db, g.cfg, g.srv, g.ctx, doc_id, f.filename, f.read(),
                                            title=request.form.get("title"), client_sha256=request.form.get("client_sha256"))
        flash(f"Version {version} saved and signed.", "ok")
    except _USER_ERRORS as err:
        flash(str(err), "error")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.post("/docs/<doc_id>/delete")
@login_required
def delete(doc_id):
    documents.delete_document(g.db, g.cfg, g.ctx, doc_id)
    flash("Document deleted. Its encryption keys were destroyed.", "ok")
    return redirect(url_for("docs.index"))


@bp.post("/docs/<doc_id>/share")
@login_required
def share(doc_id):
    choice = request.form.get("expires", "never")
    try:
        if choice not in EXPIRY_CHOICES:
            raise ValidationError("Invalid expiry.")
        documents.share_document(g.db, g.cfg, g.srv, g.ctx, doc_id, request.form.get("username", ""),
                                 request.form.get("role", ""), EXPIRY_CHOICES[choice])
        flash("Access granted.", "ok")
    except _USER_ERRORS as err:
        flash(str(err), "error")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.post("/docs/<doc_id>/revoke/<int:user_id>")
@login_required
def revoke(doc_id, user_id):
    try:
        documents.revoke_share(g.db, g.cfg, g.srv, g.ctx, doc_id, user_id)
        flash("Access revoked and the document key was rotated.", "ok")
    except _USER_ERRORS as err:
        flash(str(err), "error")
    return redirect(url_for("docs.detail", doc_id=doc_id))
