from __future__ import annotations

from flask import Blueprint, flash, g, make_response, redirect, render_template, request, url_for

from ..core import AuthError, Conflict, ValidationError, auth, crypto, documents
from .common import SESSION_COOKIE, client_ip, login_required, safe_next, set_session_cookie

bp = Blueprint("auth", __name__)
_USER_ERRORS = (ValidationError, AuthError, Conflict)


def _no_store(resp):
    resp.headers["Cache-Control"] = "no-store"
    return resp


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.ctx:
        return redirect(url_for("docs.index"))
    username = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        try:
            token, _ = auth.login(g.db, g.cfg, username, request.form.get("password", ""), ip=client_ip())
        except _USER_ERRORS as err:
            return render_template("auth/login.html", error=str(err), username=username[:64]), err.status
        resp = redirect(safe_next(request.args.get("next")) or url_for("docs.index"))
        set_session_cookie(resp, token)
        return resp
    return render_template("auth/login.html", error=None, username="")


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.ctx:
        return redirect(url_for("docs.index"))
    if request.method == "POST":
        username, pw, pw2 = request.form.get("username", ""), request.form.get("password", ""), request.form.get("password2", "")
        try:
            if pw != pw2:
                raise ValidationError("The two passwords do not match.")
            _, recovery = auth.register(g.db, g.cfg, username, pw, ip=client_ip())
        except _USER_ERRORS as err:
            return render_template("auth/register.html", error=str(err), username=username[:64]), err.status
        return _no_store(make_response(render_template(
            "auth/recovery_key.html", recovery_key=recovery, heading="Account created",
            lead="Your account is ready. Save the recovery key below before you continue.")))
    return render_template("auth/register.html", error=None, username="")


@bp.post("/logout")
@login_required
def logout():
    auth.logout(g.db, g.ctx)
    resp = redirect(url_for("auth.login"))
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


@bp.route("/recover", methods=["GET", "POST"])
def recover():
    if request.method == "POST":
        pw, pw2 = request.form.get("password", ""), request.form.get("password2", "")
        try:
            if pw != pw2:
                raise ValidationError("The two passwords do not match.")
            new_key = auth.recover_account(g.db, g.cfg, request.form.get("username", ""),
                                           request.form.get("recovery_key", ""), pw, ip=client_ip())
        except _USER_ERRORS as err:
            return render_template("auth/recover.html", error=str(err)), err.status
        return _no_store(make_response(render_template(
            "auth/recovery_key.html", recovery_key=new_key, heading="Password reset",
            lead="Your password was reset and all sessions were signed out. The old recovery key no longer works; save this new one.")))
    return render_template("auth/recover.html", error=None)


@bp.get("/account")
@login_required
def account():
    u = g.ctx.user
    return render_template("auth/account.html", sessions=auth.list_sessions(g.db, g.ctx),
                           fingerprint=crypto.fingerprint(bytes(u["enc_pub"]), bytes(u["sig_pub"])))


@bp.post("/account/password")
@login_required
def change_password():
    pw, pw2 = request.form.get("new_password", ""), request.form.get("new_password2", "")
    try:
        if pw != pw2:
            raise ValidationError("The two new passwords do not match.")
        auth.change_password(g.db, g.cfg, g.ctx, request.form.get("current_password", ""), pw)
        flash("Password changed. Other sessions were signed out.", "ok")
    except _USER_ERRORS as err:
        flash(str(err), "error")
    return redirect(url_for("auth.account"))


@bp.post("/account/rotate-keys")
@login_required
def rotate_keys():
    try:
        new_key = documents.rotate_user_keys(g.db, g.cfg, g.srv, g.ctx, request.form.get("password", ""))
    except _USER_ERRORS as err:
        flash(str(err), "error")
        return redirect(url_for("auth.account"))
    return _no_store(make_response(render_template(
        "auth/recovery_key.html", recovery_key=new_key, heading="Keys rotated",
        lead="New encryption and signing keys were created and your documents were re-keyed. The old recovery key is retired; save this new one.")))


@bp.post("/account/sessions/revoke")
@login_required
def revoke_other_sessions():
    n = auth.revoke_sessions(g.db, g.ctx.user_id, keep_sid=g.ctx.sid)
    flash(f"Signed out {n} other session(s).", "ok")
    return redirect(url_for("auth.account"))
