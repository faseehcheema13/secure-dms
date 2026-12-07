"""HTTP-level behaviour: headers, CSRF, sessions, uploads, XSS, admin pages."""
from __future__ import annotations

import io
import re

from werkzeug.test import EnvironBuilder, run_wsgi_app

from app.core import audit, auth, crypto
from app.core import documents as D

from .helpers import PASSWORD, Env, make_web_user, test, watch_tempfiles


@test("web: every response carries CSP, nosniff, frame-deny, no-referrer and no-store")
def t_headers():
    with Env() as env:
        r = env.web().get("/login")
        h = r.headers
        assert "script-src 'self'" in h["Content-Security-Policy"] and "'unsafe-inline'" not in h["Content-Security-Policy"]
        assert h["X-Content-Type-Options"] == "nosniff" and h["X-Frame-Options"] == "DENY"
        assert h["Referrer-Policy"] == "no-referrer" and "no-store" in h["Cache-Control"]
        assert 'style="' not in r.get_data(as_text=True) and "<script>" not in r.get_data(as_text=True)


@test("web: session cookie is HttpOnly + SameSite=Strict; login/logout change server state")
def t_cookies():
    with Env() as env:
        w, _ = make_web_user(env, "alice")
        r = env.web().post("/login", {"username": "alice", "password": PASSWORD})
        flag = [c for c in r.headers.getlist("Set-Cookie") if c.startswith("dms_session")][0]
        assert "HttpOnly" in flag and "SameSite=Strict" in flag
        old = w.cookie()
        assert w.get("/docs").status_code == 200
        w.logout()
        w.c.set_cookie("dms_session", old)  # replay the old cookie after logout
        assert w.get("/docs").status_code == 302  # server forgot the session


@test("web: POST without a valid CSRF token is rejected and audited; a token from another session is useless")
def t_csrf():
    with Env() as env:
        a, _ = make_web_user(env, "alice")
        b, _ = make_web_user(env, "bob")
        doc = a.new_doc()
        assert a.post(f"/docs/{doc}/delete", csrf=False).status_code == 400
        assert a.post(f"/docs/{doc}/delete", {"csrf_token": b.token()}, csrf=False).status_code == 400
        assert a.get(f"/docs/{doc}").status_code == 200  # nothing was deleted
        assert env.web().post("/login", {"username": "alice", "password": PASSWORD}, csrf=False).status_code == 400  # login CSRF
        assert len(env.audit("CSRF_FAILURE", limit=20)) == 3


@test("web: open redirects after login are blocked")
def t_open_redirect():
    with Env() as env:
        env.user("alice")
        for target, expected in (("//evil.example/x", "/docs"), ("https://evil.example", "/docs"), ("/docs/abc", "/docs/abc")):
            w = env.web()
            assert w.login("alice", next_=target).headers["Location"] == expected, target


@test("web: stored XSS payloads in titles are escaped and file names are sanitised")
def t_xss():
    with Env() as env:
        w, _ = make_web_user(env, "alice")
        doc = w.new_doc("<img src=x onerror=alert(1)>.txt", b"x", title="<script>alert('xss')</script>")
        for page in (w.text("/docs"), w.text(f"/docs/{doc}")):
            assert "<script>alert" not in page and "<img" not in page and "&lt;script&gt;" in page


@test("web: upload validation - type allow-list, magic bytes, empty, oversize, browser-hash mismatch")
def t_uploads():
    with Env() as env:
        w, _ = make_web_user(env, "alice")
        cases = [("evil.exe", b"MZ....", "not accepted"), ("fake.pdf", b"just text", "does not look like"),
                 ("empty.txt", b"", "empty"), ("bin.txt", b"abc\x00def", "binary")]
        for name, data, expect in cases:
            assert w.upload(name, data).status_code == 302
            assert expect in w.text("/docs"), name
        assert w.upload("ok.txt", b"hello", client_sha256="00" * 32).status_code == 302
        assert "Upload integrity check failed" in w.text("/docs")
        import hashlib
        good = hashlib.sha256(b"hello").hexdigest()
        assert "/docs/" in w.upload("ok.txt", b"hello", client_sha256=good).headers["Location"]
        assert w.upload("big.txt", b"a" * (5 * 1024 * 1024)).status_code == 413  # limit is 4 MB in the test config
        assert len(env.blob_files()) == 1  # only the one valid upload exists


@test("web: plaintext never touches the disk during upload (no temp files, no marker in the data folder)")
def t_no_plaintext():
    with Env() as env:
        w, _ = make_web_user(env, "alice")
        marker = b"PLAINTEXT-MARKER-77d1c"
        body = marker + b"." * (1_300_000)  # above Werkzeug's 500 KB spool threshold
        token, cookie = w.token(), w.cookie()
        builder = EnvironBuilder(path="/docs/upload", method="POST", environ_overrides={"REMOTE_ADDR": "127.0.0.1"},
                                 data={"csrf_token": token, "file": (io.BytesIO(body), "big.txt")})
        builder.headers["Cookie"] = f"dms_session={cookie}"
        environ = builder.get_environ()  # request body is built BEFORE we start watching
        calls = []
        with watch_tempfiles(calls):
            _, status, _ = run_wsgi_app(env.app.wsgi_app, environ)
        assert status.startswith("302"), status
        assert calls == [], f"temporary files were created: {calls}"
        for path in env.dir.rglob("*"):
            if path.is_file() and path.suffix != ".key":
                assert marker not in path.read_bytes(), f"plaintext found in {path}"


@test("web: downloads are attachments with the stored (not client-supplied) MIME type")
def t_download_headers():
    with Env() as env:
        w, _ = make_web_user(env, "alice")
        doc = w.new_doc("page.txt", b"<html><script>alert(1)</script></html>")
        r = w.download(doc)
        assert r.headers["Content-Disposition"].startswith("attachment;") and r.headers["Content-Type"].startswith("text/plain")
        assert r.headers["X-Content-Type-Options"] == "nosniff" and "no-store" in r.headers["Cache-Control"]
        assert r.get_data() == b"<html><script>alert(1)</script></html>"


@test("web: sharing flow end-to-end - viewer reads, cannot upload; revoke removes access and rotates the key")
def t_share_flow():
    with Env() as env:
        a, _ = make_web_user(env, "alice")
        b, _ = make_web_user(env, "bob")
        doc = a.new_doc("s.txt", b"shared body", "Quarterly Plan XJ-17")
        assert b.download(doc).status_code == 404
        assert a.share(doc, "bob", "viewer").status_code == 302
        assert b.download(doc).get_data() == b"shared body" and "Quarterly Plan XJ-17" in b.text("/docs")
        assert b.post(f"/docs/{doc}/update", files={"file": (io.BytesIO(b"hack"), "s.txt")}).status_code == 403
        assert a.revoke(doc, env.uid("bob")).status_code == 302
        assert b.download(doc).status_code == 404 and "Quarterly Plan XJ-17" not in b.text("/docs")
        assert a.download(doc).get_data() == b"shared body"
        assert env.audit("DOC_REVOKE")[0].find("rekeyed") > 0


@test("web: unknown users, self-sharing and bad roles are rejected without side effects")
def t_share_validation():
    with Env() as env:
        a, _ = make_web_user(env, "alice")
        make_web_user(env, "bob")
        doc = a.new_doc()
        for payload, expect in ((("ghost", "viewer"), "No active user"), (("alice", "viewer"), "already own"), (("bob", "root"), "viewer or editor")):
            a.share(doc, *payload)
            assert expect in a.text(f"/docs/{doc}"), payload
        assert env.db().execute("SELECT COUNT(*) FROM doc_access").fetchone()[0] == 1


@test("web: login throttling by address (429) without revealing which usernames exist")
def t_ip_throttle():
    with Env(ip_fail_limit=4) as env:
        env.user("alice")
        w = env.web("7.7.7.7")
        codes = [w.post("/login", {"username": u, "password": "nope-nope-nope"}).status_code for u in ("alice", "x1", "x2", "x3", "alice")]
        assert codes[:4] == [401] * 4 and codes[4] == 429, codes
        assert env.audit("LOGIN_THROTTLED")
        assert env.web("8.8.8.8").login("alice").status_code == 302  # other addresses are unaffected


@test("web: registration cannot set a role; admin pages are admin-only; admins cannot open user documents")
def t_privilege_surface():
    with Env() as env:
        w = env.web()
        w.post("/register", {"username": "mallory", "password": PASSWORD, "password2": PASSWORD, "role": "admin", "is_admin": "1"})
        assert env.db().execute("SELECT role FROM users WHERE username='mallory'").fetchone()[0] == "user"
        w.login("mallory")
        for path in ("/admin/users", "/admin/audit", "/admin/documents", "/admin/security"):
            assert w.get(path).status_code == 403, path
        assert w.post("/admin/users/1/status", {"status": "disabled"}).status_code == 403
        env.user("root", role="admin")
        alice, _ = make_web_user(env, "alice")
        doc = alice.new_doc("payroll.txt", b"salary data", "Payroll 2026")
        root, _ = None, None
        root = env.web()
        assert root.login("root").status_code == 302
        assert root.download(doc).status_code == 404 and root.get(f"/docs/{doc}").status_code == 404
        page = root.text("/admin/documents")
        assert doc[:12] in page and "Payroll 2026" not in page and "payroll.txt" not in page


@test("web: administrators can verify the audit chain and scan storage without reading anything")
def t_admin_tools():
    with Env() as env:
        env.user("root", role="admin")
        alice, _ = make_web_user(env, "alice")
        alice.new_doc("a.txt", b"aaaa")
        root = env.web(); root.login("root")
        assert "Chain intact" in root.post("/admin/audit/verify").get_data(as_text=True)
        assert "0 failed" in root.post("/admin/security/scan").get_data(as_text=True)
        blob = env.blob_files()[0]
        blob.write_bytes(blob.read_bytes() + b"x")
        scan = root.post("/admin/security/scan").get_data(as_text=True)
        assert "1 failed" in scan and "storage_hash_mismatch" in scan
        assert "INTEGRITY_FAILURE" in root.text("/admin/audit?event=INTEGRITY_FAILURE")
