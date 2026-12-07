"""Shared helpers: disposable installations, a CSRF-aware browser stand-in, test registry."""
from __future__ import annotations

import io
import re
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path

from app import create_app
from app.core import audit, auth
from app.core import db as dbm
from app.core.config import Config

PASSWORD = "Correct-Horse-Battery-9"
_TOKEN = re.compile(r'name="csrf_token" value="([0-9a-f]+)"')
_RECOVERY = re.compile(r'id="recovery-key">([A-Z2-7-]+)<')
_DOC = re.compile(r"/docs/([0-9a-f]{32})")

TESTS = []      # (name, function)
SCENARIOS = []  # (number, title, metadata, function)


def test(name):
    def deco(fn):
        TESTS.append((name, fn))
        return fn
    return deco


def raises(exc, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except exc as err:
        return err
    raise AssertionError(f"expected {exc.__name__} from {getattr(fn, '__name__', fn)}")


class Env:
    """A throw-away installation: its own data directory, secrets, database and Flask app."""

    def __init__(self, **overrides):
        self.dir = Path(tempfile.mkdtemp(prefix="dms-test-"))
        self.cfg = Config.for_testing(self.dir, **overrides)
        self.app = create_app(self.cfg)
        self.srv = self.app.extensions["dms"].srv

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        shutil.rmtree(self.dir, ignore_errors=True)

    def db(self):
        return dbm.connect(self.cfg.db_path, self.srv.audit, self.cfg.anchor_path)

    def web(self, ip="127.0.0.1"):
        return Web(self.app, ip)

    def user(self, name, password=PASSWORD, role="user"):
        db = self.db()
        uid, recovery = auth.register(db, self.cfg, name, password, ip="test", role=role)
        return uid, recovery

    def ctx(self, name, password=PASSWORD):
        """(service context, db connection) for calling core services directly."""
        db = self.db()
        return auth.unlock_context(db, self.cfg, name, password, ip="test"), db

    def uid(self, name):
        db = self.db()
        return db.execute("SELECT id FROM users WHERE username=?", (name,)).fetchone()[0]

    def blob_files(self):
        return sorted(p for p in self.cfg.blob_dir.iterdir() if p.suffix == ".bin")

    def audit(self, event="", doc="", limit=10):
        rows = audit.query(self.db(), event=event, doc_id=doc, limit=limit)
        return [fmt_audit(r) for r in reversed(rows)]


def fmt_audit(r):
    return (f"#{r['seq']} {r['event']} {r['outcome']} actor={r['actor_name'] or '-'} doc={(r['doc_id'] or '-')[:8]} "
            f"ip={r['ip'] or '-'} {r['details']}")


class Web:
    """Minimal browser: cookies + automatic CSRF token. Each Web has its own cookie jar and source IP."""

    def __init__(self, app, ip="127.0.0.1"):
        self.c = app.test_client()
        self.ip = ip
        self.logged_in = False

    def _kw(self, kw):
        kw.setdefault("environ_overrides", {"REMOTE_ADDR": self.ip})
        return kw

    def get(self, path, **kw):
        return self.c.get(path, **self._kw(kw))

    def text(self, path):
        return self.get(path).get_data(as_text=True)

    def token(self):
        m = _TOKEN.search(self.text("/docs" if self.logged_in else "/login"))
        return m.group(1) if m else ""

    def post(self, path, data=None, csrf=True, files=None, **kw):
        data = dict(data or {})
        if csrf:
            data["csrf_token"] = self.token()
        if files:
            data.update(files)
            kw["content_type"] = "multipart/form-data"
        return self.c.post(path, data=data, **self._kw(kw))

    def register(self, username, password=PASSWORD):
        r = self.post("/register", {"username": username, "password": password, "password2": password})
        m = _RECOVERY.search(r.get_data(as_text=True))
        return r, (m.group(1) if m else None)

    def login(self, username, password=PASSWORD, next_=None):
        r = self.post("/login" + (f"?next={next_}" if next_ else ""), {"username": username, "password": password})
        self.logged_in = r.status_code == 302
        return r

    def logout(self):
        r = self.post("/logout")
        self.logged_in = False
        return r

    def upload(self, filename, content, title=None, client_sha256=None):
        data = {}
        if title is not None:
            data["title"] = title
        if client_sha256:
            data["client_sha256"] = client_sha256
        return self.post("/docs/upload", data, files={"file": (io.BytesIO(content), filename)})

    def new_doc(self, filename="note.txt", content=b"hello", title=None):
        r = self.upload(filename, content, title)
        assert r.status_code == 302, f"upload failed: {r.status_code}"
        return _DOC.search(r.headers["Location"]).group(1)

    def share(self, doc, user, role="viewer", expires="never"):
        return self.post(f"/docs/{doc}/share", {"username": user, "role": role, "expires": expires})

    def revoke(self, doc, user_id):
        return self.post(f"/docs/{doc}/revoke/{user_id}")

    def download(self, doc):
        return self.get(f"/docs/{doc}/download")

    def cookie(self, name="dms_session"):
        c = self.c.get_cookie(name)
        return c.value if c else None


def make_web_user(env, name, password=PASSWORD, ip="127.0.0.1"):
    """Register through the web UI and sign in. Returns (Web, recovery_key)."""
    w = env.web(ip)
    _, recovery = w.register(name, password)
    assert w.login(name, password).status_code == 302
    return w, recovery


@contextmanager
def watch_tempfiles(record):
    """Record every attempt to create a temporary file while the block runs."""
    import tempfile as tf
    import werkzeug.formparser as fp
    names = ["TemporaryFile", "NamedTemporaryFile", "SpooledTemporaryFile", "mkstemp", "mkdtemp"]
    saved = {n: getattr(tf, n) for n in names}
    saved_fp = getattr(fp, "SpooledTemporaryFile", None)

    def wrap(name, original):
        def inner(*a, **k):
            record.append(name)
            return original(*a, **k)
        return inner

    try:
        for n in names:
            setattr(tf, n, wrap(n, saved[n]))
        if saved_fp is not None:
            fp.SpooledTemporaryFile = wrap("SpooledTemporaryFile(formparser)", saved_fp)
        yield
    finally:
        for n in names:
            setattr(tf, n, saved[n])
        if saved_fp is not None:
            fp.SpooledTemporaryFile = saved_fp
