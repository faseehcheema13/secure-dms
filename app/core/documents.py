"""Document service: the ONLY module that touches blobs, document keys and ACL rows.

Pipeline for an upload (all in RAM, plaintext never touches disk):
  validate -> SHA-256 -> AES-256-GCM(DEK, AAD=id|version) -> random-named blob file
  -> DEK wrapped for the owner's X25519 key -> Ed25519 signature over (id, version, SHA-256)
  -> metadata (title, filename, size, hash) encrypted with the same DEK.
Every read re-verifies: storage hash + server MAC, GCM tag, metadata tag, plaintext hash, signature.
Every operation authorizes inside the same transaction that performs it.
"""
from __future__ import annotations

import os
import re
import time
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from . import AccessDenied, IntegrityViolation, ValidationError, access, audit, crypto
from .auth import SessionContext
from .config import ALLOWED_EXTENSIONS, Config, ServerKeys
from .db import DB, tx

BLOB_NAME_RE = re.compile(r"^[0-9a-f]{32}\.bin$")
MAX_SHARE_SECONDS = 366 * 24 * 3600

_MAGIC = {
    ".pdf": (b"%PDF-",), ".png": (b"\x89PNG\r\n\x1a\n",), ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"), ".docx": (b"PK\x03\x04",), ".xlsx": (b"PK\x03\x04",),
    ".pptx": (b"PK\x03\x04",), ".zip": (b"PK\x03\x04", b"PK\x05\x06"),
}
_TEXT_TYPES = {".txt", ".md", ".csv"}


# ============================================================ small helpers
def _actor(ctx: SessionContext) -> dict:
    return {"actor_id": ctx.user_id, "actor_name": ctx.user["username"], "ip": ctx.ip}


@contextmanager
def _op(db: DB, ctx: SessionContext, write: bool = True):
    """Transaction + denial/integrity audit. Must not be nested inside another transaction."""
    try:
        with tx(db, write=write):
            yield
    except AccessDenied as err:
        access.log_denial(db, ctx.user, err, ctx.ip)
        raise
    except IntegrityViolation as err:
        audit.append(db, "INTEGRITY_FAILURE", "FAILURE", doc_id=err.doc_id, details={"reason": err.reason}, **_actor(ctx))
        raise


@dataclass
class _Blobs:
    created: List[str] = field(default_factory=list)   # delete if the operation fails
    obsolete: List[str] = field(default_factory=list)  # delete once the operation commits


@contextmanager
def _blobs(cfg: Config):
    """Keeps files and DB rows consistent: orphan new blobs on failure, drop old blobs on success."""
    tracker = _Blobs()
    try:
        yield tracker
    except BaseException:
        for name in tracker.created:
            _delete_blob(cfg, name)
        raise
    else:
        for name in tracker.obsolete:
            _delete_blob(cfg, name)


def sanitize_filename(name: str) -> str:
    name = unicodedata.normalize("NFKC", name or "").replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '<>:"|?*').strip(" .")
    if not name:
        raise ValidationError("The file name is empty or invalid.")
    ext = Path(name).suffix
    stem = name[: len(name) - len(ext)] if ext else name
    return stem[: max(1, 120 - len(ext))] + ext


def _clean_title(title: Optional[str], fallback: str) -> str:
    cleaned = "".join(ch for ch in (title or "") if ch.isprintable()).strip()[:120]
    return cleaned or fallback


def _validate_upload(cfg: Config, filename: str, data: bytes, client_sha256: Optional[str]):
    name = sanitize_filename(filename)
    ext = Path(name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValidationError(f"Files of type '{ext or 'none'}' are not accepted. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}.")
    if not data:
        raise ValidationError("The file is empty.")
    if len(data) > cfg.max_upload_bytes:
        raise ValidationError(f"The file is larger than the {cfg.max_upload_bytes // (1024 * 1024)} MB limit.")
    sigs = _MAGIC.get(ext)
    if sigs and not data.startswith(sigs):
        raise ValidationError(f"The content does not look like a real {ext} file.")
    if ext in _TEXT_TYPES and b"\x00" in data[:4096]:
        raise ValidationError("A text file must not contain binary data.")
    plain_sha = crypto.sha256(data)
    if client_sha256 and client_sha256.strip().lower() != plain_sha.hex():
        raise ValidationError("Upload integrity check failed: the bytes received differ from the file hashed in your browser.")
    return name, ext, plain_sha


# ============================================================== blob storage
def _blob_path(cfg: Config, name: str, doc_id=None) -> Path:
    if not isinstance(name, str) or not BLOB_NAME_RE.match(name):
        raise IntegrityViolation(doc_id, "invalid_blob_name")  # DB row tampered: never build a path from it
    return cfg.blob_dir / name


def _write_blob(cfg: Config, data: bytes) -> str:
    name = os.urandom(16).hex() + ".bin"
    final, tmp = cfg.blob_dir / name, cfg.blob_dir / (name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, final)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return name


def _delete_blob(cfg: Config, name: Optional[str]) -> None:
    """Best-effort overwrite then unlink. (SSD/journaling filesystems can keep remnants -
    the real guarantee is crypto-shredding: the wrapped keys are deleted.)"""
    if not name or not BLOB_NAME_RE.match(name):
        return
    path = cfg.blob_dir / name
    try:
        size = path.stat().st_size
        with open(path, "r+b") as fh:
            fh.write(b"\x00" * size)
            fh.flush()
            os.fsync(fh.fileno())
        path.unlink()
    except OSError:
        pass


def _blob_mac(srv: ServerKeys, doc_id: str, name: str, version: int, epoch: int, sha: bytes) -> bytes:
    return crypto.hmac_sha256(srv.integrity, f"dms/blob/v1|{doc_id}|{name}|{version}|{epoch}|".encode() + sha)


def _check_storage(cfg: Config, srv: ServerKeys, doc) -> bytes:
    """Layer 1+2: stored ciphertext must match the recorded SHA-256 and the server-keyed MAC."""
    doc_id, name = doc["id"], doc["blob_name"]
    if not name:
        raise IntegrityViolation(doc_id, "blob_not_recorded")
    path = _blob_path(cfg, name, doc_id)
    try:
        ct = path.read_bytes()
    except FileNotFoundError:
        raise IntegrityViolation(doc_id, "blob_missing") from None
    except OSError:
        raise IntegrityViolation(doc_id, "blob_unreadable") from None
    if not crypto.constant_time_equal(crypto.sha256(ct), bytes(doc["blob_sha256"] or b"")):
        raise IntegrityViolation(doc_id, "storage_hash_mismatch")
    expected = _blob_mac(srv, doc_id, name, doc["version"], doc["key_epoch"], bytes(doc["blob_sha256"]))
    if not crypto.constant_time_equal(expected, bytes(doc["blob_mac"] or b"")):
        raise IntegrityViolation(doc_id, "storage_mac_invalid")
    return ct


# ========================================================== key / signer helpers
def _load_dek(ctx: SessionContext, doc, grant) -> bytes:
    if grant["wrap_epoch"] != doc["key_epoch"]:
        raise IntegrityViolation(doc["id"], "stale_key_epoch")
    try:
        return crypto.unwrap_dek(bytes(grant["wrapped_dek"]), ctx.keys.enc_priv, doc["id"], ctx.user_id, grant["wrap_epoch"])
    except crypto.CryptoError:
        raise IntegrityViolation(doc["id"], "wrapped_key_invalid") from None


def _signer(db: DB, signer_id, key_id):
    u = db.execute("SELECT username, sig_pub, enc_pub, key_id FROM users WHERE id=?", (signer_id,)).fetchone()
    if u is None:
        return None, None, None
    if u["key_id"] == key_id:
        return u["username"], bytes(u["sig_pub"]), crypto.fingerprint(bytes(u["enc_pub"]), bytes(u["sig_pub"]))
    r = db.execute("SELECT enc_pub, sig_pub FROM retired_keys WHERE user_id=? AND key_id=?", (signer_id, key_id)).fetchone()
    if r is None:
        return u["username"], None, None
    return u["username"], bytes(r["sig_pub"]), crypto.fingerprint(bytes(r["enc_pub"]), bytes(r["sig_pub"]))


@dataclass
class Opened:
    data: bytes
    meta: dict
    signer: Optional[str]
    signer_key_id: Optional[int]
    signer_fp: Optional[str]


def _open_document(db: DB, cfg: Config, srv: ServerKeys, ctx: SessionContext, doc, grant) -> Opened:
    """Full verification chain. Any failure -> IntegrityViolation (and the data is NOT released)."""
    doc_id = doc["id"]
    dek = _load_dek(ctx, doc, grant)
    ct = _check_storage(cfg, srv, doc)
    try:
        data = crypto.decrypt_content(dek, ct, doc_id, doc["version"])  # Layer 3: GCM tag + AAD(id, version)
    except crypto.CryptoError:
        raise IntegrityViolation(doc_id, "authentication_tag_invalid") from None
    try:
        meta = crypto.decrypt_meta(dek, bytes(doc["meta_ct"] or b""), doc_id, doc["version"])
    except crypto.CryptoError:
        raise IntegrityViolation(doc_id, "metadata_tag_invalid") from None
    plain_sha = crypto.sha256(data)
    if plain_sha.hex() != meta.get("sha256"):  # Layer 4: plaintext hash recorded inside the encrypted metadata
        raise IntegrityViolation(doc_id, "plaintext_hash_mismatch")
    signer, pub, fp = _signer(db, doc["signer_id"], doc["signer_key_id"])
    if pub is None or not crypto.verify_document(pub, bytes(doc["signature"] or b""), doc_id, doc["version"], plain_sha):
        raise IntegrityViolation(doc_id, "signature_invalid")  # Layer 5: author's Ed25519 signature
    return Opened(data, meta, signer, doc["signer_key_id"], fp)


# =============================================================== create/update
def create_document(db: DB, cfg: Config, srv: ServerKeys, ctx: SessionContext, filename: str, data: bytes,
                    title: Optional[str] = None, client_sha256: Optional[str] = None) -> str:
    name, ext, plain_sha = _validate_upload(cfg, filename, data, client_sha256)
    doc_id, version, epoch, now = os.urandom(16).hex(), 1, 1, time.time()  # 128 random bits
    dek = crypto.new_dek()
    ct = crypto.encrypt_content(dek, data, doc_id, version)
    meta = {"title": _clean_title(title, name), "filename": name, "mime": ALLOWED_EXTENSIONS[ext],
            "size": len(data), "sha256": plain_sha.hex()}
    with _blobs(cfg) as blobs:
        with _op(db, ctx):
            blob = _write_blob(cfg, ct)
            blobs.created.append(blob)
            sha = crypto.sha256(ct)
            db.execute(
                "INSERT INTO documents (id, owner_id, version, key_epoch, blob_name, blob_sha256, blob_mac, size_ct, meta_ct,"
                " signer_id, signer_key_id, signature, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (doc_id, ctx.user_id, version, epoch, blob, sha, _blob_mac(srv, doc_id, blob, version, epoch, sha), len(ct),
                 crypto.encrypt_meta(dek, meta, doc_id, version), ctx.user_id, ctx.user["key_id"],
                 crypto.sign_document(ctx.keys.sig_priv, doc_id, version, plain_sha), now, now))
            db.execute(
                "INSERT INTO doc_access (doc_id, user_id, role, granted_by, granted_at, wrap_epoch, wrapped_dek)"
                " VALUES (?,?,?,?,?,?,?)",
                (doc_id, ctx.user_id, "owner", ctx.user_id, now, epoch,
                 crypto.wrap_dek(dek, ctx.user["enc_pub"], doc_id, ctx.user_id, epoch)))
            audit.append(db, "DOC_UPLOAD", "SUCCESS", doc_id=doc_id, details={"version": version, "size_ct": len(ct)}, **_actor(ctx))
    return doc_id


def update_document(db: DB, cfg: Config, srv: ServerKeys, ctx: SessionContext, doc_id: str, filename: str, data: bytes,
                    title: Optional[str] = None, client_sha256: Optional[str] = None) -> int:
    with _blobs(cfg) as blobs:
        with _op(db, ctx):
            doc, grant = access.authorize_doc(db, ctx.user, doc_id, "doc.update")  # authorize BEFORE looking at the payload
            name, ext, plain_sha = _validate_upload(cfg, filename, data, client_sha256)
            dek = _load_dek(ctx, doc, grant)
            try:
                old_title = crypto.decrypt_meta(dek, bytes(doc["meta_ct"] or b""), doc_id, doc["version"]).get("title")
            except crypto.CryptoError:
                old_title = None  # damaged metadata does not block replacing the file
            version = doc["version"] + 1
            ct = crypto.encrypt_content(dek, data, doc_id, version)
            meta = {"title": _clean_title(title, old_title or name), "filename": name, "mime": ALLOWED_EXTENSIONS[ext],
                    "size": len(data), "sha256": plain_sha.hex()}
            blob = _write_blob(cfg, ct)
            blobs.created.append(blob)
            if doc["blob_name"]:
                blobs.obsolete.append(doc["blob_name"])
            sha = crypto.sha256(ct)
            db.execute(
                "UPDATE documents SET version=?, blob_name=?, blob_sha256=?, blob_mac=?, size_ct=?, meta_ct=?, signer_id=?,"
                " signer_key_id=?, signature=?, updated_at=? WHERE id=?",
                (version, blob, sha, _blob_mac(srv, doc_id, blob, version, doc["key_epoch"], sha), len(ct),
                 crypto.encrypt_meta(dek, meta, doc_id, version), ctx.user_id, ctx.user["key_id"],
                 crypto.sign_document(ctx.keys.sig_priv, doc_id, version, plain_sha), time.time(), doc_id))
            audit.append(db, "DOC_UPDATE", "SUCCESS", doc_id=doc_id, details={"version": version, "size_ct": len(ct)}, **_actor(ctx))
    return version


# ============================================================== read / list
@dataclass
class Download:
    filename: str
    mime: str
    data: bytes
    sha256: str
    version: int


def read_document(db: DB, cfg: Config, srv: ServerKeys, ctx: SessionContext, doc_id: str) -> Download:
    with _op(db, ctx, write=False):
        doc, grant = access.authorize_doc(db, ctx.user, doc_id, "doc.read")
        opened = _open_document(db, cfg, srv, ctx, doc, grant)
        version = doc["version"]
    audit.append(db, "DOC_DOWNLOAD", "SUCCESS", doc_id=doc_id, details={"version": version}, **_actor(ctx))
    ext = Path(opened.meta["filename"]).suffix.lower()
    return Download(opened.meta["filename"], ALLOWED_EXTENSIONS.get(ext, "application/octet-stream"), opened.data,
                    opened.meta["sha256"], version)


def list_documents(db: DB, ctx: SessionContext) -> List[dict]:
    now = time.time()
    rows = db.execute(
        "SELECT d.id, d.version, d.key_epoch, d.meta_ct, d.updated_at, d.owner_id, u.username AS owner_name, a.role,"
        " a.expires_at, a.wrap_epoch, a.wrapped_dek,"
        " (SELECT COUNT(*) FROM doc_access x WHERE x.doc_id=d.id AND x.user_id != d.owner_id) AS shares"
        " FROM doc_access a JOIN documents d ON d.id=a.doc_id JOIN users u ON u.id=d.owner_id"
        " WHERE a.user_id=? AND d.deleted_at IS NULL AND (a.expires_at IS NULL OR a.expires_at > ?)"
        " ORDER BY d.updated_at DESC", (ctx.user_id, now)).fetchall()
    out, failed = [], []
    for r in rows:
        item = {"id": r["id"], "role": r["role"], "owner": r["owner_name"], "version": r["version"],
                "updated_at": r["updated_at"], "expires_at": r["expires_at"],
                "shares": r["shares"] if r["role"] == "owner" else None, "title": None, "size": None, "problem": None}
        try:
            if r["wrap_epoch"] != r["key_epoch"]:
                raise crypto.CryptoError("stale")
            dek = crypto.unwrap_dek(bytes(r["wrapped_dek"]), ctx.keys.enc_priv, r["id"], ctx.user_id, r["wrap_epoch"])
            meta = crypto.decrypt_meta(dek, bytes(r["meta_ct"] or b""), r["id"], r["version"])
            item["title"], item["size"] = meta.get("title"), meta.get("size")
        except crypto.CryptoError:
            item["title"], item["problem"] = "(unreadable: integrity check failed)", True
            failed.append(r["id"])
        out.append(item)
    for doc_id in failed:
        audit.append(db, "INTEGRITY_FAILURE", "FAILURE", doc_id=doc_id, details={"reason": "metadata_unreadable_in_list"}, **_actor(ctx))
    return out


def list_grants(db: DB, doc_id: str) -> List[dict]:
    rows = db.execute(
        "SELECT a.user_id, a.role, a.granted_at, a.expires_at, u.username, u.enc_pub, u.sig_pub FROM doc_access a"
        " JOIN users u ON u.id=a.user_id WHERE a.doc_id=? ORDER BY a.role='owner' DESC, u.username", (doc_id,)).fetchall()
    return [{"user_id": r["user_id"], "username": r["username"], "role": r["role"], "granted_at": r["granted_at"],
             "expires_at": r["expires_at"], "fingerprint": crypto.fingerprint(bytes(r["enc_pub"]), bytes(r["sig_pub"]))} for r in rows]


def get_document_detail(db: DB, cfg: Config, srv: ServerKeys, ctx: SessionContext, doc_id: str) -> dict:
    problem, opened, meta, detail, pending = None, None, None, {}, False
    with _op(db, ctx, write=False):
        doc, grant = access.authorize_doc(db, ctx.user, doc_id, "doc.read")
        pending = bool(doc["rekey_pending"]) and grant["role"] == "owner"
        try:
            opened = _open_document(db, cfg, srv, ctx, doc, grant)
            meta = opened.meta
        except IntegrityViolation as err:
            problem = err.reason
            try:  # still show the title if only the content was damaged
                meta = crypto.decrypt_meta(_load_dek(ctx, doc, grant), bytes(doc["meta_ct"] or b""), doc_id, doc["version"])
            except (crypto.CryptoError, IntegrityViolation):
                meta = None
        owner = db.execute("SELECT username FROM users WHERE id=?", (doc["owner_id"],)).fetchone()["username"]
        detail = {
            "id": doc_id, "role": grant["role"], "owner": owner, "version": doc["version"], "key_epoch": doc["key_epoch"],
            "created_at": doc["created_at"], "updated_at": doc["updated_at"], "expires_at": grant["expires_at"],
            "size_ct": doc["size_ct"], "verified": problem is None, "problem": problem,
            "title": (meta or {}).get("title") or "(unreadable)", "filename": (meta or {}).get("filename"),
            "size": (meta or {}).get("size"), "sha256": (meta or {}).get("sha256"),
            "signer": opened.signer if opened else None, "signer_fp": opened.signer_fp if opened else None,
            "signer_key_id": opened.signer_key_id if opened else None,
            "grants": list_grants(db, doc_id) if "doc.share" in access.DOC_PERMISSIONS[grant["role"]] else [],
            "activity": audit.query(db, doc_id=doc_id, limit=25) if "doc.activity" in access.DOC_PERMISSIONS[grant["role"]] else [],
        }
    if problem:
        audit.append(db, "INTEGRITY_FAILURE", "FAILURE", doc_id=doc_id, details={"reason": problem}, **_actor(ctx))
    audit.append(db, "DOC_VIEW", "SUCCESS", doc_id=doc_id, **_actor(ctx))
    if pending and problem is None:  # lazy re-key after a grant expired: only the owner holds the key needed
        try:
            detail["key_epoch"] = rekey_document(db, cfg, srv, ctx, doc_id, reason="grant_expiry")
            detail["rekeyed_now"] = True
        except (IntegrityViolation, AccessDenied):
            pass  # already audited; the page still renders
    return detail


# ======================================================= sharing / revocation
def share_document(db: DB, cfg: Config, srv: ServerKeys, ctx: SessionContext, doc_id: str, target_username: str,
                   role: str, expires_in: Optional[int] = None) -> None:
    if role not in ("viewer", "editor"):
        raise ValidationError("Role must be viewer or editor.")
    if expires_in is not None and not (1 <= int(expires_in) <= MAX_SHARE_SECONDS):
        raise ValidationError("Invalid expiry.")
    with _op(db, ctx):
        doc, grant = access.authorize_doc(db, ctx.user, doc_id, "doc.share")
        target = db.execute("SELECT id, username, status, enc_pub FROM users WHERE username=?",
                            ((target_username or "").strip().lower(),)).fetchone()
        if target is None or target["status"] != "active":
            raise ValidationError("No active user with that username.")
        if target["id"] == ctx.user_id:
            raise ValidationError("You already own this document.")
        dek = _load_dek(ctx, doc, grant)
        now = time.time()
        expires_at = now + int(expires_in) if expires_in else None
        db.execute(
            "INSERT OR REPLACE INTO doc_access (doc_id, user_id, role, granted_by, granted_at, expires_at, wrap_epoch, wrapped_dek)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (doc_id, target["id"], role, ctx.user_id, now, expires_at, doc["key_epoch"],
             crypto.wrap_dek(dek, bytes(target["enc_pub"]), doc_id, target["id"], doc["key_epoch"])))
        audit.append(db, "DOC_SHARE", "SUCCESS", doc_id=doc_id, target=target["username"],
                     details={"role": role, "expires_at": expires_at}, **_actor(ctx))


def _rekey_in_tx(db: DB, cfg: Config, srv: ServerKeys, ctx: SessionContext, doc, grant, blobs: _Blobs,
                 exclude: frozenset = frozenset(), owner_pub: Optional[bytes] = None) -> int:
    """Rotate the DEK, re-encrypt content + metadata, re-wrap for every remaining valid grantee.

    Grants that are excluded (revoked) or expired are deleted. Caller holds the write transaction."""
    doc_id = doc["id"]
    old_dek = _load_dek(ctx, doc, grant)
    ct = _check_storage(cfg, srv, doc)
    try:
        data = crypto.decrypt_content(old_dek, ct, doc_id, doc["version"])
        meta = crypto.decrypt_meta(old_dek, bytes(doc["meta_ct"] or b""), doc_id, doc["version"])
    except crypto.CryptoError:
        raise IntegrityViolation(doc_id, "authentication_tag_invalid") from None
    epoch, dek, now = doc["key_epoch"] + 1, crypto.new_dek(), time.time()
    new_ct = crypto.encrypt_content(dek, data, doc_id, doc["version"])
    name = _write_blob(cfg, new_ct)
    blobs.created.append(name)
    if doc["blob_name"]:
        blobs.obsolete.append(doc["blob_name"])
    sha = crypto.sha256(new_ct)
    grantees = db.execute(
        "SELECT a.user_id, u.enc_pub FROM doc_access a JOIN users u ON u.id=a.user_id"
        " WHERE a.doc_id=? AND (a.expires_at IS NULL OR a.expires_at > ?)", (doc_id, now)).fetchall()
    db.execute(
        "UPDATE documents SET blob_name=?, blob_sha256=?, blob_mac=?, size_ct=?, meta_ct=?, key_epoch=?, rekey_pending=0 WHERE id=?",
        (name, sha, _blob_mac(srv, doc_id, name, doc["version"], epoch, sha), len(new_ct),
         crypto.encrypt_meta(dek, meta, doc_id, doc["version"]), epoch, doc_id))
    for g in grantees:
        if g["user_id"] in exclude:
            continue
        pub = owner_pub if (owner_pub is not None and g["user_id"] == doc["owner_id"]) else bytes(g["enc_pub"])
        db.execute("UPDATE doc_access SET wrapped_dek=?, wrap_epoch=? WHERE doc_id=? AND user_id=?",
                   (crypto.wrap_dek(dek, pub, doc_id, g["user_id"], epoch), epoch, doc_id, g["user_id"]))
    db.execute("DELETE FROM doc_access WHERE doc_id=? AND wrap_epoch != ?", (doc_id, epoch))
    return epoch


def revoke_share(db: DB, cfg: Config, srv: ServerKeys, ctx: SessionContext, doc_id: str, target_user_id: int) -> None:
    """Remove a grant AND rotate the document key so the old wrapped key is cryptographically useless."""
    with _blobs(cfg) as blobs:
        with _op(db, ctx):
            doc, grant = access.authorize_doc(db, ctx.user, doc_id, "doc.share")
            target = db.execute(
                "SELECT a.role, u.username FROM doc_access a JOIN users u ON u.id=a.user_id WHERE a.doc_id=? AND a.user_id=?",
                (doc_id, target_user_id)).fetchone()
            if target is None or target["role"] == "owner":
                raise ValidationError("That user has no shared access to this document.")
            try:
                epoch = _rekey_in_tx(db, cfg, srv, ctx, doc, grant, blobs, exclude=frozenset({target_user_id}))
                rekeyed = True
            except IntegrityViolation as err:
                # Fail safe: a damaged document must never keep a revoked user's access alive.
                db.execute("DELETE FROM doc_access WHERE doc_id=? AND user_id=?", (doc_id, target_user_id))
                db.execute("UPDATE documents SET rekey_pending=1 WHERE id=?", (doc_id,))
                epoch, rekeyed = doc["key_epoch"], False
                audit.append(db, "INTEGRITY_FAILURE", "FAILURE", doc_id=doc_id,
                             details={"reason": err.reason, "during": "revoke"}, **_actor(ctx))
            audit.append(db, "DOC_REVOKE", "SUCCESS", doc_id=doc_id, target=target["username"],
                         details={"rekeyed": rekeyed, "key_epoch": epoch}, **_actor(ctx))


def rekey_document(db: DB, cfg: Config, srv: ServerKeys, ctx: SessionContext, doc_id: str, reason: str = "manual") -> int:
    with _blobs(cfg) as blobs:
        with _op(db, ctx):
            doc, grant = access.authorize_doc(db, ctx.user, doc_id, "doc.share")
            epoch = _rekey_in_tx(db, cfg, srv, ctx, doc, grant, blobs)
            audit.append(db, "DOC_REKEY", "SUCCESS", doc_id=doc_id, details={"reason": reason, "key_epoch": epoch}, **_actor(ctx))
    return epoch


def cleanup_expired_grants(db: DB) -> int:
    """Housekeeping: drop expired grants (and their wrapped keys); flag the document for re-keying."""
    now = time.time()
    rows = db.execute("SELECT a.doc_id, a.user_id, u.username FROM doc_access a JOIN users u ON u.id=a.user_id"
                      " WHERE a.expires_at IS NOT NULL AND a.expires_at <= ?", (now,)).fetchall()
    if not rows:
        return 0
    with tx(db):
        for r in rows:
            db.execute("DELETE FROM doc_access WHERE doc_id=? AND user_id=?", (r["doc_id"], r["user_id"]))
            db.execute("UPDATE documents SET rekey_pending=1 WHERE id=?", (r["doc_id"],))
            audit.append(db, "GRANT_EXPIRED", "INFO", doc_id=r["doc_id"], target=r["username"])
    return len(rows)


# ================================================================== deletion
def _tombstone(db: DB, doc, blobs: _Blobs) -> None:
    """Crypto-shredding: drop every wrapped key and the blob; keep a metadata-free tombstone row."""
    db.execute("UPDATE documents SET deleted_at=?, blob_name=NULL, blob_sha256=NULL, blob_mac=NULL, meta_ct=NULL,"
               " signature=NULL, size_ct=NULL, rekey_pending=0 WHERE id=?", (time.time(), doc["id"]))
    db.execute("DELETE FROM doc_access WHERE doc_id=?", (doc["id"],))
    if doc["blob_name"]:
        blobs.obsolete.append(doc["blob_name"])


def delete_document(db: DB, cfg: Config, ctx: SessionContext, doc_id: str) -> None:
    with _blobs(cfg) as blobs:
        with _op(db, ctx):
            doc, _ = access.authorize_doc(db, ctx.user, doc_id, "doc.delete")
            _tombstone(db, doc, blobs)
            audit.append(db, "DOC_DELETE", "SUCCESS", doc_id=doc_id, **_actor(ctx))


# ===================================================== key rotation (compromise)
def rotate_user_keys(db: DB, cfg: Config, srv: ServerKeys, ctx: SessionContext, password: str) -> str:
    """Replace the user's key pairs after a suspected compromise. Returns the NEW recovery key.

    Owned documents get a new DEK (the old wrapped key may have leaked); documents shared WITH the user
    are re-wrapped to the new public key and flagged so their owner re-keys them. Old public keys are
    retired (not deleted) so earlier signatures stay verifiable."""
    from .auth import verify_password_for  # local import: auth does not depend on documents

    row, kek = verify_password_for(db, ctx, password, ctx.ip)
    new_keys = crypto.generate_user_keys()
    rec_raw, rec_display = crypto.new_recovery_key()
    with _blobs(cfg) as blobs:
        with _op(db, ctx):
            now = time.time()
            cur = db.execute("SELECT * FROM users WHERE id=?", (ctx.user_id,)).fetchone()
            if cur["key_id"] != ctx.user["key_id"]:
                raise ValidationError("Keys were already rotated in another session. Sign in again.")
            skipped = []

            def rewrap_only(doc, g):
                """Damaged document: cannot re-encrypt, but keep the user's access via the new key."""
                db.execute("UPDATE doc_access SET wrapped_dek=? WHERE doc_id=? AND user_id=?",
                           (crypto.wrap_dek(_load_dek(ctx, doc, g), new_keys.enc_pub, g["doc_id"], ctx.user_id,
                                           g["wrap_epoch"]), g["doc_id"], ctx.user_id))
                db.execute("UPDATE documents SET rekey_pending=1 WHERE id=?", (g["doc_id"],))

            for g in db.execute(
                    "SELECT a.*, d.owner_id FROM doc_access a JOIN documents d ON d.id=a.doc_id"
                    " WHERE a.user_id=? AND d.deleted_at IS NULL", (ctx.user_id,)).fetchall():
                doc = db.execute("SELECT * FROM documents WHERE id=?", (g["doc_id"],)).fetchone()
                if g["expires_at"] is not None and g["expires_at"] <= now:
                    db.execute("DELETE FROM doc_access WHERE doc_id=? AND user_id=?", (g["doc_id"], ctx.user_id))
                    db.execute("UPDATE documents SET rekey_pending=1 WHERE id=?", (g["doc_id"],))
                    continue
                try:
                    if g["role"] == "owner":
                        try:
                            _rekey_in_tx(db, cfg, srv, ctx, doc, g, blobs, owner_pub=new_keys.enc_pub)
                        except IntegrityViolation as err:
                            skipped.append((g["doc_id"], err.reason))
                            rewrap_only(doc, g)
                    else:
                        rewrap_only(doc, g)  # the owner must re-key later: flagged by rewrap_only
                except IntegrityViolation as err:
                    skipped.append((g["doc_id"], err.reason))
            for doc_id, reason in skipped:
                audit.append(db, "INTEGRITY_FAILURE", "FAILURE", doc_id=doc_id,
                             details={"reason": reason, "during": "key_rotation"}, **_actor(ctx))
            db.execute("INSERT INTO retired_keys (user_id, key_id, enc_pub, sig_pub, retired_at) VALUES (?,?,?,?,?)",
                       (ctx.user_id, cur["key_id"], cur["enc_pub"], cur["sig_pub"], now))
            db.execute("UPDATE users SET enc_pub=?, sig_pub=?, key_id=key_id+1, enc_priv=?, rec_priv=? WHERE id=?",
                       (new_keys.enc_pub, new_keys.sig_pub, crypto.wrap_private(kek, row["username"], new_keys, "pw"),
                        crypto.wrap_private(crypto.recovery_kek(rec_raw), row["username"], new_keys, "rec"), ctx.user_id))
            db.execute("DELETE FROM sessions WHERE user_id=? AND sid IS NOT ?", (ctx.user_id, ctx.sid))
            if ctx.sid:
                db.execute("UPDATE sessions SET key_blob=? WHERE sid=?", (crypto.seal_session_keys(ctx.wrap_key, ctx.sid, new_keys), ctx.sid))
            audit.append(db, "KEY_ROTATE", "SUCCESS", details={"key_id": cur["key_id"] + 1}, **_actor(ctx))
    ctx.keys = new_keys
    ctx.user = dict(ctx.user, enc_pub=new_keys.enc_pub, sig_pub=new_keys.sig_pub, key_id=ctx.user["key_id"] + 1)
    return rec_display


# ============================================================ admin (no content)
def list_documents_meta(db: DB, ctx: SessionContext) -> List[dict]:
    """Administrators see storage-level facts only: no titles, no names, no content, no keys."""
    access.require_system(db, ctx, "doc.list_metadata")
    rows = db.execute(
        "SELECT d.id, u.username AS owner, d.version, d.key_epoch, d.size_ct, d.created_at, d.updated_at, d.deleted_at,"
        " d.rekey_pending, (SELECT COUNT(*) FROM doc_access x WHERE x.doc_id=d.id) AS grants"
        " FROM documents d JOIN users u ON u.id=d.owner_id ORDER BY d.created_at DESC").fetchall()
    return [dict(r) for r in rows]


def admin_purge_document(db: DB, cfg: Config, ctx: SessionContext, doc_id: str) -> None:
    access.require_system(db, ctx, "doc.purge")
    with _blobs(cfg) as blobs:
        with _op(db, ctx):
            doc = db.execute("SELECT d.*, u.username AS owner_name FROM documents d JOIN users u ON u.id=d.owner_id WHERE d.id=?",
                             ((doc_id or "")[:64],)).fetchone()
            if doc is None or doc["deleted_at"] is not None:
                raise ValidationError("Document not found.")
            _tombstone(db, doc, blobs)
            audit.append(db, "ADMIN_DOC_PURGE", "SUCCESS", doc_id=doc["id"], target=doc["owner_name"], **_actor(ctx))


def scan_storage(db: DB, cfg: Config, srv: ServerKeys, ctx: SessionContext) -> dict:
    """Detect modified / missing / orphaned blobs WITHOUT any ability to decrypt them."""
    access.require_system(db, ctx, "storage.scan")
    findings, referenced = [], set()
    for doc in db.execute("SELECT d.*, u.username AS owner_name FROM documents d JOIN users u ON u.id=d.owner_id"
                          " WHERE d.deleted_at IS NULL").fetchall():
        referenced.add(doc["blob_name"])
        status, reason = "ok", ""
        try:
            _check_storage(cfg, srv, doc)
        except IntegrityViolation as err:
            status, reason = "FAILED", err.reason
        findings.append({"doc_id": doc["id"], "owner": doc["owner_name"], "status": status, "reason": reason})
    orphans = sorted(p.name for p in cfg.blob_dir.glob("*.bin") if p.name not in referenced)
    failed = [f for f in findings if f["status"] != "ok"]
    with tx(db):
        for f in failed:
            audit.append(db, "INTEGRITY_FAILURE", "FAILURE", doc_id=f["doc_id"], details={"reason": f["reason"], "source": "storage_scan"}, **_actor(ctx))
        audit.append(db, "ADMIN_STORAGE_SCAN", "SUCCESS", details={"documents": len(findings), "failed": len(failed), "orphans": len(orphans)}, **_actor(ctx))
    return {"findings": findings, "orphans": orphans, "failed": len(failed)}
