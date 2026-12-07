"""Configuration and server-side secret bootstrap.

IMPORTANT: server secrets (master.key) are only used for CSRF tokens, audit-log
HMACs and storage-integrity MACs. They can NOT decrypt any document: document
keys are only ever unlocked by user passwords / recovery keys (see crypto.py).
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Optional

from . import crypto

PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Extension allow-list -> MIME type used on download (never trust client MIME).
ALLOWED_EXTENSIONS = {
    ".txt": "text/plain",
    ".md": "text/markdown",
    ".csv": "text/csv",
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".zip": "application/zip",
}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Config:
    data_dir: Path
    host: str = "127.0.0.1"
    port: int = 5000
    max_upload_bytes: int = 10 * 1024 * 1024
    # Argon2id: RFC 9106 "low-memory" recommendation (t=3, m=64 MiB, p=4).
    argon2_time: int = 3
    argon2_memory_kib: int = 65536
    argon2_parallelism: int = 4
    session_idle_seconds: int = 15 * 60
    session_absolute_seconds: int = 8 * 3600
    lockout_threshold: int = 5
    lockout_seconds: int = 300
    ip_fail_limit: int = 20
    ip_fail_window: int = 600
    register_limit: int = 10
    register_window: int = 3600
    min_password_length: int = 12
    cookie_secure: Optional[bool] = None  # None = "secure iff request is HTTPS"
    trust_proxy: bool = False
    tls: bool = False
    demo: bool = True

    # ---- derived paths: three separate trust zones --------------------------
    @property
    def db_path(self) -> Path:
        return self.data_dir / "dms.sqlite3"  # metadata, ACLs, wrapped keys, audit

    @property
    def blob_dir(self) -> Path:
        return self.data_dir / "blobs"  # ciphertext only, random file names

    @property
    def secrets_dir(self) -> Path:
        return self.data_dir / "secrets"  # server MAC keys (no document keys)

    @property
    def anchor_dir(self) -> Path:
        return self.data_dir / "anchor"  # audit-log head checkpoint (ideally another volume)

    @property
    def anchor_path(self) -> Path:
        return self.anchor_dir / "audit_head.json"

    def kdf_params(self) -> crypto.KdfParams:
        return crypto.KdfParams(self.argon2_time, self.argon2_memory_kib, self.argon2_parallelism)

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.blob_dir, self.secrets_dir, self.anchor_dir):
            d.mkdir(parents=True, exist_ok=True)
        for d in (self.blob_dir, self.secrets_dir, self.anchor_dir):
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass

    @staticmethod
    def from_env() -> "Config":
        data_dir = Path(os.environ.get("DMS_DATA_DIR", PROJECT_ROOT / "data")).resolve()
        secure = os.environ.get("DMS_COOKIE_SECURE")
        tls = _env_bool("DMS_TLS", False)
        return Config(
            data_dir=data_dir,
            host=os.environ.get("DMS_HOST", "127.0.0.1"),
            port=_env_int("DMS_PORT", 5000),
            max_upload_bytes=_env_int("DMS_MAX_UPLOAD_MB", 10) * 1024 * 1024,
            session_idle_seconds=_env_int("DMS_SESSION_IDLE_MIN", 15) * 60,
            cookie_secure=True if tls else (None if secure is None else _env_bool("DMS_COOKIE_SECURE", False)),
            trust_proxy=_env_bool("DMS_TRUST_PROXY", False),
            tls=tls,
            demo=_env_bool("DMS_DEMO", True),
        )

    @staticmethod
    def for_testing(data_dir: Path, **overrides) -> "Config":
        base = Config(
            data_dir=Path(data_dir),
            argon2_time=1,
            argon2_memory_kib=8192,
            argon2_parallelism=1,
            max_upload_bytes=4 * 1024 * 1024,
            demo=False,
        )
        return replace(base, **overrides)


@dataclass(frozen=True)
class ServerKeys:
    audit: bytes  # HMAC key chaining the audit log
    integrity: bytes  # HMAC key authenticating blob hashes stored in the DB
    csrf: bytes  # HMAC key for CSRF tokens
    flask: bytes  # signs the (non-sensitive) flash-message cookie


def load_server_keys(secrets_dir: Path) -> ServerKeys:
    """Load (or create on first run) the server master secret and derive sub-keys."""
    path = secrets_dir / "master.key"
    if not path.exists():
        master = secrets.token_bytes(32)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(master)
        except FileExistsError:  # another process won the race
            master = path.read_bytes()
    else:
        master = path.read_bytes()
    if len(master) != 32:
        raise RuntimeError(f"{path} is corrupt (expected 32 bytes)")
    h = lambda label: crypto.hkdf(master, b"dms/server/" + label)  # noqa: E731
    return ServerKeys(audit=h(b"audit"), integrity=h(b"integrity"), csrf=h(b"csrf"), flask=h(b"flask"))
