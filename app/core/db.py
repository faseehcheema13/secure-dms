"""SQLite access: schema, connections, explicit transactions.

Storage separation (see docs/04_database_storage.md):
  * this database  : accounts, public keys, password-wrapped private keys, ACLs,
                     per-user wrapped document keys, encrypted metadata, audit chain
  * data/blobs/    : document ciphertext only, random file names
  * data/secrets/  : server MAC keys (cannot decrypt anything)
  * data/anchor/   : audit-log head checkpoint
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, List, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
  role          TEXT NOT NULL DEFAULT 'user'   CHECK (role   IN ('admin','user')),
  status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  kdf_salt      BLOB NOT NULL,
  kdf_params    TEXT NOT NULL,
  verifier      BLOB NOT NULL,           -- HKDF output of Argon2id(password); NOT the password
  enc_pub       BLOB NOT NULL,           -- X25519 public key
  sig_pub       BLOB NOT NULL,           -- Ed25519 public key
  key_id        INTEGER NOT NULL DEFAULT 1,
  enc_priv      BLOB NOT NULL,           -- private keys, AES-GCM under password-derived KEK
  rec_priv      BLOB NOT NULL,           -- same private keys under recovery-key-derived KEK
  failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until  REAL NOT NULL DEFAULT 0,
  created_at    REAL NOT NULL,
  last_login    REAL
);

CREATE TABLE IF NOT EXISTS retired_keys (
  user_id    INTEGER NOT NULL REFERENCES users(id),
  key_id     INTEGER NOT NULL,
  enc_pub    BLOB NOT NULL,
  sig_pub    BLOB NOT NULL,
  retired_at REAL NOT NULL,
  PRIMARY KEY (user_id, key_id)
);

CREATE TABLE IF NOT EXISTS documents (
  id            TEXT PRIMARY KEY,                      -- 128-bit random, hex
  owner_id      INTEGER NOT NULL REFERENCES users(id),
  version       INTEGER NOT NULL,
  key_epoch     INTEGER NOT NULL,                      -- bumped each time the DEK is rotated
  blob_name     TEXT,                                  -- random file name; NULL after deletion
  blob_sha256   BLOB,                                  -- SHA-256 of the ciphertext file
  blob_mac      BLOB,                                  -- HMAC(server key, id|name|version|epoch|sha)
  size_ct       INTEGER,
  meta_ct       BLOB,                                  -- AES-GCM(DEK): title, filename, mime, size, sha256
  signer_id     INTEGER REFERENCES users(id),
  signer_key_id INTEGER,
  signature     BLOB,                                  -- Ed25519 over (id, version, plaintext sha256)
  rekey_pending INTEGER NOT NULL DEFAULT 0,
  created_at    REAL NOT NULL,
  updated_at    REAL NOT NULL,
  deleted_at    REAL
);

CREATE TABLE IF NOT EXISTS doc_access (
  doc_id      TEXT NOT NULL REFERENCES documents(id),
  user_id     INTEGER NOT NULL REFERENCES users(id),
  role        TEXT NOT NULL CHECK (role IN ('owner','editor','viewer')),
  granted_by  INTEGER NOT NULL REFERENCES users(id),
  granted_at  REAL NOT NULL,
  expires_at  REAL,
  wrap_epoch  INTEGER NOT NULL,
  wrapped_dek BLOB NOT NULL,                           -- DEK encrypted for THIS user's public key
  PRIMARY KEY (doc_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_access_user ON doc_access(user_id);

CREATE TABLE IF NOT EXISTS sessions (
  sid        BLOB PRIMARY KEY,                         -- HKDF(token); the token itself is never stored
  user_id    INTEGER NOT NULL REFERENCES users(id),
  created_at REAL NOT NULL,
  last_seen  REAL NOT NULL,
  expires_at REAL NOT NULL,
  ip         TEXT,
  key_blob   BLOB NOT NULL                             -- private keys under a key that exists only in the cookie
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS audit_log (
  seq        INTEGER PRIMARY KEY,
  ts_ms      INTEGER NOT NULL,
  actor_id   INTEGER,
  actor_name TEXT,
  event      TEXT NOT NULL,
  outcome    TEXT NOT NULL,
  doc_id     TEXT,
  target     TEXT,
  ip         TEXT,
  details    TEXT NOT NULL,
  prev_hash  BLOB NOT NULL,
  entry_hash BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_event_ip ON audit_log(event, ip, ts_ms);
CREATE INDEX IF NOT EXISTS idx_audit_actor    ON audit_log(actor_id, ts_ms);
CREATE INDEX IF NOT EXISTS idx_audit_doc      ON audit_log(doc_id, ts_ms);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

PRAGMA user_version = 1;
"""


class DB(sqlite3.Connection):
    """sqlite3 connection that also carries the audit key / anchor path / post-commit hooks."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.audit_key: Optional[bytes] = None
        self.anchor_path: Optional[Path] = None
        self.after_commit: List[Callable[[], None]] = []


def init_schema(path: Path) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()
    try:
        path.chmod(0o600)
    except OSError:
        pass


def connect(path: Path, audit_key: Optional[bytes] = None, anchor_path: Optional[Path] = None) -> DB:
    conn = sqlite3.connect(
        str(path), factory=DB, timeout=30, isolation_level=None, check_same_thread=False
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA secure_delete = ON")  # zero freed pages (deleted wrapped keys do not linger)
    conn.audit_key = audit_key
    conn.anchor_path = anchor_path
    return conn


@contextmanager
def tx(db: DB, write: bool = True):
    """Explicit transaction. Nested use joins the outer transaction.

    write=True takes the write lock immediately (BEGIN IMMEDIATE) so that
    read-modify-write sequences (e.g. audit chaining, re-keying) are race-free.
    """
    if db.in_transaction:
        yield db
        return
    db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
    try:
        yield db
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        db.after_commit.clear()
        raise
    db.execute("COMMIT")
    hooks, db.after_commit = db.after_commit, []
    for hook in hooks:
        hook()
