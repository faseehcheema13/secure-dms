"""Command line entry points:  python -m app [serve | seed-demo | create-admin | audit-verify]"""
from __future__ import annotations

import argparse
import datetime
import getpass
import ipaddress
import json
import secrets
import sys
from typing import Optional

from . import create_app
from .core import auth, audit, documents
from .core import db as dbm
from .core.config import Config, ServerKeys

DEMO_PASSWORD = "Demo-Pass-2026!"  # demo accounts only - never use a shared password like this for real users
DEMO_USERS = (("admin", "admin"), ("alice", "user"), ("bob", "user"), ("carol", "user"))

_BUDGET = b"quarter,department,planned_pkr,actual_pkr\nQ4,Engineering,4200000,3950000\nQ4,Marketing,1800000,2010000\nQ4,Operations,2600000,2475000\n"
_NOTES = b"# Project sync\n\n- Freeze the API on Friday\n- Alice owns the threat model\n- Bob reviews the storage design\n"
_SALARY = b"CONFIDENTIAL - salary review draft\nEmployee A: proposed +8%\nEmployee B: proposed +5%\n"
_LAB = b"Lab report: AES-GCM throughput measurements\nSmall files: 410 MB/s\nLarge files: 1.2 GB/s\n"
_DRAFT = b"Carol's private draft. Nobody else should ever read this.\n"


def seed_demo(db, cfg: Config, srv: ServerKeys) -> None:
    for name, role in DEMO_USERS:
        auth.register(db, cfg, name, DEMO_PASSWORD, ip="seed", role=role)
    ctx = {n: auth.unlock_context(db, cfg, n, DEMO_PASSWORD, ip="seed") for n, _ in DEMO_USERS}
    a, b, c = ctx["alice"], ctx["bob"], ctx["carol"]
    budget = documents.create_document(db, cfg, srv, a, "Q4-Budget-Plan.csv", _BUDGET, "Q4 budget plan")
    notes = documents.create_document(db, cfg, srv, a, "Meeting-Notes.md", _NOTES, "Project sync notes")
    documents.create_document(db, cfg, srv, a, "Salary-Review-CONFIDENTIAL.txt", _SALARY, "Salary review (private)")
    lab = documents.create_document(db, cfg, srv, b, "Lab-Report.txt", _LAB, "AES-GCM lab report")
    documents.create_document(db, cfg, srv, c, "Carol-Private-Draft.txt", _DRAFT, "Carol's private draft")
    documents.share_document(db, cfg, srv, a, budget, "bob", "editor")
    documents.share_document(db, cfg, srv, a, notes, "carol", "viewer", expires_in=7 * 86400)
    documents.share_document(db, cfg, srv, b, lab, "alice", "viewer")


def bootstrap(cfg: Config, srv: ServerKeys) -> Optional[str]:
    """First run only: create demo accounts, or a single admin with a random password."""
    db = dbm.connect(cfg.db_path, srv.audit, cfg.anchor_path)
    try:
        if db.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return None
        if cfg.demo:
            seed_demo(db, cfg, srv)
            return "demo"
        password = secrets.token_urlsafe(15)
        _, recovery = auth.register(db, cfg, "admin", password, ip="bootstrap", role="admin")
        print("\n  First start: administrator account created (shown ONCE)")
        print(f"    username : admin\n    password : {password}\n    recovery : {recovery}\n")
        return "admin"
    finally:
        db.close()


def _ensure_tls(cfg: Config):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    folder = cfg.secrets_dir / "tls"
    folder.mkdir(exist_ok=True)
    cert_path, key_path = folder / "cert.pem", folder / "key.pem"
    if not (cert_path.exists() and key_path.exists()):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=365))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                .sign(key, hashes.SHA256()))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        key_path.chmod(0o600)
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def _demo_accounts_exist(cfg: Config, srv: ServerKeys) -> bool:
    db = dbm.connect(cfg.db_path, srv.audit, cfg.anchor_path)
    try:
        names = ",".join(f"'{n}'" for n, _ in DEMO_USERS)
        return db.execute(f"SELECT COUNT(*) FROM users WHERE username IN ({names})").fetchone()[0] == len(DEMO_USERS)
    finally:
        db.close()


def serve(cfg: Config) -> int:
    app = create_app(cfg)
    srv = app.extensions["dms"].srv
    bootstrap(cfg, srv)
    scheme = "https" if cfg.tls else "http"
    print("\n  Secure Document Management System")
    print(f"  Open  {scheme}://{cfg.host}:{cfg.port}/   (Ctrl+C to stop)")
    if _demo_accounts_exist(cfg, srv):
        print(f"  Demo accounts (password {DEMO_PASSWORD}): " + ", ".join(n for n, _ in DEMO_USERS))
        print("  These accounts share a publicly known password. Delete ./data and start with DMS_DEMO=0 for a clean install.")
    print(f"  Data folder: {cfg.data_dir}\n", flush=True)
    if cfg.tls:
        from werkzeug.serving import run_simple
        cert, key = _ensure_tls(cfg)
        print("  TLS uses a self-signed certificate: your browser will warn once.\n", flush=True)
        run_simple(cfg.host, cfg.port, app, ssl_context=(str(cert), str(key)), threaded=True, use_reloader=False)
    else:
        from waitress import serve as waitress_serve
        limit = cfg.max_upload_bytes + 1024 * 1024
        # Keep request/response bodies in RAM: waitress would otherwise spool big bodies to temp files on disk.
        waitress_serve(app, host=cfg.host, port=cfg.port, threads=8, ident="dms", max_request_body_size=limit,
                       inbuf_overflow=limit, outbuf_overflow=limit, clear_untrusted_proxy_headers=not cfg.trust_proxy)
    return 0


def create_admin(cfg: Config, username: str) -> int:
    app = create_app(cfg)
    srv = app.extensions["dms"].srv
    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Repeat password: "):
        print("Passwords do not match.")
        return 1
    db = dbm.connect(cfg.db_path, srv.audit, cfg.anchor_path)
    _, recovery = auth.register(db, cfg, username, password, ip="cli", role="admin")
    print(f"Administrator '{username}' created.\nRecovery key (store offline): {recovery}")
    return 0


def audit_verify(cfg: Config) -> int:
    app = create_app(cfg)
    srv = app.extensions["dms"].srv
    report = audit.verify_chain(dbm.connect(cfg.db_path, srv.audit, cfg.anchor_path))
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app", description="Secure Document Management System")
    parser.add_argument("command", nargs="?", default="serve", choices=["serve", "create-admin", "audit-verify"])
    parser.add_argument("username", nargs="?", default="admin")
    args = parser.parse_args(argv)
    cfg = Config.from_env()
    if args.command == "create-admin":
        return create_admin(cfg, args.username)
    if args.command == "audit-verify":
        return audit_verify(cfg)
    return serve(cfg)


if __name__ == "__main__":
    sys.exit(main())
