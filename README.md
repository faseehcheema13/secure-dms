# Secure Document Management System

CS3002 Information Security - semester project. Documents are encrypted **inside the application** before they touch the disk, with keys that only the users can unlock. A stolen database, a stolen disk and a curious administrator all see ciphertext.

## Quick start

```bash
./run.sh          # first run: creates .venv, installs 4 packages, seeds demo data, starts the server
```
Open **http://127.0.0.1:5000**. Needs Python 3.9+ and internet access once (pip). On Windows use Git Bash or WSL; if the file is not executable run `bash run.sh`.

Demo accounts (password `Demo-Pass-2026!` - a publicly known demo password, never reuse it): `admin`, `alice`, `bob`, `carol`.

| Command | What it does |
|---|---|
| `./run.sh` | install (first time), seed demo data (first time), start the server |
| `./run.sh test` | 38 supporting tests + 7 attack scenarios; regenerates `docs/08` and `docs/09` from the real run |
| `./run.sh audit` | verify the tamper-evident audit chain |
| `./run.sh admin NAME` | create an administrator (prompts for a password) |
| `./run.sh reset` | delete all data |

Environment: `DMS_PORT` (5000), `DMS_HOST` (127.0.0.1), `DMS_DEMO=0` (no demo accounts; a random admin password is printed once), `DMS_TLS=1` (self-signed HTTPS demo mode), `DMS_MAX_UPLOAD_MB` (10), `DMS_SESSION_IDLE_MIN` (15), `DMS_DATA_DIR`, `DMS_TRUST_PROXY=1` (behind a reverse proxy).

## What it does
- Accounts with Argon2id password hashing, lockout and throttling, server-side sessions, CSRF protection, one-time recovery key, password change, key rotation.
- Upload, store, download, update and delete documents; AES-256-GCM per-document keys; titles and file names encrypted too.
- Per-document roles **owner / editor / viewer**, time-limited sharing, revocation that **rotates the document key**; administrators manage accounts and storage but cannot read documents.
- Five-layer modification detection (storage hash, keyed MAC, GCM tag, plaintext hash, Ed25519 signature).
- HMAC-chained audit log with append-only triggers and an external checkpoint, suspicious-activity rules, storage-integrity scan.

## Layout (every directory holds at most 10 entries)
```
run.sh  requirements.txt  README.md  .gitignore
app/        __init__.py (factory, headers, CSRF)  __main__.py  cli.py
  core/       crypto  db  config  audit  access  auth  documents  admin   <- all security logic, no Flask
  web/        auth_routes  doc_routes  admin_routes  common
  templates/  base  error  auth/  docs/  admin/
  static/     style.css  app.js
tests/      helpers  test_unit  test_web  scenarios  __main__
docs/       01..10 design, threat model, crypto, tests, demo script
data/       created at first run: dms.sqlite3, blobs/, secrets/, anchor/   (never commit)
```

## Documentation
Start with `docs/10_demo_and_submission.md` (deliverables map, demo script, viva questions), then `docs/01_research_and_design.md`. Design decisions: `docs/07_design_decisions.md`.

## Known limitations (read before you present)
The server performs the cryptography, so a compromised *running* server sees passwords and plaintext; there is no MFA; weak passwords fall to offline guessing if the database is stolen; downloaded copies cannot be recalled after revocation; the audit log is tamper-evident, not tamper-proof (an insider with the audit key and checkpoint can forge it); metadata (sizes, who shares with whom, timestamps) is not hidden; no antivirus scanning; SQLite is single-node. All are discussed with evidence in `docs/`.

## Acknowledgements and references
Libraries: Flask, Werkzeug, Jinja2 (web), waitress (WSGI server), `cryptography` (AES-GCM, X25519, Ed25519, HKDF, HMAC), `argon2-cffi` (Argon2id). No cryptographic algorithm is implemented in this project.
Standards and guidance consulted: NIST SP 800-38D (GCM), SP 800-57 (key management), SP 800-63B (authentication), SP 800-92 (log management); RFC 9106 (Argon2), RFC 5869 (HKDF), RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 9180 (HPKE), RFC 2104 (HMAC); OWASP Top 10, ASVS and the Password Storage, Session Management, CSRF Prevention and Logging cheat sheets; Saltzer and Schroeder, *The Protection of Information in Computer Systems* (1975).
**AI assistance disclosure:** this code and documentation were produced with the help of an AI assistant (Claude, Anthropic). Replace this line with your team's disclosure in the form your course requires, and list your own contributions.
