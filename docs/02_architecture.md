# System Architecture and Data Flows (Part 5, item 1)

## Components

```mermaid
flowchart LR
  subgraph Client[User's browser - untrusted network side]
    B["HTML + app.js<br/>SHA-256 of the file (WebCrypto)"]
  end
  B -- "HTTPS (TLS 1.2+)<br/>session cookie + CSRF token" --> P["TLS terminator<br/>reverse proxy, or DMS_TLS=1 demo mode"]
  subgraph Host[Application host]
    P --> W["waitress WSGI server<br/>bodies kept in RAM"]
    W --> R["web/ routes<br/>parse input, render, no decisions"]
    R --> S["core/ services<br/>auth, access, documents, admin, audit"]
    S --> C["core/crypto.py<br/>AES-GCM, X25519, Ed25519, HKDF, Argon2id"]
    S --> DB[("data/dms.sqlite3<br/>accounts, ACL, wrapped keys,<br/>encrypted metadata, audit chain")]
    S --> BL[("data/blobs/<br/>ciphertext only,<br/>random names")]
    S --> SE[("data/secrets/<br/>master.key: MAC keys only")]
    S --> AN[("data/anchor/<br/>audit head checkpoint")]
  end
```

Trust boundaries: **TB1** browser <-> server (TLS); **TB2** application <-> storage zones (OS permissions 0700/0600, separate folders); **TB3** administrator <-> user data (a *cryptographic* boundary: admins hold no key); **TB4** user <-> user (ACL + wrapped keys).

## Module map (where each responsibility lives)

| Path | Responsibility |
|---|---|
| `app/__init__.py` | application factory: security headers/CSP, CSRF gate, session loading, error handlers, memory-only uploads |
| `app/web/*.py` | thin routes (auth, documents, admin) and request helpers; **no authorisation logic** |
| `app/core/crypto.py` | **every** cryptographic operation; wraps vetted libraries, never implements algorithms |
| `app/core/auth.py` | registration, login, sessions, password change, recovery, throttling/lockout |
| `app/core/access.py` | the authorisation policy (`authorize_doc`, `check_system`) and denial logging |
| `app/core/documents.py` | upload/read/update/delete, sharing, revocation + re-key, key rotation, storage scan |
| `app/core/audit.py` | HMAC-chained audit log, anchor checkpoint, verification, suspicious-activity rules |
| `app/core/admin.py` | account administration (no document access) |
| `app/core/db.py`, `config.py` | schema/triggers/transactions; settings and server-secret bootstrap |
| `app/cli.py` | serve, demo seeding, admin creation, audit verification, optional TLS |
| `tests/` | 38 supporting tests + the 7 Part 3 attack scenarios; generates `docs/08`, `docs/09` |

## Data flows

### Sign-in
```mermaid
sequenceDiagram
  participant U as Browser
  participant A as auth.login
  participant DB as SQLite
  U->>A: POST /login (username, password, CSRF token)
  A->>A: throttle check (audit log), lockout check
  A->>A: Argon2id(password, salt) -> HKDF -> verifier + KEK
  A->>A: constant-time compare verifier (dummy KDF if user unknown)
  A->>A: KEK unwraps private keys (AES-GCM)
  A->>A: token = 256 random bits; sid, wrapkey = HKDF(token)
  A->>DB: store sid + private keys sealed under wrapkey; audit LOGIN_SUCCESS
  A-->>U: Set-Cookie dms_session=token (HttpOnly, SameSite=Strict)
```
The database never contains the token or the wrapping key: a database dump cannot be replayed as a session.

### Upload (confidentiality + integrity at the point of receipt)
```mermaid
sequenceDiagram
  participant U as Browser
  participant R as routes
  participant D as documents.create_document
  participant K as crypto.py
  participant DB as SQLite
  participant FS as data/blobs
  U->>U: SHA-256 of chosen file
  U->>R: POST multipart (TLS, CSRF, cookie)
  R->>D: ctx (unlocked keys), filename, bytes, browser hash
  D->>D: type allow-list, magic bytes, size, browser hash == server hash
  D->>K: new random DEK; AES-256-GCM(content, AAD id+version); AES-256-GCM(metadata)
  D->>K: Ed25519 sign (id, version, SHA-256 plaintext); wrap DEK for owner's X25519 key
  D->>FS: write ciphertext atomically under a random name
  D->>DB: one transaction: document row + owner grant + audit entry
  R-->>U: 302 to the document page
```

### Read / download (every layer re-checked)
```mermaid
sequenceDiagram
  participant U as Browser
  participant D as documents.read_document
  participant X as access.authorize_doc
  participant K as crypto.py
  U->>D: GET /docs/id/download (cookie)
  D->>X: complete mediation inside the read transaction
  X-->>D: grant, or AccessDenied 404/403 (audited)
  D->>K: unwrap DEK with the user's session-held private key
  D->>D: ciphertext SHA-256 + server MAC; AES-GCM tag (AAD id+version); metadata tag; plaintext hash; Ed25519 signature
  D-->>U: attachment, nosniff, no-store (or 409 + INTEGRITY_FAILURE audit, nothing released)
```

### Share and revoke
```mermaid
sequenceDiagram
  participant O as Owner session
  participant S as documents.share / revoke_share
  participant DB as SQLite
  O->>S: share(doc, bob, viewer, expiry)
  S->>S: authorize doc.share (owner only); unwrap DEK
  S->>S: wrap DEK for bob's PUBLIC key (bob may be offline)
  S->>DB: grant row + wrapped key + audit (one transaction)
  O->>S: revoke(doc, bob)
  S->>S: decrypt document, NEW DEK, re-encrypt content + metadata, new blob file
  S->>DB: delete bob's grant; re-wrap NEW DEK for everyone else; bump key epoch; audit
  S->>S: delete the old blob after commit
```

## Concurrency and consistency
Each request opens its own SQLite connection; writes use `BEGIN IMMEDIATE`, so read-modify-write sequences (audit chaining, re-keying, share) are serialised. A blob file is written *before* its DB row is committed; if the transaction fails the new file is deleted, and the old file is deleted only after the commit (`documents._blobs`). The only shared in-memory state is a housekeeping timestamp.
