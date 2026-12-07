# Part 1 - Security Research and Design

For each of the five areas and each of the brief's questions: the **alternatives considered**, the **selected approach**, **why**, and its **limitations**.
Implementation pointers use `module.function` names so each decision can be found in the code. Rationale in depth is in `07_design_decisions.md`.

**One sentence summary of the design.** Every document is encrypted *inside the application* with its own random AES-256-GCM key; that key is wrapped separately for each authorised user with their X25519 public key; each user's private keys are locked by a key derived from their password (Argon2id) and a one-time recovery key; so the server, the database, the disk and the administrators hold nothing that can decrypt a document.

---

## 1. Data storage and confidentiality

### 1.1 How are uploaded documents stored?
- **Alternatives:** (a) plaintext files with a path in the DB; (b) files in a database BLOB column; (c) a cloud object store with provider-side encryption; (d) application-encrypted files on the filesystem under random names.
- **Selected: (d).** Ciphertext only, one file per document in `data/blobs/<128-bit-random>.bin`, written atomically (temp file, `fsync`, rename) by `documents._write_blob`.
- **Why:** (a) loses everything on a disk theft. (b) puts bulk ciphertext in the same trust zone as the ACL and audit data and bloats the DB. (c) provider-side encryption means the provider holds the key. (d) keeps storage dumb: it never sees names, owners, types or plaintext.
- **Limitation:** the filesystem layer gives no versioning or replication; deletion on SSD/journaling filesystems is best-effort overwrite, which is why the real guarantee is *crypto-shredding* (the wrapped keys are deleted).

### 1.2 Original form, protected form, or a combination?
- **Alternatives:** keep a plaintext copy for preview/search; store plaintext plus an encrypted backup; store only the protected form.
- **Selected: protected form only.** There is no plaintext copy anywhere on disk (verified by `web: plaintext never touches the disk...`).
- **Why:** any plaintext copy (thumbnail, search index, temp file) silently becomes the weakest link and voids the encryption.
- **Limitation:** no server-side preview, full-text search or virus scanning, because the server has no content without a user's unlocked key. A production system would scan *before* encryption inside the same request.

### 1.3 At what point does protection take place?
- **Alternatives:** (a) in the browser before upload (end-to-end); (b) at the TLS terminator; (c) at the storage layer (disk or database encryption, TDE); (d) in the application, immediately on receipt, before anything is written.
- **Selected: (d), after TLS and before storage.** The upload is held in RAM (`MemoryOnlyRequest` overrides Werkzeug's temp-file spooling; waitress is configured with `inbuf_overflow`/`outbuf_overflow` above the upload cap so request and response bodies never spill to disk). The browser additionally hashes the file with WebCrypto so the server can confirm what it received.
- **Why:** (c) protects only against someone carrying away the disk, not against a stolen database dump or an administrator. (a) is stronger against a compromised server but costs recovery, sharing and testability (see 2.5 and DDR-6).
- **Limitation:** for a few milliseconds plaintext exists in the server process memory; a compromised *running* server can read it. Python cannot reliably zero memory.

### 1.4 What goes in the database and what is stored separately?
| Zone | Holds | Why separate |
|---|---|---|
| `data/dms.sqlite3` | accounts, public keys, password-wrapped private keys, ACL, per-user wrapped document keys, **encrypted** metadata, audit chain | needs transactions and queries; every secret in it is encrypted or public |
| `data/blobs/` | ciphertext only, random names | large, write-once, backed up differently, nothing to join on |
| `data/secrets/` | `master.key` (server MAC keys) | can *not* decrypt documents but forges integrity/audit/CSRF; separate permissions (0700) |
| `data/anchor/` | audit-log head checkpoint | should live on another volume so truncating the log is visible |
Details in `04_database_storage.md`.

### 1.5 If an attacker gets the document storage, what do they obtain?
Demonstrated in scenario 3 (`08_security_test_report.md`).
- **Cannot learn:** contents, titles, file names, content hashes, any key, any password. Stolen server secrets do not help either, because the server holds no document key.
- **Can learn (metadata):** which usernames exist, public keys, which opaque document id belongs to whom and who was shared in with which role and expiry, ciphertext sizes (plaintext + 28 bytes), timestamps, audit event types and source addresses.
- **Can attack:** passwords offline (the verifier and the wrapped private key are guess-checkable). Argon2id makes each guess cost 64 MiB of memory and roughly 0.1-0.2 s (167 ms measured in scenario 3 on a single-core test machine); a weak passphrase still falls (reproduced for the weak test account).

---

## 2. Cryptographic protection

### 2.1 How do we ensure only authorised users can read a document?
- **Alternatives:** (a) one server master key for all documents (simple, but every admin/server compromise reveals everything); (b) a symmetric key derived from each user's password directly (cannot share); (c) RSA-OAEP wrapping; (d) PGP/age style tooling; (e) browser-side end-to-end encryption; (f) cloud KMS/HSM.
- **Selected: envelope encryption with per-user hybrid key wrapping.**
  1. random 256-bit DEK per document, AES-256-GCM for content and for metadata;
  2. DEK wrapped for each authorised user: ephemeral X25519 -> HKDF-SHA256 -> AES-256-GCM (`crypto.wrap_dek`), stored in `doc_access.wrapped_dek`;
  3. each user's X25519/Ed25519 private keys are encrypted under a KEK from Argon2id(password) and, separately, under a key from the recovery key (`crypto.wrap_private`);
  4. authorisation (ACL) is checked in addition, so cryptography is the second lock, not the only one.
- **Why:** public-key wrapping lets an owner share with someone who is *offline* (only the public key is needed). Per-document keys limit blast radius and make revocation (re-key) cheap. X25519 over RSA: tiny keys, fast generation, no padding-oracle class of mistakes.
- **Limitation:** the server performs the operations, so it sees the password at login and plaintext in RAM (2.5).

### 2.2 How do we detect unauthorised modification?
Five independent layers, checked on every read (`documents._open_document`), each demonstrated in scenario 4:
1. SHA-256 of the ciphertext file recorded in the DB;
2. HMAC (server integrity key) over (document id, blob name, version, key epoch, hash), which a database-write attacker cannot forge;
3. AES-GCM tag, with AAD binding ciphertext to (document id, version), which stops swaps and rollbacks;
4. SHA-256 of the plaintext stored *inside* the encrypted metadata;
5. Ed25519 signature by the last author over (document id, version, plaintext hash).
- **Alternatives rejected:** a bare stored hash (attacker updates it too); a hash only in a log; GCM alone (an attacker who can write a consistent forged document under their own key is not stopped); signatures alone (no cheap storage-only scan).
- **Limitation:** detection, not prevention (an attacker can still delete or corrupt); public keys live in the same DB, so a database-write attacker could swap a user's public key together with a forgery. Users can compare key fingerprints (Account page).

### 2.3 How is cryptographic material managed?
Full lifecycle in `05_cryptographic_design.md`. Highlights:
- DEKs are random, never derived, never stored unwrapped; a new DEK is created at upload and on every re-key.
- Private keys exist in the DB only encrypted. While a user is signed in they live in the session record sealed under a key that exists only in the user's cookie (`crypto.seal_session_keys`), so a database dump contains neither a usable session nor a usable key.
- Server secrets come from one 256-bit `master.key` split by HKDF into audit, integrity, CSRF and flash-cookie keys, kept 0600 in their own folder.
- Libraries: `cryptography` (AES-GCM, X25519, Ed25519, HKDF, HMAC) and `argon2-cffi`. **No algorithm is implemented from scratch** (`crypto.py` only composes them).

### 2.4 What if credentials or keys are compromised or lost?
| Situation | Mechanism | Limit |
|---|---|---|
| Forgot password | recovery key resets the password and re-wraps the same private keys; a *new* recovery key is issued (`auth.recover_account`) | rate-limited; anyone holding the key can reset |
| Lost password **and** recovery key | the account's private keys are unrecoverable: owned documents cannot be decrypted by anyone, including admins (documents shared with others stay readable by them) | deliberate: an admin back door would break confidentiality (DDR-7) |
| Password suspected leaked | change password: keys re-wrapped, other sessions killed; admin can disable the account and end its sessions | does not help if the attacker already copied the keys |
| **Private keys suspected leaked** | `documents.rotate_user_keys`: new key pairs, every document the user owns gets a **new DEK**, shared-in documents are re-wrapped and flagged for the owner to re-key, old public keys retired (old signatures still verify), new recovery key | copies of old ciphertext + old wrapped keys that were already stolen stay readable |
| Session cookie stolen | sessions expire (15 min idle / 8 h absolute); user or admin can end sessions; cookie is HttpOnly, SameSite=Strict (and Secure under TLS) | a live stolen cookie works until it expires or is revoked |
| Server secrets stolen | integrity/audit/CSRF values can be forged until `master.key` is replaced; documents stay confidential (the server holds no document key) | replacement needs a one-off migration (re-MAC blobs, re-chain the audit log) that this prototype does **not** ship; see `05` |

### 2.5 Which operations are client-side and which are server-side?
| Operation | Where | Why |
|---|---|---|
| TLS (confidentiality/integrity in transit) | browser <-> TLS terminator (reverse proxy, or `DMS_TLS=1` demo mode) | standard; app does not reinvent it |
| SHA-256 of the file before upload | **browser** (WebCrypto, `static/app.js`) | end-to-end check that the server received exactly what the user chose; server recomputes and rejects a mismatch |
| Argon2id, key unwrapping, AES-GCM, key wrapping, signing, verification, HMAC | **server** (`core/crypto.py`) | needs keys the user unlocked at login; gives sharing, recovery, rotation and testability |
- **Alternative: full browser-side E2EE.** Rejected for this prototype: with web delivery the server still ships the JavaScript that does the crypto, so a compromised server can ship malicious code anyway; it complicates recovery, sharing and revocation; and it could not be tested in this environment. It is the documented next step (DDR-6).
- **Limitation:** server-side means the server is trusted *at runtime*. It is not trusted *at rest* (disk, DB, backups, administrators).

---

## 3. Authentication and authorization

### 3.1 How is identity verified?
- **Alternatives:** password only; password + TOTP; WebAuthn/passkeys; OIDC single sign-on; magic links; client certificates.
- **Selected: username + password, Argon2id (t=3, m=64 MiB, p=4, 128-bit salt), server-side sessions.** The Argon2id output is split by HKDF into a login *verifier* and the *KEK*, so a leaked verifier does not give the KEK. Constant-time comparison, generic error messages, a dummy derivation for unknown users (no timing oracle), lockout after 5 failures for 5 minutes, per-address throttle (20 failures / 10 min -> 429), password policy of 12-128 characters with a blocklist (NIST SP 800-63B style: length over composition rules).
- **Limitation:** no second factor. A password-only design is exactly as strong as the password. TOTP/WebAuthn is the first roadmap item.

### 3.2 How are administrators, owners, editors and viewers distinguished?
Two layers, both stored server-side and never taken from the request:
- **System role** `users.role`: `admin` or `user` (RBAC) - administrators manage accounts and storage health.
- **Document role** `doc_access.role`: `owner`, `editor`, `viewer` (DAC) - per-document, granted by the owner, optionally expiring (an attribute rule, ABAC-lite).
Permission table in `06_access_control.md`. Registration ignores any `role` field (tested).

### 3.3 How do we stop users reaching other users' documents?
Three independent controls: (1) **ACL** - `access.authorize_doc` requires a live `doc_access` row for (document, user) on every operation; (2) **cryptography** - without a wrapped DEK for *your* public key the ciphertext is meaningless even if the ACL were bypassed; (3) **unguessable ids** - 128-bit random, but treated only as defence-in-depth. A missing/revoked/expired grant answers **404**, identical to a non-existent id, to prevent enumeration.

### 3.4 How are permissions checked on every document operation?
The *service layer* (`core/documents.py`) calls `authorize_doc` **inside the same database transaction** that performs the operation (complete mediation, no check-then-act gap). Routes never decide; they only call services. Hiding a button is cosmetic: the viewer's page omits owner actions *and* the server refuses them (scenario 5). Every denial is audited with its reason.

### 3.5 Can an owner revoke access?
Yes - `documents.revoke_share`. It deletes the grant (so authorisation fails immediately), deletes the person's wrapped key, **rotates the document key** and re-wraps it for the remaining people, so the key material the ex-reader held cannot open the current ciphertext. If the document is damaged and cannot be re-keyed, revocation still removes access (fail-safe, tested). Limits are in 4.3.

---

## 4. Secure document sharing

### 4.1 How does one user share a confidential document with another?
Owner opens the document, types a username, picks **viewer** or **editor** and an expiry (never / 1 h / 24 h / 7 d / 30 d). The server unwraps the DEK with the owner's session keys, wraps it for the recipient's *public* key, and inserts the ACL row in one transaction (`documents.share_document`). The recipient can be offline. Alternatives considered: a shared password (cannot revoke one person), emailing a link (see 4.4), copying the file (loses control).

### 4.2 How are sharing permissions enforced?
Same as 3.3/3.4: ACL on each request plus the cryptographic requirement of a wrapped DEK. Roles are enforced by the permission table (`access.DOC_PERMISSIONS`): viewers read, editors read+update, only owners share, revoke or delete.

### 4.3 What happens after permission is revoked?
The next request is refused with 404 and audited; the title disappears from the user's list; their wrapped key row is gone; the document key was rotated (scenario 6).
**Honest limits:** bytes already downloaded cannot be recalled; an old backup of the ciphertext plus the user's old wrapped key still opens *that old copy*. Mitigations: short expiries for sensitive files, backup retention limits, organisational controls. Expired (time-limited) grants are removed by housekeeping; the key rotation for them completes lazily when the owner next opens the document (only the owner's session holds the key needed).

### 4.4 What risks do download links and shared URLs introduce?
Bearer links leak through browser history, referrer headers, chat forwarding, proxy/server logs and screenshots, and they keep working after the recipient should have lost access.
**Design response:** the system has **no bearer/public links**. A document URL is useless without an authenticated session *and* a live grant, so forwarding it gives the recipient a 404. Further: `Referrer-Policy: no-referrer`, identifiers carry no secrets, downloads require a fresh authorisation each time. If links were ever added they should be single-use, short-lived, bound to the recipient's session and revocable.

### 4.5 How are downloads and temporary copies handled?
- Decryption happens in RAM; the response is streamed from memory; **no temp files** (tested by instrumenting `tempfile`).
- Headers: `Content-Disposition: attachment`, MIME from our own table (never the client's), `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, so the browser neither renders uploaded content nor caches it; a strict CSP blocks inline script even if some content slipped into a page.
- **Limits:** once the browser saves the file the system no longer controls it; OS swap, core dumps and browser caches on the user's machine are outside the server's reach.

---

## 5. Auditing and accountability

### 5.1 Which activities are recorded?
Registration, login success/failure/throttle/lockout, logout and session expiry, password change, recovery, key rotation, document upload/view/download/update/delete/share/revoke/re-key, grant expiry, every access denial (with reason), integrity failures, CSRF failures, and every administrative action (user status/role/unlock/session revocation, purge, storage scan, audit verification). **Never recorded:** passwords, recovery keys, session tokens, keys, document content, titles or file names (`audit.scrub` drops forbidden keys; field values are sanitised against log injection; tested).

### 5.2 How are audit records protected against modification or deletion?
1. SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers abort for every application connection;
2. each row carries `entry_hash = HMAC(audit_key, prev_hash || row fields)` forming a chain - editing, deleting or inserting a row breaks verification, and without the key the chain cannot be repaired;
3. the newest (sequence, hash) is mirrored into an HMAC-protected checkpoint in `data/anchor/`, exposing truncation of the tail.
Scenario 7 demonstrates each. **Limit:** an insider with the audit key *and* the checkpoint folder can rewrite history (reproduced); remote append-only shipping is the fix.

### 5.3 What should an administrator be able to investigate?
Audit log with filters (event, user, outcome, document id), chain verification, suspicious-activity rules, storage-integrity scan, user list (status, locks, sessions, key fingerprints), storage-level document facts (id, owner, size, grants, state). Not: contents, titles, names, keys.

### 5.4 Should an administrator automatically read every document?
**No.** Least privilege and separation of duties: an administrator operates the service, an owner controls the data. An all-reading admin turns every admin account into the most valuable target and every insider into a data-breach risk. The cost is real and accepted: nobody can reset a password and keep the data (the recovery key is the only path). The admin *can* purge a document for policy reasons (audited) without being able to read it.

### 5.5 How can an investigator tell legitimate from suspicious activity?
The Security review page applies rules R1-R8 over 24 h and shows for each *why it matters* and *what innocent explanation exists*: repeated login failures (R1), lockouts (R2), access probing (R3), integrity failures (R4), bulk downloads (R5), CSRF failures (R6), login from a new address (R7), privileged actions (R8). Context an investigator then uses: the actor's normal addresses and hours, whether a failure burst ended in a success, whether denials target ids that exist, and the per-document activity trail the owner sees.
**Limit:** thresholds are static and per-database; there is no real-time alerting or correlation across systems.
