# Design Decision Records (Part 4)

Eight records. The brief requires five covering: storage and protection (DDR-1), cryptography and key management (DDR-2), authentication and access control (DDR-3), sharing and revocation (DDR-4), audit logging (DDR-5). DDR-6 to DDR-8 record the decisions an examiner is most likely to challenge.
Each record has the five required parts: problem, alternatives, selected approach with justification, supporting Information Security concepts, limitations / risks / trade-offs.

---

## DDR-1: Document storage and protection

**1. Problem.** Where do uploaded documents live and in what form, so that a stolen disk, backup or database dump does not disclose them, and so that tampering is noticed?

**2. Alternatives.**
| Option | Verdict |
|---|---|
| A. Plaintext files, path in the DB | rejected: any storage compromise discloses everything |
| B. Disk/database encryption only (TDE, LUKS) | rejected as the *only* control: protects a carried-away disk but not a DB dump, a backup copy, or an administrator with a shell |
| C. Cloud object store with provider-side encryption | rejected: the provider holds the key; out of the team's trust boundary |
| D. Encrypt in the application on receipt; store ciphertext under random names; encrypt the metadata too; keep zones separate | **selected** |
| E. Encrypt in the browser (E2EE) | deferred, see DDR-6 |

**3. Selected approach and justification.** Option D. AES-256-GCM per document under a random key, ciphertext-only files in `data/blobs/` with 128-bit random names, titles/file names/hashes inside an encrypted metadata blob, no plaintext copy anywhere (uploads are held in RAM; Werkzeug and waitress are configured not to spool them to temp files). Four zones (DB, blobs, secrets, audit checkpoint) with separate permissions so one stolen zone is not enough. Deleting a document destroys its wrapped keys (crypto-shredding), which does not rely on secure file erasure.

**4. Concepts.** Confidentiality of data at rest; defence in depth; separation of storage zones; minimal data exposure (metadata encryption); encryption boundary placed before storage; data minimisation (no plaintext copies, only the latest version).

**5. Limitations and trade-offs.** No server-side search/preview/antivirus (the server has no content); metadata such as sizes, ACL graph and timestamps stays visible to anyone with the database; plaintext exists in process memory during a request; only one version is kept; secure erase of files on SSD is best-effort; backups made before a deletion still hold old ciphertext and old wrapped keys.

---

## DDR-2: Cryptographic approach and key management

**1. Problem.** How do we make sure only authorised people can decrypt, detect modification, share without sharing secrets, and survive lost or stolen credentials?

**2. Alternatives.**
| Option | Verdict |
|---|---|
| A. One server master key encrypting all documents | rejected: server/admin compromise = total loss; admins could read everything |
| B. Key derived directly from each user's password, encrypting that user's files | rejected: cannot share; password change re-encrypts everything |
| C. Envelope encryption: per-document DEK, wrapped per user with RSA-OAEP | viable; rejected for slow keygen, key size and padding pitfalls |
| D. Envelope encryption with X25519 hybrid wrap, Argon2id-protected private keys, recovery key, Ed25519 signatures | **selected** |
| E. KMS/HSM-held keys | right for production; out of scope for a self-contained prototype |
| F. Hand-built primitives | forbidden by the brief and unwise |

**3. Selected approach and justification.** Option D, all from `cryptography` and `argon2-cffi`: Argon2id -> HKDF -> {login verifier, KEK}; KEK wraps the X25519+Ed25519 private keys; recovery key wraps the same keys a second time; per-document random DEK; DEK wrapped per user (ephemeral X25519 -> HKDF -> AES-GCM); AEAD with context-binding AAD everywhere; five-layer integrity check including an Ed25519 signature; session keys sealed under a key only the cookie holds. Public-key wrapping lets an owner share with an offline user; per-document keys make revocation a cheap re-key; the verifier/KEK split means a leaked verifier does not unlock keys. Key rotation (`rotate_user_keys`) answers "keys compromised".

**4. Concepts.** Hybrid (envelope) encryption; authenticated encryption (AEAD) and AAD; key derivation and key separation; memory-hard password hashing; digital signatures and non-repudiation; key lifecycle management (NIST SP 800-57); Kerckhoffs's principle (only keys are secret); crypto-agility (KDF parameters stored per user, versioned labels).

**5. Limitations and trade-offs.** The server performs the crypto, so a compromised *running* server sees passwords and plaintext (DDR-6); confidentiality equals password strength once files are stolen (reproduced for a weak passphrase); no MFA; losing both password and recovery key loses the data by design; rotation cannot recall already-stolen ciphertext+keys; `master.key` replacement needs a migration tool that is not provided; Python cannot zero memory.

---

## DDR-3: Authentication and access-control model

**1. Problem.** Prove who the user is, decide what they may do with each document, and make sure no code path forgets to check.

**2. Alternatives.**
| Concern | Options | Chosen |
|---|---|---|
| Authentication | password only; password + TOTP; WebAuthn; OIDC SSO | password (Argon2id) + server-side sessions; MFA as the first roadmap item |
| Sessions | signed client-side cookie/JWT; server-side opaque token | **server-side opaque token** (instant revocation, can hold sealed keys) |
| Authorisation model | pure RBAC; pure DAC; ABAC; ReBAC | **RBAC for system duties + DAC per document + expiry attribute** |
| Where to enforce | in templates/routes; in a decorator; in the service layer | **service layer, inside the operation's transaction** |
| Unauthorised response | 403 for everything; 404 for everything; mixed | **404 when no live grant, 403 when grant lacks the role** |

**3. Selected approach and justification.** Documents are owned by people, not by roles, so DAC fits; administration is a fixed set of duties, so RBAC fits; expiry is a simple attribute. Enforcement sits next to the data (`documents.py` -> `access.authorize_doc`) in the same transaction as the operation - complete mediation with no check-then-act gap - and every denial is audited. 404 hides existence from non-members (anti-enumeration) while 403 tells a legitimate member their role is insufficient. Sessions are server-side so logout, disable and password change take effect immediately; the session also carries the user's keys sealed under a cookie-only key. Lockout, throttling, generic errors, equalised timing and a length-based password policy (NIST SP 800-63B) harden login; CSRF tokens bind every POST to the session.

**4. Concepts.** Authentication vs authorisation; RBAC, DAC, ABAC; least privilege; complete mediation and fail-safe defaults (Saltzer-Schroeder); IDOR / broken access control (OWASP A01); session management and CSRF defence; credential-stuffing and enumeration defences (OWASP A07).

**5. Limitations and trade-offs.** No MFA; lockout can be abused to annoy a user (admin unlock exists); throttling is per address and can be spread across many; admin promotion and purge are single-person actions; the 404 rule is slightly less friendly than an explicit "access denied"; no groups or delegated administration.

---

## DDR-4: Document sharing and permission revocation

**1. Problem.** Let an owner share a confidential document with chosen people, with chosen powers, for a chosen time, and take it back - without trusting the recipient's goodwill more than necessary.

**2. Alternatives.**
| Option | Verdict |
|---|---|
| A. Shared secret link / public URL | rejected: bearer tokens leak via history, referrers, chat and logs and cannot be bound to a person |
| B. Copy the file to the recipient's space | rejected: owner loses control and edits diverge |
| C. ACL only (server says yes/no) | insufficient: nothing cryptographic changes on revoke |
| D. ACL **plus** per-user wrapped key; revoke = delete grant + rotate the document key | **selected** |

**3. Selected approach and justification.** Sharing wraps the DEK for the recipient's public key and inserts one ACL row with role (viewer/editor) and optional expiry, in one transaction. No bearer links exist; a URL is useless without a session and a live grant. Revoking deletes the row (authorisation fails immediately), deletes the wrapped key, rotates the DEK, re-encrypts content and metadata under the new key and re-wraps for everyone left - so the ex-reader's old key material cannot open the current ciphertext. If the document is damaged and cannot be re-keyed, access is still removed (fail-safe). Expired grants are ignored at once; the key rotation for them happens when the owner next opens the document. Downloads are streamed from memory as attachments with `nosniff` and `no-store`.

**4. Concepts.** Capability-style key distribution; revocation and forward secrecy of access; least privilege and need-to-know; time-bound access; fail-safe defaults; link/URL security; data remanence and the "analogue hole" (what was seen can be copied).

**5. Limitations and trade-offs.** Already-downloaded copies cannot be recalled; an old ciphertext backup plus the user's old wrapped key still opens that old copy; expiry-triggered re-keying is lazy (needs the owner online); re-keying costs one read+write of the file per revocation; editors can leak anything they can read; the owner must know the recipient's username (no discovery) and trusts that username to be the intended person (key fingerprints are shown for out-of-band checking).

---

## DDR-5: Audit logging and protection of audit records

**1. Problem.** Record security-relevant events so they can be investigated, make tampering detectable, and keep secrets out of the log.

**2. Alternatives.**
| Option | Verdict |
|---|---|
| A. Plain text log files / ordinary table | rejected: anyone with write access edits or deletes quietly |
| B. Database triggers only | necessary but not enough: a file-level attacker drops the trigger |
| C. Hash chain (SHA-256) | weak: an attacker recomputes it |
| D. **HMAC hash chain + append-only triggers + HMAC-protected checkpoint in a separate folder** | **selected** |
| E. Remote WORM/syslog/blockchain-style anchoring | the right production answer; out of scope offline, listed as future work |

**3. Selected approach and justification.** Every entry stores `HMAC(audit_key, prev_hash ‖ fields)`; triggers block UPDATE/DELETE from the application; the newest `(seq, hash)` is mirrored to `data/anchor/` with its own HMAC so tail truncation shows. Verification (`audit.verify_chain`, CLI `./run.sh audit`, admin button) pinpoints the first bad entry. What is logged is deliberate: identities, event types, outcomes, addresses, document ids and reasons - never passwords, keys, tokens, names or content (`scrub` + character sanitising against log injection). Administrator actions are logged like everyone else's. Rules R1-R8 turn raw rows into triage hints with benign explanations.

**4. Concepts.** Accountability and non-repudiation; integrity of logs; tamper-evidence via MAC chains; detective controls; logging without sensitive data (OWASP A09, NIST SP 800-92); separation of duties for evidence storage.

**5. Limitations and trade-offs.** Tamper-*evident*, not tamper-proof: an insider with the audit key and the checkpoint folder can rewrite history, and restoring an old DB+checkpoint pair is invisible (both reproduced in scenario 7); the log lives in the same SQLite file as the data (growth, no rotation yet); there is no real-time alerting; static thresholds; verification is O(n).

---

## DDR-6: Cryptography on the server, not in the browser

**1. Problem.** Should encryption happen in the user's browser (end-to-end) or on the server?

**2. Alternatives.** (A) Browser E2EE with WebCrypto; (B) server-side cryptography with user-held keys unlocked at login; (C) server-held master key.

**3. Decision.** (B). The server derives keys from the password at login, keeps the unlocked private keys only inside the user's session (sealed under a cookie-only key) and does all encryption, wrapping, signing and verification in one auditable module. The browser contributes TLS and a SHA-256 of the file. Reasons: (1) with web delivery the server also supplies the JavaScript, so a compromised server can ship code that steals keys anyway - E2EE would add complexity without removing that trust; (2) recovery, sharing, revocation and key rotation are tractable and testable on the server; (3) the objective is a defensible design delivered with reproducible tests. It still delivers the properties the brief stresses: a database dump, a stolen disk, a backup and an administrator cannot read documents.

**4. Concepts.** Trust boundaries and TCB (trusted computing base); end-to-end vs transport vs at-rest protection; threat-model-driven design; the "malicious server delivers malicious JavaScript" problem.

**5. Limitations and trade-offs.** The server sees passwords during login and plaintext while serving a request; a host compromise at runtime defeats confidentiality for signed-in users. Mitigation path: move AES-GCM/X25519/Argon2id into WebCrypto/WASM with a pinned, audited bundle, or a native client.

---

## DDR-7: Administrators cannot read documents; account recovery via a recovery key

**1. Problem.** What should administrators be able to do, and what happens when someone forgets their password?

**2. Alternatives.** (A) Admin can decrypt everything (key escrow); (B) break-glass escrow with dual control; (C) no admin access to content, owner-held recovery key; (D) no recovery at all.

**3. Decision.** (C). The brief asks whether an administrator should automatically read every confidential document; the answer here is **no**. Administrators manage accounts, sessions, storage health and the audit trail but hold no key and no document permission; the only content-affecting power is purge (destroy), audited. A forgotten password is recovered with the one-time recovery key, which re-wraps the same private keys, so documents stay readable and the admin is not involved. Rejected (A) because it makes every admin account and every admin insider a breach path; (B) is the right enterprise extension but needs infrastructure (HSM, quorum) beyond this prototype.

**4. Concepts.** Least privilege; separation of duties; insider threat; key escrow trade-offs; recoverability vs confidentiality.

**5. Limitations and trade-offs.** If a user loses both password and recovery key their owned documents are gone for good (documents shared with others remain readable by them); there is no legal-hold or incident break-glass; users must store the recovery key safely - a real usability burden.

---

## DDR-8: Technology stack

**1. Problem.** Pick a language, framework, database and server that the team can understand end-to-end, explain in a viva and run anywhere with one command.

**2. Alternatives.** Python/Flask or Django, Node/Express, Java/Spring, PHP/Laravel; PostgreSQL, MySQL or SQLite; gunicorn, waitress or the dev server.

**3. Decision.** Python 3 + Flask + SQLite + waitress, with `cryptography` and `argon2-cffi`. Python has first-class, widely reviewed crypto bindings and is the team's strongest language; Flask keeps the web layer thin so the security logic is visible in `core/`; SQLite gives ACID transactions, triggers (used for the append-only audit table) and zero setup; waitress is pure Python and runs on Windows, macOS and Linux (gunicorn does not run on Windows). Jinja auto-escaping and strict CSP address XSS by default.

**4. Concepts.** Economy of mechanism (small, reviewable design); use of vetted libraries; secure defaults; reproducible builds (`requirements.txt`, one launcher).

**5. Limitations and trade-offs.** SQLite means a single node and file-level metadata exposure; Python cannot zero memory; the WSGI server has no TLS (a reverse proxy terminates it; the demo TLS mode uses Werkzeug's development server); dependencies need supply-chain care (pin and audit in production).
