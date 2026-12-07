# Database and Storage Design (Part 5, item 3)

*What is stored, where, and why.* Column-level facts below are taken from `app/core/db.py` (the schema is created and checked on every start).

## Four storage zones

| Zone | Path | Contents | Sensitivity | Protection |
|---|---|---|---|---|
| Relational store | `data/dms.sqlite3` (mode 0600) | everything in the tables below | encrypted or public secrets only, plus metadata | OS permissions; `secure_delete=ON` zeroes freed pages; audit table append-only by trigger |
| Document store | `data/blobs/` (0700) | one ciphertext file per document: `<128-bit random hex>.bin` = `nonce(12) ‖ AES-256-GCM ciphertext ‖ tag(16)` | ciphertext only | names reveal nothing; paths are never built from user input (`BLOB_NAME_RE`) |
| Server secrets | `data/secrets/master.key` (0600) | 256-bit master -> HKDF -> audit, integrity, CSRF and flash-cookie keys | integrity-critical, **not** confidentiality-critical | separate folder and permissions; cannot decrypt any document |
| Audit checkpoint | `data/anchor/audit_head.json` | latest audit sequence number, head hash, HMAC | integrity-critical | meant to sit on another volume so truncation is visible |

Why separate: the zones have different sensitivity, backup rules and failure modes. Stealing one zone must not give the attacker the others; the design makes a stolen blob folder, a stolen database and even stolen server secrets individually (and together) insufficient to read documents.

## Tables

### `users`
| Column | Content | Protected by |
|---|---|---|
| `id`, `username` (unique, case-insensitive), `role` (`admin`/`user`), `status` (`active`/`disabled`) | identity and system role | CHECK constraints; role is never taken from a request |
| `kdf_salt`, `kdf_params` | Argon2id salt (128-bit) and cost parameters (so they can be raised later) | public by design |
| `verifier` | HKDF output of the Argon2id master, compared in constant time | one-way: not the password, not the KEK |
| `enc_pub`, `sig_pub`, `key_id` | X25519 and Ed25519 **public** keys; generation counter | public by design |
| `enc_priv` | both private keys, AES-256-GCM under the password-derived KEK (92 bytes) | needs the password |
| `rec_priv` | the same private keys under the recovery-key-derived key | needs the recovery key |
| `failed_logins`, `locked_until`, `created_at`, `last_login` | lockout state and timestamps | - |

### `retired_keys`
Old public keys after a key rotation (`user_id`, `key_id`, `enc_pub`, `sig_pub`, `retired_at`) so signatures made with an earlier key still verify.

### `documents`
| Column | Content | Notes |
|---|---|---|
| `id` | 128-bit random hex | unguessable, never trusted as authorisation |
| `owner_id`, `version`, `key_epoch` | ownership, content version, DEK generation | `version` is authenticated data (rollback defence); `key_epoch` increments on every re-key |
| `blob_name` | file name in `data/blobs/` | NULL after deletion |
| `blob_sha256`, `blob_mac` | SHA-256 of the ciphertext file; HMAC(server integrity key, id‖name‖version‖epoch‖hash) | the MAC stops a database-write attacker from "fixing" the hash |
| `size_ct` | ciphertext size | leaks approximate size (plaintext + 28 bytes): accepted |
| `meta_ct` | **encrypted** JSON `{title, filename, mime, size, sha256}` under the DEK | the only place names and the plaintext hash exist |
| `signer_id`, `signer_key_id`, `signature` | author of this version and their Ed25519 signature over (id, version, plaintext SHA-256) | verified on every read |
| `rekey_pending`, `created_at`, `updated_at`, `deleted_at` | housekeeping | deletion leaves a metadata-free tombstone so audit references stay valid |

### `doc_access`  (the ACL and the key ring in one row)
`(doc_id, user_id)` primary key; `role` (`owner`/`editor`/`viewer`); `granted_by`, `granted_at`, `expires_at` (NULL = never); `wrap_epoch`; `wrapped_dek` (92 bytes: ephemeral X25519 public key ‖ nonce ‖ AES-GCM(DEK) ‖ tag).
Keeping authorisation and the wrapped key in the same row means **deleting the row revokes both at once**. No row = no way to obtain the DEK.

### `sessions`
`sid` = HKDF(cookie token) (the token itself is never stored), `user_id`, timestamps, `ip`, and `key_blob` = the user's private keys sealed under a second HKDF output of the token. A database dump therefore holds neither a usable session nor a usable key.

### `audit_log`
`seq`, `ts_ms`, `actor_id`, `actor_name`, `event`, `outcome`, `doc_id`, `target`, `ip`, `details` (JSON, secrets scrubbed), `prev_hash`, `entry_hash` (HMAC chain). Triggers reject UPDATE and DELETE. Only document **ids** are logged, never names or content.

## Where each kind of information lives

| Information | Stored as | Where | Why there |
|---|---|---|---|
| Document content | AES-256-GCM ciphertext | `data/blobs/` | bulk data, nothing to query |
| Title, file name, MIME, size, plaintext hash | AES-256-GCM ciphertext | `documents.meta_ct` | confidential, needed only after unlocking |
| Document key (DEK) | wrapped per user with X25519/HKDF/AES-GCM | `doc_access.wrapped_dek` | travels with the grant |
| Private keys | AES-256-GCM under password-KEK and recovery-KEK | `users.enc_priv`, `users.rec_priv` | recoverable by the owner only |
| Password | **never stored** (only the Argon2id-derived `verifier`) | `users.verifier` | login check without keeping the secret |
| Recovery key | **never stored** (shown once) | the user's safe | server cannot reset what it cannot read |
| Session token | **never stored** (only its HKDF image) | `sessions.sid` | a DB dump cannot be replayed |
| Who may read what | roles and expiry | `doc_access` | queryable authorisation |
| History of events | HMAC-chained rows | `audit_log` + anchor | tamper evidence |
| Server MAC keys | raw 256-bit | `data/secrets/master.key` | not in the DB they protect |

## What an attacker learns from each zone (see scenario 3)
| They obtain | They can learn | They cannot learn |
|---|---|---|
| `blobs/` only | number of documents, ciphertext sizes, file mtimes | anything about content, names, owners |
| DB only | usernames, roles, public keys, document ids with owners, who shares what with which role and expiry, sizes, timestamps, audit event types and addresses; can *attempt offline password guessing* | titles, file names, content, hashes, keys, passwords |
| DB + blobs | the above plus the ability to try passwords and decrypt a document **if** a guess succeeds | anything for strong passwords |
| `secrets/` | can forge integrity values and audit/CSRF values going forward | any document (the server holds no document key) |
| Everything above | all of it, plus a trivially forgeable log | content, unless a password falls or a user's session is live |

## Retention and deletion
Deleting a document removes the blob (overwritten then unlinked), deletes every `doc_access` row (so every wrapped key is gone: **crypto-shredding**), nulls `meta_ct`/`signature`/hashes and keeps only a tombstone row. Old blobs from updates and re-keys are removed after the transaction commits. Only the **latest version** of a document is retained (a deliberate simplification). Backups taken earlier still contain old ciphertext *and* old wrapped keys: backup retention is an operational control outside the application.
