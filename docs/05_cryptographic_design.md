# Cryptographic Design (Part 5, item 4)

**Rule followed:** nothing is implemented from scratch. `app/core/crypto.py` is the only module that touches cryptography and it only *composes* primitives from two established libraries: `cryptography` (OpenSSL-backed AES-GCM, X25519, Ed25519, HKDF, HMAC) and `argon2-cffi` (Argon2 reference implementation). Randomness comes from the operating system CSPRNG (`os.urandom`, `secrets`).

## Algorithms and parameters

| Purpose | Algorithm | Parameters | Standard | Why this one |
|---|---|---|---|---|
| Password -> key material | **Argon2id** | t=3, m=64 MiB, p=4, 128-bit salt, 256-bit output; parameters stored per user | RFC 9106 (low-memory profile) | memory-hard, resists GPU/ASIC guessing; winner of the PHC; better than PBKDF2/bcrypt for new designs |
| Key separation | **HKDF-SHA256** | distinct `info` labels (`dms/kek/v1`, `dms/auth/v1`, ...) | RFC 5869 | one secret, independent keys; leaking the verifier gives no KEK |
| Content, metadata, key wrapping | **AES-256-GCM** | 96-bit random nonce, 128-bit tag, AAD on every call | NIST SP 800-38D | authenticated encryption: confidentiality *and* integrity in one pass |
| Sharing a key with an offline user | **X25519 + HKDF + AES-GCM** (ECIES/HPKE-style) | ephemeral sender key, salt = both public keys | RFC 7748 (cf. RFC 9180) | public-key wrap needs only the recipient's public key; small, fast, hard to misuse |
| Authorship / non-repudiation | **Ed25519** | over `dms/sig/v1‖id‖version‖SHA-256(plaintext)` | RFC 8032 | deterministic, fast, no nonce pitfalls |
| Integrity of stored files, audit chain, CSRF | **HMAC-SHA256** | keys from `master.key` via HKDF | RFC 2104 | keyed so a database-write attacker cannot recompute values |
| Hashes | **SHA-256** | file hashes in browser and server | FIPS 180-4 | standard, WebCrypto native |

**Why not RSA?** 2048-3072-bit keys are slow to generate, padding choices (OAEP vs PKCS#1) invite misuse, and nothing here needs RSA compatibility. **Why not AES-CBC/CTR + HMAC?** hand-composing encrypt-then-MAC is exactly the mistake AEAD removes. **Why not Fernet?** it is AES-128-CBC with no AAD, so it cannot bind ciphertext to a document id and version.

## Key hierarchy

```mermaid
flowchart TD
  PW["Password"] -->|"Argon2id(salt)"| M["master (32 B, memory only)"]
  M -->|"HKDF dms/kek/v1"| KEK["KEK"]
  M -->|"HKDF dms/auth/v1"| V["verifier -> users.verifier"]
  RK["Recovery key 256-bit<br/>shown once, never stored"] -->|"HKDF dms/recovery/v1"| RKEK["recovery KEK"]
  KEK -->|"AES-GCM"| P1["private keys X25519 + Ed25519<br/>-> users.enc_priv"]
  RKEK -->|"AES-GCM"| P2["same private keys<br/>-> users.rec_priv"]
  P1 -->|"X25519 unwrap"| DEK["document key (DEK), one per document"]
  DEK -->|"AES-256-GCM"| C["content (blob) and metadata (meta_ct)"]
  P1 -->|"Ed25519"| SIG["signature of each version"]
  T["session token (cookie only)"] -->|"HKDF"| SID["sid -> sessions.sid"]
  T -->|"HKDF"| WK["wrap key"] -->|"AES-GCM"| SK["session copy of private keys -> sessions.key_blob"]
  MK["master.key (server)"] -->|"HKDF"| SK2["audit / integrity / csrf / flask keys"]
```

## Context binding (AAD) - why ciphertext cannot be moved around
| Ciphertext | AAD | Defeats |
|---|---|---|
| document content | `dms/doc/v1‖content‖<document id>‖<version>` | swapping blobs between documents, rolling back to an old version |
| document metadata | `dms/doc/v1‖meta‖<document id>‖<version>` | presenting metadata as content (or the reverse) |
| wrapped DEK | `dms/dek/v1‖<document id>‖<user id>‖<key epoch>` | re-using one user's wrapped key for another user, document or epoch |
| private keys | `dms/priv/v1‖pw` or `rec‖<username>` | substituting another account's blob; confusing password and recovery wraps |
| session key blob | `dms/session/v1‖<sid>` | moving a sealed key to another session |

**Nonce safety.** Each AES-GCM key encrypts very few messages (a document key: one content blob and one metadata blob per version plus per re-key; a KEK: one wrap; session and wrap keys: one). With random 96-bit nonces the NIST limit is 2^32 messages per key, so collision probability is negligible; the suite also samples 2,000 nonces and 500 keys for duplicates.

## Key lifecycle

| Key | Created | Stored | Used | Rotated / destroyed |
|---|---|---|---|---|
| Password master / KEK | at login, from the password | **never** (memory for one call) | unwrap private keys | password change derives a new salt and re-wraps keys; no document re-encryption needed |
| Private keys X25519/Ed25519 | at registration | encrypted twice (`enc_priv`, `rec_priv`); sealed in the session while signed in | unwrap DEKs; sign | **rotate keys** (Account page): new pairs, owned documents re-keyed, others re-wrapped, old public keys retired |
| Recovery key | at registration / reset / rotation | **never** (user's safe) | reset a forgotten password | every use or rotation issues a new one; the old one stops working |
| Document key (DEK) | at upload | wrapped per user in `doc_access` | encrypt/decrypt content + metadata | **new DEK on every revoke, grant expiry and key rotation**; destroyed with the wrapped keys on delete |
| Session token / wrap key | at login | cookie only (server keeps the HKDF image) | per request | expiry, logout, password change, admin action |
| `master.key` | first start | `data/secrets/` (0600) | MAC/HMAC keys | see below |

**Replacing `master.key`.** Documents stay confidential if it leaks (no document key derives from it) but an attacker could forge storage MACs, audit hashes and CSRF tokens. Replacing it changes every stored blob MAC and the audit HMAC chain, so a safe replacement needs a one-off migration (recompute MACs from DB values, close the old audit chain with a signed marker and start a new one). **This prototype does not ship that tool**; it is listed as future work.

## Client and server responsibilities

| | Browser | Server |
|---|---|---|
| Transport security | TLS | TLS termination (reverse proxy; `DMS_TLS=1` demo mode) |
| Hashing | SHA-256 of the chosen file (WebCrypto) | recomputes, rejects a mismatch |
| KDF, AEAD, wrapping, signing, verification, MACs | - | all of it, inside `crypto.py` |

## Trust assumptions
1. The **running server process is trusted**: it sees the password at sign-in and plaintext while handling a request. Compromise of the live process defeats server-side cryptography. (Browser-side E2EE would not remove this for a web app, because the server also delivers the JavaScript; see DDR-6.)
2. Disk, database, backups and administrators are **not** trusted with content.
3. The OS CSPRNG is sound; libraries are current (pin and audit dependencies).
4. Users protect their password and recovery key; the system cannot help if both are lost.
5. System clocks are roughly correct (expiry, session timeouts).

## What is deliberately not done
No custom primitives; no unauthenticated encryption modes; no keys derived from low-entropy data without a KDF; no key or secret in logs, URLs or error pages; no deterministic encryption; no reuse of an AEAD key/nonce pair; Python cannot guarantee zeroisation of secrets in memory.
