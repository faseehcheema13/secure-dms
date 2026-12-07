# Security Testing Report (Part 3)

*Generated automatically by `./run.sh test` on 2026-11-26 09:44 UTC. Python 3.12.3 on Linux. Libraries: Flask 3.1.3, Werkzeug 3.1.9, Jinja2 3.1.6, waitress 3.0.2, cryptography 50.0.2, argon2-cffi 25.1.0.*

All attacks ran against **this application with controlled test accounts and data only** (throw-away installations in temporary folders). Every line under *Actual behaviour* is an executable assertion; *Evidence* is the verbatim output of the same run. Re-run the suite to regenerate this file and `09_test_evidence.txt`.

**Result: 7/7 adversarial scenarios and 38/38 supporting tests passed.**

| # | Scenario | Result | Assertions |
|---|---|---|---|
| 1 | Unauthorized document access | PASS | 6/6 |
| 2 | Identifier manipulation (IDOR) | PASS | 6/6 |
| 3 | Storage exposure | PASS | 9/9 |
| 4 | Document modification outside the application | PASS | 9/9 |
| 5 | Privilege misuse | PASS | 7/7 |
| 6 | Permission revocation | PASS | 9/9 |
| 7 | Audit tampering | PASS | 7/7 |

## Scenario 1: Unauthorized document access (PASS)

**Threat.** A signed-in user who was never granted access (and an anonymous visitor) tries to read someone else's confidential document.

**Asset targeted.** Document content and its metadata (title, file name).

**Steps followed in the controlled test**

1. alice uploads 'merger-plan.txt' titled 'Merger plan 2027' (content contains a unique marker).
2. An anonymous visitor requests the document page.
3. mallory (registered, no grant) requests the document page, the download, and her own document list.

**Expected behaviour.** Anonymous visitors are sent to sign-in. A stranger gets 404 on view and download (existence is not revealed), nothing of the document appears in any response, and every attempt is recorded as ACCESS_DENIED with the attacker's identity and address.

**Actual behaviour** (each item is an assertion in `tests/scenarios.py`)

- [x] anonymous request is redirected to sign-in
- [x] stranger view -> 404 (indistinguishable from a missing document)
- [x] stranger download -> 404 (indistinguishable from a missing document)
- [x] no marker, title or file name appears in any response to the stranger
- [x] both attempts are in the audit log with actor, document id, reason=no_grant and source address
- [x] control: the owner can still read the document

**Evidence** (verbatim output of this run)

```text
anonymous  GET /docs/<id>           -> HTTP 302  Location: /login
mallory    GET /docs/<id>           -> HTTP 404
mallory    GET /docs/<id>/download -> HTTP 404
mallory's document list contains 'Merger plan 2027': False
audit log (newest first):
  #6 ACCESS_DENIED DENIED actor=mallory doc=3f4dcc6d ip=10.0.0.66 {"http":404,"permission":"doc.read","reason":"no_grant"}
  #7 ACCESS_DENIED DENIED actor=mallory doc=3f4dcc6d ip=10.0.0.66 {"http":404,"permission":"doc.read","reason":"no_grant"}
```

**Limitation discovered and how to address it.** A 404 hides existence, but the document id itself can leak (screenshots, browser history, logs), so the server never relies on id secrecy: every request is re-authorized. Repeated probing is surfaced by the R3 rule on the Security review page; production systems should also rate-limit and alert in real time.

## Scenario 2: Identifier manipulation (IDOR) (PASS)

**Threat.** A signed-in user edits the document identifier in a URL or form to reach, change or delete another user's document; also path traversal and injection-style identifiers.

**Asset targeted.** Another user's document and the integrity of the ACL.

**Steps followed in the controlled test**

1. alice owns document <id A> (32 hex chars = 128 bits of randomness); bob owns his own document.
2. bob (signed in, valid CSRF tokens) replaces the id in GET and POST requests with alice's id and with hostile identifiers.

**Expected behaviour.** Every manipulated request is refused (404/400) and has NO side effect: the victim's document, version and ACL are unchanged and the attacker gains no grant.

**Actual behaviour** (each item is an assertion in `tests/scenarios.py`)

- [x] every request with alice's real id is answered 404
- [x] every hostile identifier is refused (no 200/302 anywhere)
- [x] no side effects: ACL unchanged (owner only), version still 1, document not deleted
- [x] alice's content is byte-for-byte intact
- [x] control: bob can still use his own document
- [x] the probing is visible in the audit log

**Evidence** (verbatim output of this run)

```text
HTTP 404  GET  /docs/<alice id>
HTTP 404  GET  /docs/<alice id>/download
HTTP 404  POST /docs/<alice id>/share   (grant myself editor)
HTTP 404  POST /docs/<alice id>/update  (overwrite content)
HTTP 404  POST /docs/<alice id>/delete
HTTP 404  POST /docs/<alice id>/revoke/<alice user id>
HTTP 404  GET  /docs/<ID IN UPPER CASE>
HTTP 404  GET  /docs/1   (sequential guess)
HTTP 404  GET  /docs/<id>' OR '1'='1
HTTP 404  GET  /docs/<id>%00
HTTP 404  GET  /docs/..%2f..%2fetc%2fpasswd/download
DB after the attack: ACL of alice's doc = [(1, 'owner')], version=1, deleted_at=None
ACCESS_DENIED entries recorded for bob: 10; reasons: ['malformed_id', 'no_grant']
```

**Limitation discovered and how to address it.** Identifiers are 128-bit random so guessing is infeasible, but that is only defence-in-depth; the real control is the per-request ACL check. A user who legitimately knows an id still cannot use it without a grant. No per-user request throttle exists beyond login throttling; a production deployment should add one.

## Scenario 3: Storage exposure (PASS)

**Threat.** An outsider obtains a copy of the document storage (blob folder) and the database file, e.g. a stolen disk or backup. A second variant also steals the server secrets folder.

**Asset targeted.** Confidentiality of document contents and metadata at rest.

**Steps followed in the controlled test**

1. alice (strong password) stores a 600-line payroll CSV, shared with bob; carol (weak passphrase 'Summer-Summer-2026') stores a diary.
2. Attacker copies data/blobs/ and dms.sqlite3 (NOT secrets/, NOT anchor/) to their own machine.

**Expected behaviour.** Contents, titles and file names cannot be recovered. Structural metadata (who exists, who shares what, sizes, timestamps) is visible. Server secrets do not help. Only offline password guessing against weak passwords is a path to the content.

**Actual behaviour** (each item is an assertion in `tests/scenarios.py`)

- [x] blob names are random 128-bit values: no title, owner or date in them
- [x] the 20 KB payroll plaintext (highly repetitive) encrypts to ~8 bits/byte of entropy
- [x] no content, title, file name or password appears anywhere in the stolen files
- [x] approximate file size leaks (ciphertext = plaintext + 12-byte nonce + 16-byte tag): documented metadata leak
- [x] titles/file names are inside encrypted metadata, not readable columns
- [x] stolen server secrets cannot decrypt documents: the server holds no document key
- [x] strong passphrase survives the dictionary attack
- [x] weak (but policy-compliant) passphrase is cracked offline: honest limitation of password-derived keys
- [x] consequence shown: confidentiality equals password strength once the files are stolen

**Evidence** (verbatim output of this run)

```text
stolen blob files (name, size, byte entropy):
  9c2bbfbb1172bba0e61d52c9bcd0223a.bin    1858 bytes  entropy 7.899 bits/byte
  d9efbb702e80b9ea7a638ab409ded66d.bin   12044 bytes  entropy 7.984 bits/byte
searched all stolen bytes for 8 secrets/titles/file names: found []
what the attacker CAN learn from the stolen database:
  user alice    role=user status=active
  user carol    role=user status=active
  user bob      role=user status=active
  document ef413c7e... owner_id=1 version=1 ciphertext=12044 bytes
  document 40d6d084... owner_id=2 version=1 ciphertext=1858 bytes
  ACL: doc 40d6d084... user_id=2 role=owner
  ACL: doc ef413c7e... user_id=1 role=owner
  ACL: doc ef413c7e... user_id=3 role=viewer
  audit event types: DOC_SHAREx1, DOC_UPLOADx2, REGISTERx3
variant B - attacker ALSO steals data/secrets/: server keys that decrypt the payroll blob: none (of 5 tried)
variant C - offline dictionary attack with 7 guesses: cracked = {'carol': ('Summer-Summer-2026', 4)}
one guess costs 162 ms at production Argon2id settings (t=3, m=64 MiB, p=4) on this machine
after cracking carol's password the attacker decrypts her diary: b"CONFIDENTIAL-S3-MARKER carol's diary: the vault "...
```

**Limitation discovered and how to address it.** Metadata leaks: user names, public keys, which user holds which role on which opaque document id, sizes (ciphertext = plaintext + 28 bytes), timestamps and audit event types. A weak but policy-compliant password falls to offline guessing; confidentiality is exactly as strong as the user's password. Mitigations: Argon2id cost, longer minimum length, breached-password screening, optional second factor, and hiding the DB behind a separate trust zone.

## Scenario 4: Document modification outside the application (PASS)

**Threat.** An attacker with write access to the storage folder and/or database alters a stored document: flips bits, swaps files, rolls back to an old version, or plants a forged document.

**Asset targeted.** Integrity and authenticity of stored documents.

**Steps followed in the controlled test**

1. alice uploads six documents (one per attack) plus one untouched control document.
2. (a) Attacker flips ONE bit of a blob file on disk.
3. (b) Attacker flips a bit AND rewrites the recorded SHA-256 in the database (has DB write, but not the server's integrity key).
4. (c) Insider who even holds the server integrity key flips a bit and recomputes hash + MAC.
5. (d) Insider copies another document's valid ciphertext over this one and fixes hash + MAC.
6. (e) Document is updated to v2; insider restores the OLD valid v1 ciphertext under the v2 record and fixes hash + MAC (rollback).
7. (f) Best-case forger: has DB write + integrity key + alice's PUBLIC key. Plants their own document with their own key, correctly wrapped to alice, with consistent hash, MAC and metadata.

**Expected behaviour.** Every modification is detected before any data is released: the download is refused (HTTP 409), the incident is written to the audit log, and unmodified documents keep working. Cheap tampering is caught by the storage hash/MAC (also visible to an administrator who cannot decrypt); a forger who defeats those is still stopped by AES-GCM and finally by the author's Ed25519 signature.

**Actual behaviour** (each item is an assertion in `tests/scenarios.py`)

- [x] (a) refused and nothing released: stored SHA-256 no longer matches
- [x] (b) refused: the server-keyed MAC over the hash cannot be forged without the key
- [x] (c) refused: the AES-GCM authentication tag fails (needs the document key)
- [x] (d) refused: ciphertext is bound to its document key and id
- [x] (e) refused: the version number is authenticated data, so old ciphertext cannot pose as new
- [x] (f) refused: every layer passes except the Ed25519 signature, which the attacker cannot produce
- [x] control: the untouched document is still served byte-for-byte
- [x] storage scan flags (a) and (b); (c)-(f) were forged consistently at the storage layer and are caught at read time instead
- [x] every detection is in the audit log (6 refused downloads + 2 from the storage scan)

**Evidence** (verbatim output of this run)

```text
(a) one bit flipped in the stored ciphertext                     -> HTTP 409  reason=storage_hash_mismatch
(b) bit flipped + database hash 'fixed'                          -> HTTP 409  reason=storage_mac_invalid
(c) bit flipped + hash and MAC recomputed with stolen key        -> HTTP 409  reason=authentication_tag_invalid
(d) another document's valid blob swapped in                     -> HTTP 409  reason=authentication_tag_invalid
(e) rollback: old version-1 ciphertext restored as version 2     -> HTTP 409  reason=authentication_tag_invalid
(f) fully consistent forgery, wrapped to alice's public key      -> HTTP 409  reason=signature_invalid
control: untouched document                                      -> HTTP 200
administrator's storage scan (cannot decrypt anything) flags documents: ['a', 'b']
audit log:
  #14 INTEGRITY_FAILURE FAILURE actor=alice doc=4f181c30 ip=127.0.0.1 {"reason":"authentication_tag_invalid"}
  #15 INTEGRITY_FAILURE FAILURE actor=alice doc=b5a19a4f ip=127.0.0.1 {"reason":"authentication_tag_invalid"}
  #17 INTEGRITY_FAILURE FAILURE actor=alice doc=f9e94a84 ip=127.0.0.1 {"reason":"authentication_tag_invalid"}
  #18 INTEGRITY_FAILURE FAILURE actor=alice doc=8bdf5c30 ip=127.0.0.1 {"reason":"signature_invalid"}
  #20 INTEGRITY_FAILURE FAILURE actor=root doc=1fe9fc68 ip=10.9.9.9 {"reason":"storage_hash_mismatch","source":"storage_scan"}
  #21 INTEGRITY_FAILURE FAILURE actor=root doc=44c2185e ip=10.9.9.9 {"reason":"storage_mac_invalid","source":"storage_scan"}
```

**Limitation discovered and how to address it.** Detection, not prevention: an attacker can still destroy or replace data (availability). The signature check relies on the user's public key held in the same database: a database-write attacker who swaps a public key together with a forged document can fool a verifier unless users compare key fingerprints out of band (shown on the Account page). Mitigations: backups, write-once storage, and fingerprint verification.

## Scenario 5: Privilege misuse (PASS)

**Threat.** A user attempts an operation beyond their assigned permissions: a viewer writing or sharing, an editor deleting, a normal user using admin functions, a registrant choosing their own role, an administrator reading user documents.

**Asset targeted.** The role model: document roles (owner/editor/viewer) and system roles (admin/user).

**Steps followed in the controlled test**

1. alice owns a document; bob is a VIEWER, erin an EDITOR; root is an administrator; mallory is an ordinary user.
2. Each user attempts the operations below with a valid session and CSRF token.

**Expected behaviour.** Each over-reach is refused server-side (403 for known objects, 404 where existence must stay hidden), changes nothing, and is audited with the reason. Administrators have no route to document content at all.

**Actual behaviour** (each item is an assertion in `tests/scenarios.py`)

- [x] all 17 attempts behave exactly as the role matrix says (16 refused, the editor's legitimate update allowed)
- [x] document survived: only the editor's legitimate revision changed it; viewer's tampering and deletes had no effect
- [x] the viewer's page does not even offer owner/editor actions (and the server would refuse them anyway)
- [x] role cannot be chosen at registration (mass assignment ignored)
- [x] an administrator has no document permission and no key: 404 on view and download
- [x] the admin storage page shows ids, owners and sizes but never titles, names or contents
- [x] every refusal is audited with the correct reason (7 role, 9 system-role, 2 no-grant)

**Evidence** (verbatim output of this run)

```text
HTTP 403 (expected 403)  bob (viewer)  update content
HTTP 403 (expected 403)  bob (viewer)  delete
HTTP 403 (expected 403)  bob (viewer)  share with someone
HTTP 403 (expected 403)  bob (viewer)  revoke erin
HTTP 403 (expected 403)  erin (editor) share with someone
HTTP 403 (expected 403)  erin (editor) delete
HTTP 403 (expected 403)  erin (editor) revoke bob
HTTP 302 (expected 302)  erin (editor) update content (ALLOWED)
HTTP 403 (expected 403)  bob (user)    GET  /admin/users
HTTP 403 (expected 403)  bob (user)    GET  /admin/audit
HTTP 403 (expected 403)  bob (user)    GET  /admin/documents
HTTP 403 (expected 403)  bob (user)    GET  /admin/security
HTTP 403 (expected 403)  bob (user)    POST /admin/users/<id>/status (disable root)
HTTP 403 (expected 403)  bob (user)    POST /admin/users/<id>/role (make myself admin)
HTTP 403 (expected 403)  bob (user)    POST /admin/documents/<id>/purge
HTTP 403 (expected 403)  bob (user)    POST /admin/audit/verify
HTTP 403 (expected 403)  bob (user)    POST /admin/security/scan
registration with injected fields role=admin&is_admin=true -> stored role = 'user'
root (administrator) GET /docs/<id> -> HTTP 404; GET /docs/<id>/download -> HTTP 404
audit: ACCESS_DENIED by reason = {'no_grant': 2, 'insufficient_system_role': 9, 'insufficient_role': 7}
```

**Limitation discovered and how to address it.** Authorization decisions are only as good as the role assignments: an owner can still hand an editor role to the wrong person, and an administrator can promote another account to admin (audited, but not dual-controlled). Recommended hardening: two-person approval for admin promotion and for the purge function.

## Scenario 6: Permission revocation (PASS)

**Threat.** A user whose access was revoked (or has expired) keeps trying to read the document; or tries to use a wrapped key / ciphertext they kept earlier.

**Asset targeted.** Continued confidentiality of the document after the owner withdraws access.

**Steps followed in the controlled test**

1. alice shares the document with bob (viewer). bob downloads it and keeps the file.
2. A backup/leak gives bob his own old wrapped key and the old ciphertext (worst case for the owner).
3. alice revokes bob's access.
4. alice shares with carol for 1 second (expiry); carol reads, waits, tries again; the housekeeping job runs; alice opens the document.

**Expected behaviour.** After revocation the former reader is refused immediately (404). The document key is rotated, so the key material they once held no longer opens the current ciphertext. Time-limited grants expire by themselves and trigger a re-key on the owner's next visit.

**Actual behaviour** (each item is an assertion in `tests/scenarios.py`)

- [x] while authorised, bob can read and download
- [x] after revocation bob is refused at once and the title disappears from his list
- [x] bob's wrapped key row is deleted from the database
- [x] audit shows the key was rotated (epoch 1 -> 2)
- [x] the OLD document key cannot decrypt the CURRENT ciphertext (key rotation on revoke)
- [x] documented limit reproduced: bob's already-downloaded copy, and an old ciphertext backup with his old key, still open
- [x] control: the owner still reads the current version
- [x] expired grant is refused even though nobody revoked it and the row still existed
- [x] expiry cleans up the wrapped key and the owner's next view rotates the document key (epoch 3)

**Evidence** (verbatim output of this run)

```text
bob   GET /docs/<id>/download (while authorised) -> HTTP 200, 2220 bytes saved locally
alice POST /docs/<id>/revoke/<bob>                    -> HTTP 302
bob   GET /docs/<id> -> HTTP 404;  GET /docs/<id>/download -> HTTP 404
audit: #10 DOC_REVOKE SUCCESS actor=alice doc=e911a82c ip=10.0.0.1 {"key_epoch":2,"rekeyed":true}
bob's old wrapped key still unwraps with his private key; blob file changed: True
carol GET download before expiry -> HTTP 200;  after expiry -> HTTP 404
housekeeping removed 1 expired grant(s); re-key pending=1; owner's next view re-keyed: True (epoch 3)
```

**Limitation discovered and how to address it.** Nothing can recall bytes a user already downloaded, photographed or copied, and an OLD backup of the ciphertext plus the user's OLD wrapped key still opens that OLD copy. Mitigations: short expiries for sensitive documents, backup retention limits, watermarking or view-only delivery (out of scope), and organisational controls. Expiry-triggered re-keying is lazy: it completes when the owner next opens the document, because only the owner's session holds the key needed.

## Scenario 7: Audit tampering (PASS)

**Threat.** Someone (a rogue user, or an intruder with file access) tries to alter or delete audit records to hide their actions.

**Asset targeted.** Integrity and completeness of the audit trail.

**Steps followed in the controlled test**

1. Baseline: 9 audit entries including mallory's three ACCESS_DENIED rows (the first is #6) and a failed login. Chain verifies: True.
2. (a) mallory-level attacker with the application's own database connection runs UPDATE / DELETE on audit_log.
3. (b) File-level attacker copies the DB, drops the triggers and rewrites mallory's row (actor 'nobody', outcome SUCCESS).
4. (c) Attacker deletes the incriminating row entirely.
5. (d) Attacker deletes the newest 3 entries (the chain stays internally consistent).
6. (e) Attacker edits a row and re-chains every later entry with plain SHA-256 (they do not have the HMAC key).
7. (f) LIMIT: an insider who holds the audit key AND can write the checkpoint folder rewrites the history consistently.

**Expected behaviour.** The application cannot modify or delete audit rows (database triggers). A file-level attacker who edits, removes or truncates rows is detected by chain verification (per-entry HMAC chain plus an HMAC-protected checkpoint in a separate folder), even if they recompute hashes without the key.

**Actual behaviour** (each item is an assertion in `tests/scenarios.py`)

- [x] baseline: the chain and the checkpoint verify
- [x] (a) append-only triggers block every UPDATE/DELETE; no row changed
- [x] (b) edited row detected and pinpointed
- [x] (c) deleted row detected as a sequence gap / broken link
- [x] (d) tail truncation detected by the checkpoint in the separate folder
- [x] (e) a keyless 'repair' of the chain is detected: only the HMAC key holder can produce valid links
- [x] documented limit reproduced: with the audit key and checkpoint access the chain can be forged; remote append-only shipping is the mitigation

**Evidence** (verbatim output of this run)

```text
  UPDATE audit_log SET outcome='SUCCESS' WHERE event='ACCESS_DEN -> blocked: audit_log is append-only
  DELETE FROM audit_log WHERE event='ACCESS_DENIED'              -> blocked: audit_log is append-only
  DELETE FROM audit_log                                          -> blocked: audit_log is append-only
  verify -> ok=False; #6: entry content does not match its HMAC (row was modified)
  verify -> ok=False; sequence gap before #7 (expected #6): entries were removed or inserted; #7: link to the previous entry is broken
  verify -> ok=False; log truncated: anchor records entry #9 but the newest row is #6
  verify -> ok=False; 5 problem(s), first: #6: entry content does not match its HMAC (row was modified)
  verify -> ok=True  (history was rewritten and NOT detected)
```

**Limitation discovered and how to address it.** Detection needs the HMAC key to stay secret: an insider holding the audit key AND write access to the checkpoint folder can rewrite history consistently (reproduced below), and restoring an old matching DB+checkpoint pair (rollback) is invisible. Mitigation: ship each entry (or periodic signed checkpoints) to a remote append-only log the server cannot rewrite, and keep the audit key outside the application host.

## Supporting automated tests

| Result | Test | Seconds |
|---|---|---|
| PASS | crypto: AES-256-GCM round-trips; bit flips, truncation and wrong AAD are rejected | 0.00 |
| PASS | crypto: document ciphertext is bound to its document id and version | 0.00 |
| PASS | crypto: wrapped document keys are bound to document, user and key epoch; wrong key fails | 0.00 |
| PASS | crypto: nonces and data keys are never reused (2000 samples) | 0.00 |
| PASS | crypto: Ed25519 signature binds document id, version and content hash | 0.00 |
| PASS | crypto: Argon2id output splits into independent KEK and verifier; password is NFKC-normalised | 0.02 |
| PASS | crypto: recovery key round-trips, tolerates case/dashes and rejects garbage | 0.00 |
| PASS | auth: password policy rejects short, common, repetitive and username-containing passwords | 0.03 |
| PASS | auth: private keys are stored only encrypted; DB holds no password or plaintext key | 0.04 |
| PASS | auth: sessions - DB stores neither the cookie token nor a usable key | 0.04 |
| PASS | auth: unknown user and wrong password are indistinguishable; lockout holds even for the right password | 0.08 |
| PASS | auth: idle sessions expire server-side and the event is audited | 1.34 |
| PASS | auth: password change re-wraps keys, retires the old password and ends other sessions | 0.09 |
| PASS | auth: recovery key resets a forgotten password without losing documents; old recovery key is retired | 0.05 |
| PASS | access: role matrix - owner, editor, viewer and stranger against every operation | 0.10 |
| PASS | docs: update bumps the version, re-signs as the editor and removes the old ciphertext | 0.05 |
| PASS | docs: delete removes the ciphertext file and every wrapped key (crypto-shredding) | 0.05 |
| PASS | docs: expired grants are denied, flagged for re-keying, and the owner's next view re-keys | 1.26 |
| PASS | docs: a damaged document can never keep a revoked user's access alive (fail-safe revoke) | 0.08 |
| PASS | docs: key rotation keeps every document readable, retires old keys, flags shared-in documents | 0.09 |
| PASS | audit: logs contain no passwords, recovery keys, file names or document content | 0.05 |
| PASS | admin: account management works, is audited, and cannot be aimed at yourself | 0.07 |
| PASS | audit: triage rules flag brute force and access probing | 0.09 |
| PASS | docs: an ACL row planted by a database-write attacker authorises but yields no key (T2) | 0.05 |
| PASS | audit: control characters in attacker-controlled fields cannot forge log lines or break the chain | 0.05 |
| PASS | web: every response carries CSP, nosniff, frame-deny, no-referrer and no-store | 0.02 |
| PASS | web: session cookie is HttpOnly + SameSite=Strict; login/logout change server state | 0.08 |
| PASS | web: POST without a valid CSRF token is rejected and audited; a token from another session is useless | 0.12 |
| PASS | web: open redirects after login are blocked | 0.09 |
| PASS | web: stored XSS payloads in titles are escaped and file names are sanitised | 0.07 |
| PASS | web: upload validation - type allow-list, magic bytes, empty, oversize, browser-hash mismatch | 0.09 |
| PASS | web: plaintext never touches the disk during upload (no temp files, no marker in the data folder) | 0.06 |
| PASS | web: downloads are attachments with the stored (not client-supplied) MIME type | 0.06 |
| PASS | web: sharing flow end-to-end - viewer reads, cannot upload; revoke removes access and rotates the key | 0.11 |
| PASS | web: unknown users, self-sharing and bad roles are rejected without side effects | 0.10 |
| PASS | web: login throttling by address (429) without revealing which usernames exist | 0.08 |
| PASS | web: registration cannot set a role; admin pages are admin-only; admins cannot open user documents | 0.11 |
| PASS | web: administrators can verify the audit chain and scan storage without reading anything | 0.10 |

## Screenshots

Automated output cannot replace screenshots of the running UI. For the report, capture: (1) the 404 page a stranger sees in scenario 1, (2) the red integrity banner on a tampered document (scenario 4: edit a file in `data/blobs/` and open the document), (3) the Audit log page after `Verify chain integrity` shows TAMPERING DETECTED (scenario 7: edit `data/dms.sqlite3` with a SQLite browser), (4) the Security review page listing the triggered rules.
