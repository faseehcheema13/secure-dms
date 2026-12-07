# Threat Model (Part 5, item 2)

## Assets
| ID | Asset | Why it matters |
|---|---|---|
| A1 | Document **content** | the thing the system exists to protect |
| A2 | Document **metadata** (title, file name, hash) | often as sensitive as the content |
| A3 | Users' private keys | unlock A1 for their owner |
| A4 | Passwords and recovery keys | unlock A3 |
| A5 | Sessions / cookies | act as the user |
| A6 | ACL integrity | decides who may read |
| A7 | Audit log | accountability and forensics |
| A8 | Server secrets (`master.key`) | forge integrity, audit and CSRF values (cannot decrypt A1) |
| A9 | Availability of the service and data | users must be able to work |

## Adversaries
| ID | Adversary | Capability assumed |
|---|---|---|
| X1 | Anonymous internet user | reach the login/register pages |
| X2 | Malicious registered user | valid account, crafts requests, guesses ids |
| X3 | Former collaborator | had a grant, kept downloads/keys |
| X4 | Curious or malicious administrator | admin role in the app, no OS access |
| X5 | Storage thief | copy of `blobs/`, DB and backups (not live memory) |
| X6 | Database-write insider | can modify DB rows and blob files, maybe server secrets |
| X7 | Network attacker | observes/modifies traffic (assumed blocked by TLS) |

## Trust boundaries
TB1 browser/TLS/server - TB2 application/storage zones - TB3 administrator/user data (cryptographic) - TB4 user/user (ACL + wrapped keys). A **trusted** running server process is assumed: it handles passwords and plaintext in memory (see limits).

## Threats and mitigations (STRIDE)
| ID | Threat | Mitigation (where) | Evidence | Residual risk |
|---|---|---|---|---|
| **S1** | Password guessing / credential stuffing (X1) | Argon2id; lockout (5/5 min); per-IP throttle 429; generic errors; dummy KDF for unknown users (`auth.login`) | tests: lockout, IP throttle, no-enumeration | distributed guessing, lockout used as DoS, **no MFA** |
| **S2** | Session theft or fixation (X1,X2) | 256-bit random token, server-side sessions, new token at login, idle 15 min / absolute 8 h, HttpOnly + SameSite=Strict (+Secure under TLS), logout kills the session server-side | tests: cookies, logout replay, idle timeout, session storage | malware on the user's machine |
| **S3** | CSRF and login-CSRF (X1) | HMAC token bound to the session (or an anonymous id before login) on every POST; failures audited | test: CSRF | none known for this design |
| **S4** | Forged document authorship (X6) | Ed25519 signature per version (`documents._open_document`) | scenario 4(f) | public keys held in the same DB: compare fingerprints |
| **T1** | Modify stored ciphertext (X5,X6) | SHA-256 + server MAC + AES-GCM tag with AAD + plaintext hash + signature | scenario 4(a)-(f) | detection only; availability |
| **T2** | Edit ACL / database rows (X6) | granting an ACL row gives no key: the attacker cannot create a wrapped DEK for themselves (`wrapped_key_invalid`) | scenario 4(f), role tests | attacker can still delete rows (DoS) |
| **T3** | Alter or delete audit records (X2,X6) | append-only triggers; HMAC chain; HMAC-protected checkpoint in another folder | scenario 7 | insider with the audit key + checkpoint rewrites history; rollback of DB+checkpoint |
| **T4** | Tamper with parameters (ids, roles, hidden fields) (X2) | server-side authority only; role never read from input; ids validated by pattern | scenarios 2, 5 | - |
| **R1** | User denies an action | audit entries with actor, address, time; signed document versions | scenarios 1-7 | shared accounts, NAT addresses |
| **R2** | Administrator denies an action | every `ADMIN_*` operation audited and chained | admin test | admin can also read the log; remote shipping advised |
| **I1** | Read documents from stolen storage (X5) | application-layer AES-256-GCM; ciphertext-only blobs; encrypted metadata; no document key on the server | scenario 3 | metadata, sizes; offline password guessing |
| **I2** | Administrator reads user documents (X4) | admins hold no key and no document permission; admin pages show storage facts only | scenario 5 | an admin who plants malicious code could still attack (change management) |
| **I3** | IDOR and enumeration (X2) | ACL on every request, 404 for "not yours", 128-bit ids, audited denials | scenarios 1, 2 | per-user request throttling absent |
| **I4** | XSS, content sniffing (X1,X2) | Jinja autoescape; strict CSP with no inline script/style; attachments with nosniff; extension allow-list; magic-byte check; filename sanitising | tests: XSS, headers, downloads | malware inside an allowed file type is delivered as-is (no AV scan) |
| **I5** | Secrets in logs/errors (X5,X4) | `audit.scrub`, field sanitising, generic error pages (no stack traces) | test: audit clean | - |
| **I6** | Plaintext in temp files, caches (X5) | uploads in RAM, waitress buffers raised above the upload cap, `Cache-Control: no-store` | test: plaintext never touches disk | OS swap/core dumps |
| **I7** | Leaked metadata | titles/names/hashes encrypted; sizes, ACL graph, timestamps remain | scenario 3 | accepted and documented |
| **D1** | Oversized/abusive uploads | 10 MB cap enforced by Flask (413) and waitress; allow-list | upload test | no per-user quota |
| **D2** | Argon2 memory abuse | login/register/recovery throttles | IP throttle test | many parallel logins from many addresses |
| **E1** | Viewer/editor exceeds role (X2) | permission table checked in the operation's transaction | scenario 5 | owner may grant the wrong role |
| **E2** | User becomes admin (X2) | role is server-side only; admin endpoints check `check_system` | scenario 5 | admin promotion has no dual control |
| **E3** | Revoked user keeps access (X3) | grant deleted + wrapped key deleted + **document key rotated** | scenario 6 | already-downloaded copies; old backups |

## Assumptions and exclusions
1. TLS is terminated in front of the app in any real deployment (the app sets Secure cookies and HSTS under TLS).
2. Operating-system permissions keep other local users out of `data/` (folders 0700, files 0600).
3. A running, uncompromised server process is trusted with memory; a host compromise defeats server-side cryptography (see DDR-6).
4. Users keep their password or recovery key; the system deliberately cannot recover them.
5. Out of scope: denial-of-service at network level, supply-chain compromise of dependencies (mitigate with pinned, audited versions), physical attacks, side channels in Python, malware on client machines, legal compulsion.
