# Demonstration, Submission Map and Viva Preparation (Part 5, items 8-9)

## 1. Where each required deliverable is

| Brief (Part 5) | Where |
|---|---|
| Part 1 security research and design | `01_research_and_design.md` |
| 1. System architecture diagram + data flows | `02_architecture.md` (Mermaid; paste into https://mermaid.live to export PNG/SVG for the Word report) |
| 2. Threat model | `03_threat_model.md` |
| 3. Database and storage design | `04_database_storage.md` |
| 4. Cryptographic design | `05_cryptographic_design.md` |
| 5. Access-control design | `06_access_control.md` |
| 6. Security testing report (Part 3) | `08_security_test_report.md` (generated) + `09_test_evidence.txt` + **your screenshots** |
| 7. Design decision records (Part 4) | `07_design_decisions.md` (8 records) |
| 8. GitHub repository | this folder (`.gitignore` included; test data is the documented demo password only) |
| 9. Demonstration and presentation | section 2 below |
| Part 2 working application | the code; `./run.sh` |
| Submission files | `Roll#01_Roll#02_Roll#03_IS_Project.docx` (**you assemble it**) and the ZIP of this folder |

## 2. Ten-minute demonstration script

Start: `./run.sh`, open http://127.0.0.1:5000. Demo accounts `admin alice bob carol`, password `Demo-Pass-2026!`. Use two browser profiles (or one normal and one private window) for two users.

| Min | Do | Say |
|---|---|---|
| 0-1 | Show the terminal banner and the `data/` folder (blobs, secrets, anchor, db) | four storage zones, why separate |
| 1-2 | Register `dana`; the **recovery key** appears once | server never stores password or recovery key; lose both = data lost, by design (DDR-7) |
| 2-3 | Sign in as `alice`; open *Q4 budget plan* | green seal: hash+MAC, GCM tag, content hash, Ed25519 signature; key epoch; who signed |
| 3-4 | Upload a file; note "SHA-256 computed in your browser"; then in a terminal show the blob is ciphertext: `python3 -c "print(open('data/blobs/'+__import__('os').listdir('data/blobs')[0],'rb').read(48))"` | encrypted before storage; random file name; browser hash proves what the server received |
| 4-5 | Alice shares with `bob` as viewer for 24 h; in bob's window download it; show bob has no upload/delete/sharing controls | DEK wrapped to bob's public key; roles enforced server-side |
| 5-6 | Alice **revokes** bob; bob refreshes: 404 | grant deleted, wrapped key deleted, **document key rotated**; limit: downloaded copies |
| 6-7 | As bob open alice's private document id (copy from alice's URL) | 404, identical to a missing document; no leak |
| 7-8 | Sign in as `admin`: Users, Storage (no titles!), Audit log (see the ACCESS_DENIED rows), Security review (R3 probing) | least privilege; accountability; triage with benign explanations |
| 8-9 | **Live tamper (scenario 4).** List the blob map: `python3 -c "import sqlite3;[print(r) for r in sqlite3.connect('data/dms.sqlite3').execute('select substr(id,1,12),blob_name from documents')]"` then flip a bit: `python3 -c "p='data/blobs/NAME.bin';b=bytearray(open(p,'rb').read());b[40]^=1;open(p,'wb').write(b)"`. Reload that document as its owner: red banner, download blocked. Admin > Security review > *Scan all blobs* flags it (without being able to decrypt) | layered integrity; detection reaches the admin without giving the admin the content |
| 9-10 | **Live audit tamper (scenario 7).** `python3 -c "import sqlite3;c=sqlite3.connect('data/dms.sqlite3');c.execute('DROP TRIGGER audit_no_update');c.execute(\"UPDATE audit_log SET actor_name='nobody',outcome='SUCCESS' WHERE seq=5\");c.commit()"`. Admin > Audit log > *Verify chain integrity* -> **TAMPERING DETECTED, #5 ...** | triggers stop the app; the HMAC chain exposes a file-level attacker |
| 10 | `./run.sh test` -> 38 supporting tests + 7 scenarios green | the report is generated from this run; then state limitations and roadmap |

(On Windows use `python`/`py` instead of `python3` and run the snippets from a `.py` file if shell quoting fights you. After the audit-tamper demo the database stays "tampered": run `./run.sh reset` to start fresh.)

## 3. Screenshots to capture for the report
1. Registration recovery-key page. 2. Document detail with the green verification seal and signer. 3. Sharing panel (roles, expiry, fingerprints). 4. A stranger's 404. 5. Red integrity banner on a tampered file. 6. Admin Storage page (ids and sizes only). 7. Audit log filtered to ACCESS_DENIED. 8. Security review with R3/R4 findings. 9. Verify chain: intact. 10. Verify chain: TAMPERING DETECTED. 11. Terminal with `./run.sh test` all green. Add each to the matching scenario in your report as the required "evidence".

## 4. Questions an examiner is likely to ask
**Where is my document key and who can use it?** One random AES key per document, stored only wrapped: once per authorised user, encrypted to that user's X25519 public key. Only the user's private key, itself locked by their password (or recovery key), opens it. The server holds no key that decrypts a document.
**If the database and blob folder are stolen?** Ciphertext and encrypted metadata only. The attacker learns structure (who shares what, sizes, times) and can guess passwords offline; strong passphrases survive, weak ones do not (scenario 3).
**Can the admin read files?** No: no key, no permission, 404 on document URLs; admin pages show ids, owners, sizes (scenario 5).
**Why AES-GCM, and what if a nonce repeats?** AEAD gives secrecy and integrity; repeating a nonce under one key would break it. Each key encrypts only a handful of messages with random 96-bit nonces (far below the 2^32 bound), and each document has its own key.
**Why hash *and* MAC *and* signature?** They stop different attackers: the hash catches accidents and naive edits; the server-keyed MAC stops someone who can edit the DB; GCM stops anyone without the document key; the signature proves who wrote this version even against someone who holds the server's keys (scenario 4 a-f).
**How is IDOR prevented?** Every operation re-checks a live ACL row for (document, user); ids are random but never trusted; missing and forbidden both answer 404; probing is audited and flagged by rule R3 (scenarios 1-2).
**404 vs 403?** 404 when you have no grant (don't confirm existence); 403 when you have a grant but lack the role.
**What does revocation really do?** Deletes the grant and wrapped key, rotates the document key and re-encrypts. It cannot recall copies already downloaded (scenario 6).
**XSS and CSRF?** Jinja auto-escaping, a CSP with no inline script or style, `nosniff`, attachments only; HMAC CSRF tokens on every POST plus SameSite=Strict cookies.
**What if the server itself is compromised?** Then a *live* attacker sees passwords at sign-in and plaintext in memory; stored data stays protected. Browser-side E2EE would narrow this but the server still delivers the code (DDR-6).
**How do you know the audit log is intact?** Per-entry HMAC chain, append-only triggers and an HMAC-protected checkpoint in another folder; an insider with the key and the checkpoint can still forge history, which is why remote log shipping is the next step (scenario 7).
**What would you add first?** TOTP/WebAuthn, remote append-only log shipping, per-user rate limits, antivirus scanning before encryption, dual control for admin promotion and purge, and moving crypto into the browser.

## 5. What is still on you (read this)
- **The Word report is not generated for you.** Assemble `Roll#01_Roll#02_Roll#03_IS_Project.docx` from docs 01-08 in your own words, add your screenshots and exported diagrams. The brief also requires the GitHub repository and the presentation.
- **You must be able to explain every line.** The brief says all members must understand the submitted work and forbids unattributed copying. Run `./run.sh test`, read `core/crypto.py`, `core/access.py`, `core/documents.py`, change something small and see which test fails. Adapt decisions you disagree with: the design choices are yours to defend.
- **Disclose AI assistance** according to your course's policy; the README has a placeholder acknowledgement.
- Platform note: the launcher was tested on Linux with Python 3.12. On Windows use Git Bash or WSL. Nothing here was exercised in a graphical browser during development: the HTML was verified through HTTP-level tests, so click through every page once before the demo.
