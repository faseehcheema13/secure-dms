"""Part 3 - the seven adversarial scenarios from the brief, run against controlled test data.

Each scenario records: threat + asset, steps, expected behaviour, actual behaviour (pass/fail checks),
evidence (verbatim output) and limitations. ./run.sh test turns this into docs/08_security_test_report.md.
"""
from __future__ import annotations

import io
import json
import shutil
import sqlite3
import time
from collections import Counter
from math import log2
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core import audit, auth, crypto
from app.core import documents as D

from .helpers import PASSWORD, SCENARIOS, Env, make_web_user

MARK = lambda n: f"CONFIDENTIAL-S{n}-MARKER"  # noqa: E731


class Rec:
    def __init__(self):
        self.steps, self.evidence, self.checks = [], [], []

    def step(self, text):
        self.steps.append(text)

    def show(self, text=""):
        self.evidence.append(text)

    def check(self, cond, description):
        self.checks.append((bool(cond), description))
        return bool(cond)


def scenario(number, title, threat, asset, expected, limitation):
    def deco(fn):
        SCENARIOS.append(dict(number=number, title=title, threat=threat, asset=asset, expected=expected,
                              limitation=limitation, fn=fn))
        return fn
    return deco


def entropy(data: bytes) -> float:
    n = len(data)
    return -sum(c / n * log2(c / n) for c in Counter(data).values())


def last_reason(env, doc):
    rows = audit.query(env.db(), event="INTEGRITY_FAILURE", doc_id=doc, limit=1)
    return json.loads(rows[0]["details"]).get("reason") if rows else None


def denied(env, actor):
    return [r for r in audit.query(env.db(), event="ACCESS_DENIED", actor=actor, limit=100)]


# ============================================================ 1
@scenario(1, "Unauthorized document access",
          "A signed-in user who was never granted access (and an anonymous visitor) tries to read someone else's confidential document.",
          "Document content and its metadata (title, file name).",
          "Anonymous visitors are sent to sign-in. A stranger gets 404 on view and download (existence is not revealed), nothing of the document appears in any response, "
          "and every attempt is recorded as ACCESS_DENIED with the attacker's identity and address.",
          "A 404 hides existence, but the document id itself can leak (screenshots, browser history, logs), so the server never relies on id secrecy: every request is re-authorized. "
          "Repeated probing is surfaced by the R3 rule on the Security review page; production systems should also rate-limit and alert in real time.")
def s1(rec):
    with Env() as env:
        alice, _ = make_web_user(env, "alice", ip="10.0.0.1")
        mallory, _ = make_web_user(env, "mallory", ip="10.0.0.66")
        doc = alice.new_doc("merger-plan.txt", MARK(1).encode(), "Merger plan 2027")
        rec.step("alice uploads 'merger-plan.txt' titled 'Merger plan 2027' (content contains a unique marker).")
        rec.step("An anonymous visitor requests the document page.")
        rec.step("mallory (registered, no grant) requests the document page, the download, and her own document list.")
        anon = env.web("10.0.0.99")
        r = anon.get(f"/docs/{doc}")
        rec.show(f"anonymous  GET /docs/<id>           -> HTTP {r.status_code}  Location: {r.headers.get('Location', '').split('?')[0]}")
        rec.check(r.status_code == 302 and "/login" in r.headers["Location"], "anonymous request is redirected to sign-in")
        bodies = []
        for label, path in (("view", f"/docs/{doc}"), ("download", f"/docs/{doc}/download")):
            r = mallory.get(path)
            bodies.append(r.get_data(as_text=True))
            rec.show(f"mallory    GET /docs/<id>{'/download' if label == 'download' else '          '} -> HTTP {r.status_code}")
            rec.check(r.status_code == 404, f"stranger {label} -> 404 (indistinguishable from a missing document)")
        listing = mallory.text("/docs")
        bodies.append(listing)
        rec.check(all(MARK(1) not in b and "Merger plan" not in b and "merger-plan" not in b for b in bodies),
                  "no marker, title or file name appears in any response to the stranger")
        rec.show(f"mallory's document list contains 'Merger plan 2027': {'Merger plan' in listing}")
        rows = denied(env, "mallory")
        rec.show("audit log (newest first):")
        for line in env.audit("ACCESS_DENIED", limit=5):
            rec.show("  " + line)
        rec.check(len(rows) == 2 and all(r["ip"] == "10.0.0.66" and '"reason":"no_grant"' in r["details"] for r in rows),
                  "both attempts are in the audit log with actor, document id, reason=no_grant and source address")
        rec.check(alice.download(doc).get_data() == MARK(1).encode(), "control: the owner can still read the document")


# ============================================================ 2
@scenario(2, "Identifier manipulation (IDOR)",
          "A signed-in user edits the document identifier in a URL or form to reach, change or delete another user's document; also path traversal and injection-style identifiers.",
          "Another user's document and the integrity of the ACL.",
          "Every manipulated request is refused (404/400) and has NO side effect: the victim's document, version and ACL are unchanged and the attacker gains no grant.",
          "Identifiers are 128-bit random so guessing is infeasible, but that is only defence-in-depth; the real control is the per-request ACL check. "
          "A user who legitimately knows an id still cannot use it without a grant. No per-user request throttle exists beyond login throttling; a production deployment should add one.")
def s2(rec):
    with Env() as env:
        alice, _ = make_web_user(env, "alice", ip="10.0.0.1")
        bob, _ = make_web_user(env, "bob", ip="10.0.0.2")
        a_doc = alice.new_doc("alice-private.txt", MARK(2).encode(), "Alice private")
        b_doc = bob.new_doc("bob.txt", b"bob's own file")
        a_id = env.uid("alice")
        rec.step(f"alice owns document <id A> ({len(a_doc)} hex chars = 128 bits of randomness); bob owns his own document.")
        rec.step("bob (signed in, valid CSRF tokens) replaces the id in GET and POST requests with alice's id and with hostile identifiers.")
        attempts = [
            ("GET  /docs/<alice id>", lambda: bob.get(f"/docs/{a_doc}"), True),
            ("GET  /docs/<alice id>/download", lambda: bob.get(f"/docs/{a_doc}/download"), True),
            ("POST /docs/<alice id>/share   (grant myself editor)", lambda: bob.share(a_doc, "bob", "editor"), True),
            ("POST /docs/<alice id>/update  (overwrite content)", lambda: bob.post(f"/docs/{a_doc}/update", files={"file": (io.BytesIO(b"OVERWRITTEN"), "x.txt")}), True),
            ("POST /docs/<alice id>/delete", lambda: bob.post(f"/docs/{a_doc}/delete"), True),
            ("POST /docs/<alice id>/revoke/<alice user id>", lambda: bob.revoke(a_doc, a_id), True),
            ("GET  /docs/<ID IN UPPER CASE>", lambda: bob.get(f"/docs/{a_doc.upper()}"), False),
            ("GET  /docs/1   (sequential guess)", lambda: bob.get("/docs/1"), False),
            ("GET  /docs/<id>' OR '1'='1", lambda: bob.get(f"/docs/{a_doc}'%20OR%20'1'='1"), False),
            ("GET  /docs/<id>%00", lambda: bob.get(f"/docs/{a_doc}%00"), False),
            ("GET  /docs/..%2f..%2fetc%2fpasswd/download", lambda: bob.get("/docs/..%2f..%2fetc%2fpasswd/download"), False),
        ]
        statuses = []
        for label, fn, valid_format in attempts:
            r = fn()
            statuses.append((r.status_code, valid_format))
            rec.show(f"HTTP {r.status_code}  {label}")
        rec.check(all(s == 404 for s, valid in statuses if valid), "every request with alice's real id is answered 404")
        rec.check(all(s in (400, 404) for s, _ in statuses), "every hostile identifier is refused (no 200/302 anywhere)")
        db = env.db()
        grants = db.execute("SELECT user_id, role FROM doc_access WHERE doc_id=?", (a_doc,)).fetchall()
        doc_row = db.execute("SELECT version, deleted_at FROM documents WHERE id=?", (a_doc,)).fetchone()
        rec.show(f"DB after the attack: ACL of alice's doc = {[(g[0], g[1]) for g in grants]}, version={doc_row[0]}, deleted_at={doc_row[1]}")
        rec.check(len(grants) == 1 and grants[0]["role"] == "owner" and doc_row[0] == 1 and doc_row[1] is None,
                  "no side effects: ACL unchanged (owner only), version still 1, document not deleted")
        rec.check(alice.download(a_doc).get_data() == MARK(2).encode(), "alice's content is byte-for-byte intact")
        rec.check(bob.download(b_doc).status_code == 200, "control: bob can still use his own document")
        rows = denied(env, "bob")
        rec.show(f"ACCESS_DENIED entries recorded for bob: {len(rows)}; reasons: {sorted({json.loads(r['details'])['reason'] for r in rows})}")
        rec.check(len(rows) >= 7, "the probing is visible in the audit log")


# ============================================================ 3
@scenario(3, "Storage exposure",
          "An outsider obtains a copy of the document storage (blob folder) and the database file, e.g. a stolen disk or backup. A second variant also steals the server secrets folder.",
          "Confidentiality of document contents and metadata at rest.",
          "Contents, titles and file names cannot be recovered. Structural metadata (who exists, who shares what, sizes, timestamps) is visible. "
          "Server secrets do not help. Only offline password guessing against weak passwords is a path to the content.",
          "Metadata leaks: user names, public keys, which user holds which role on which opaque document id, sizes (ciphertext = plaintext + 28 bytes), timestamps and audit event types. "
          "A weak but policy-compliant password falls to offline guessing; confidentiality is exactly as strong as the user's password. "
          "Mitigations: Argon2id cost, longer minimum length, breached-password screening, optional second factor, and hiding the DB behind a separate trust zone.")
def s3(rec):
    with Env() as env:
        env.user("alice")
        env.user("carol", password="Summer-Summer-2026")
        a, db = env.ctx("alice")
        c, _ = env.ctx("carol", "Summer-Summer-2026")
        env.user("bob")
        payroll = ("employee,salary\n" + "".join(f"Employee-{i:03d},{900000 + i * 137}\n" for i in range(600))).encode()
        d_pay = D.create_document(db, env.cfg, env.srv, a, "payroll-2026.csv", payroll, "Payroll 2026")
        D.share_document(db, env.cfg, env.srv, a, d_pay, "bob", "viewer")
        diary = (MARK(3) + " carol's diary: the vault code is 4821\n").encode() * 30
        d_diary = D.create_document(db, env.cfg, env.srv, c, "diary.txt", diary, "Carol diary")
        stolen = env.dir / "stolen"
        shutil.copytree(env.cfg.blob_dir, stolen / "blobs")
        shutil.copy(env.cfg.db_path, stolen / "dms.sqlite3")
        rec.step("alice (strong password) stores a 600-line payroll CSV, shared with bob; carol (weak passphrase 'Summer-Summer-2026') stores a diary.")
        rec.step("Attacker copies data/blobs/ and dms.sqlite3 (NOT secrets/, NOT anchor/) to their own machine.")
        files = sorted((stolen / "blobs").iterdir())
        rec.show("stolen blob files (name, size, byte entropy):")
        for f in files:
            raw = f.read_bytes()
            rec.show(f"  {f.name}  {len(raw):6d} bytes  entropy {entropy(raw):.3f} bits/byte")
        rec.check(all(len(f.stem) == 32 and f.suffix == ".bin" for f in files), "blob names are random 128-bit values: no title, owner or date in them")
        big = [entropy(f.read_bytes()) for f in files if f.stat().st_size > 5000]
        rec.check(big and min(big) > 7.95, "the 20 KB payroll plaintext (highly repetitive) encrypts to ~8 bits/byte of entropy")
        haystack = b"".join(f.read_bytes() for f in files) + (stolen / "dms.sqlite3").read_bytes()
        needles = [MARK(3), "vault code", "Employee-", "Payroll 2026", "payroll-2026.csv", "diary.txt", "Carol diary", "Summer-Summer-2026"]
        found = [n for n in needles if n.encode() in haystack]
        rec.show(f"searched all stolen bytes for {len(needles)} secrets/titles/file names: found {found}")
        rec.check(not found, "no content, title, file name or password appears anywhere in the stolen files")

        conn = sqlite3.connect(str(stolen / "dms.sqlite3"))
        rec.show("what the attacker CAN learn from the stolen database:")
        for row in conn.execute("SELECT username, role, status FROM users ORDER BY id"):
            rec.show(f"  user {row[0]:<8} role={row[1]} status={row[2]}")
        for row in conn.execute("SELECT id, owner_id, version, size_ct FROM documents"):
            rec.show(f"  document {row[0][:8]}... owner_id={row[1]} version={row[2]} ciphertext={row[3]} bytes")
        for row in conn.execute("SELECT doc_id, user_id, role FROM doc_access ORDER BY doc_id, user_id"):
            rec.show(f"  ACL: doc {row[0][:8]}... user_id={row[1]} role={row[2]}")
        rec.show("  audit event types: " + ", ".join(f"{e}x{n}" for e, n in conn.execute("SELECT event, COUNT(*) FROM audit_log GROUP BY event")))
        size_ct, = conn.execute("SELECT size_ct FROM documents WHERE id=?", (d_pay,)).fetchone()
        rec.check(size_ct == len(payroll) + 28, "approximate file size leaks (ciphertext = plaintext + 12-byte nonce + 16-byte tag): documented metadata leak")
        meta = bytes(conn.execute("SELECT meta_ct FROM documents WHERE id=?", (d_pay,)).fetchone()[0])
        rec.check(b"Payroll" not in meta and b"payroll" not in meta, "titles/file names are inside encrypted metadata, not readable columns")

        server_keys = {"audit": env.srv.audit, "integrity": env.srv.integrity, "csrf": env.srv.csrf, "flask": env.srv.flask,
                       "master.key": (env.cfg.secrets_dir / "master.key").read_bytes()}
        blob_name, = conn.execute("SELECT blob_name FROM documents WHERE id=?", (d_pay,)).fetchone()
        blob = (stolen / "blobs" / blob_name).read_bytes()
        opened = []
        for name, key in server_keys.items():
            try:
                crypto.decrypt_content(key, blob, d_pay, 1)
                opened.append(name)
            except crypto.CryptoError:
                pass
        rec.show(f"variant B - attacker ALSO steals data/secrets/: server keys that decrypt the payroll blob: {opened or 'none'} (of {len(server_keys)} tried)")
        rec.check(not opened, "stolen server secrets cannot decrypt documents: the server holds no document key")

        guesses = ["password1234", "Qwerty-Qwerty-1", "Winter-Winter-2026", "Summer-Summer-2026", "Welcome-Welcome-1", "Letmein-Letmein-1", "Pakistan-Pakistan-1"]
        cracked = {}
        for username in ("alice", "carol"):
            salt, params, verifier = conn.execute("SELECT kdf_salt, kdf_params, verifier FROM users WHERE username=?", (username,)).fetchone()
            for n, g in enumerate(guesses, 1):
                _, ver = crypto.derive_credentials(g, bytes(salt), crypto.KdfParams.from_json(params))
                if ver == bytes(verifier):
                    cracked[username] = (g, n)
                    break
        t0 = time.perf_counter()
        crypto.derive_credentials("probe", b"s" * 16, crypto.KdfParams(3, 65536, 4))
        cost = (time.perf_counter() - t0) * 1000
        rec.show(f"variant C - offline dictionary attack with {len(guesses)} guesses: cracked = {cracked or 'nobody'}")
        rec.show(f"one guess costs {cost:.0f} ms at production Argon2id settings (t=3, m=64 MiB, p=4) on this machine")
        rec.check("alice" not in cracked, "strong passphrase survives the dictionary attack")
        rec.check("carol" in cracked, "weak (but policy-compliant) passphrase is cracked offline: honest limitation of password-derived keys")
        if "carol" in cracked:
            salt, params, enc_priv = conn.execute("SELECT kdf_salt, kdf_params, enc_priv FROM users WHERE username='carol'").fetchone()
            kek, _ = crypto.derive_credentials(cracked["carol"][0], bytes(salt), crypto.KdfParams.from_json(params))
            keys = crypto.unwrap_private(kek, "carol", bytes(enc_priv), "pw")
            wrapped, epoch = conn.execute("SELECT wrapped_dek, wrap_epoch FROM doc_access WHERE doc_id=? AND user_id=?", (d_diary, env.uid("carol"))).fetchone()
            dek = crypto.unwrap_dek(bytes(wrapped), keys.enc_priv, d_diary, env.uid("carol"), epoch)
            name, = conn.execute("SELECT blob_name FROM documents WHERE id=?", (d_diary,)).fetchone()
            plain = crypto.decrypt_content(dek, (stolen / "blobs" / name).read_bytes(), d_diary, 1)
            rec.show(f"after cracking carol's password the attacker decrypts her diary: {plain[:48]!r}...")
            rec.check(MARK(3).encode() in plain, "consequence shown: confidentiality equals password strength once the files are stolen")


# ============================================================ 4
@scenario(4, "Document modification outside the application",
          "An attacker with write access to the storage folder and/or database alters a stored document: flips bits, swaps files, rolls back to an old version, or plants a forged document.",
          "Integrity and authenticity of stored documents.",
          "Every modification is detected before any data is released: the download is refused (HTTP 409), the incident is written to the audit log, and unmodified documents keep working. "
          "Cheap tampering is caught by the storage hash/MAC (also visible to an administrator who cannot decrypt); a forger who defeats those is still stopped by AES-GCM and finally by the author's Ed25519 signature.",
          "Detection, not prevention: an attacker can still destroy or replace data (availability). The signature check relies on the user's public key held in the same database: a database-write attacker who swaps a public key together with a forged document can fool a verifier unless users compare key fingerprints out of band (shown on the Account page). "
          "Mitigations: backups, write-once storage, and fingerprint verification.")
def s4(rec):
    from app.core import documents as docs
    with Env() as env:
        env.user("root", role="admin")
        alice, _ = make_web_user(env, "alice")
        admin = env.web("10.9.9.9")
        admin.login("root")
        db_attacker = sqlite3.connect(str(env.cfg.db_path))
        db_attacker.row_factory = sqlite3.Row

        def new(label):
            return alice.new_doc(f"{label}.txt", (f"{label} body " * 80).encode(), label)

        def blob_of(doc):
            name = db_attacker.execute("SELECT blob_name FROM documents WHERE id=?", (doc,)).fetchone()[0]
            return env.cfg.blob_dir / name, name

        def refresh(doc, insider_mac=False, hash_only=False):
            path, name = blob_of(doc)
            row = db_attacker.execute("SELECT version, key_epoch FROM documents WHERE id=?", (doc,)).fetchone()
            sha = crypto.sha256(path.read_bytes())
            mac = docs._blob_mac(env.srv, doc, name, row["version"], row["key_epoch"], sha) if insider_mac else None
            if mac is not None:
                db_attacker.execute("UPDATE documents SET blob_sha256=?, blob_mac=? WHERE id=?", (sha, mac, doc))
            else:
                db_attacker.execute("UPDATE documents SET blob_sha256=? WHERE id=?", (sha, doc))
            db_attacker.commit()

        def result(doc, label):
            r = alice.download(doc)
            reason = last_reason(env, doc)
            rec.show(f"{label:<64} -> HTTP {r.status_code}  reason={reason}")
            return r.status_code, reason, r.get_data(as_text=True)

        rec.step("alice uploads six documents (one per attack) plus one untouched control document.")
        control = new("control")
        a, b, c, d, e, f = (new(x) for x in ("a-bitflip", "b-hash-forged", "c-mac-forged", "d-swap", "e-rollback", "f-forgery"))

        path, _ = blob_of(a)
        raw = bytearray(path.read_bytes()); raw[40] ^= 0x01; path.write_bytes(bytes(raw))
        rec.step("(a) Attacker flips ONE bit of a blob file on disk.")
        s, why, body = result(a, "(a) one bit flipped in the stored ciphertext")
        rec.check(s == 409 and why == "storage_hash_mismatch" and "a-bitflip body" not in body, "(a) refused and nothing released: stored SHA-256 no longer matches")

        path, _ = blob_of(b)
        raw = bytearray(path.read_bytes()); raw[40] ^= 0x01; path.write_bytes(bytes(raw)); refresh(b)
        rec.step("(b) Attacker flips a bit AND rewrites the recorded SHA-256 in the database (has DB write, but not the server's integrity key).")
        s, why, _ = result(b, "(b) bit flipped + database hash 'fixed'")
        rec.check(s == 409 and why == "storage_mac_invalid", "(b) refused: the server-keyed MAC over the hash cannot be forged without the key")

        path, _ = blob_of(c)
        raw = bytearray(path.read_bytes()); raw[40] ^= 0x01; path.write_bytes(bytes(raw)); refresh(c, insider_mac=True)
        rec.step("(c) Insider who even holds the server integrity key flips a bit and recomputes hash + MAC.")
        s, why, _ = result(c, "(c) bit flipped + hash and MAC recomputed with stolen key")
        rec.check(s == 409 and why == "authentication_tag_invalid", "(c) refused: the AES-GCM authentication tag fails (needs the document key)")

        pd, _ = blob_of(d); pc, _ = blob_of(control)
        pd.write_bytes(pc.read_bytes()); refresh(d, insider_mac=True)
        rec.step("(d) Insider copies another document's valid ciphertext over this one and fixes hash + MAC.")
        s, why, _ = result(d, "(d) another document's valid blob swapped in")
        rec.check(s == 409 and why == "authentication_tag_invalid", "(d) refused: ciphertext is bound to its document key and id")

        old_v1 = blob_of(e)[0].read_bytes()
        alice.post(f"/docs/{e}/update", files={"file": (io.BytesIO(b"version two " * 50), "e-rollback.txt")})
        blob_of(e)[0].write_bytes(old_v1); refresh(e, insider_mac=True)
        rec.step("(e) Document is updated to v2; insider restores the OLD valid v1 ciphertext under the v2 record and fixes hash + MAC (rollback).")
        s, why, _ = result(e, "(e) rollback: old version-1 ciphertext restored as version 2")
        rec.check(s == 409 and why == "authentication_tag_invalid", "(e) refused: the version number is authenticated data, so old ciphertext cannot pose as new")

        row = db_attacker.execute("SELECT version, key_epoch FROM documents WHERE id=?", (f,)).fetchone()
        alice_id = env.uid("alice")
        alice_pub = bytes(db_attacker.execute("SELECT enc_pub FROM users WHERE id=?", (alice_id,)).fetchone()[0])
        forged = b"FORGED: please wire all funds to account 0000"
        dek = crypto.new_dek()
        ct = crypto.encrypt_content(dek, forged, f, row["version"])
        meta = crypto.encrypt_meta(dek, {"title": "f-forgery", "filename": "f-forgery.txt", "mime": "text/plain", "size": len(forged), "sha256": crypto.sha256(forged).hex()}, f, row["version"])
        blob_of(f)[0].write_bytes(ct)
        db_attacker.execute("UPDATE documents SET meta_ct=? WHERE id=?", (meta, f))
        db_attacker.execute("UPDATE doc_access SET wrapped_dek=? WHERE doc_id=? AND user_id=?", (crypto.wrap_dek(dek, alice_pub, f, alice_id, row["key_epoch"]), f, alice_id))
        db_attacker.commit(); refresh(f, insider_mac=True)
        rec.step("(f) Best-case forger: has DB write + integrity key + alice's PUBLIC key. Plants their own document with their own key, correctly wrapped to alice, with consistent hash, MAC and metadata.")
        s, why, body = result(f, "(f) fully consistent forgery, wrapped to alice's public key")
        rec.check(s == 409 and why == "signature_invalid" and "FORGED" not in body, "(f) refused: every layer passes except the Ed25519 signature, which the attacker cannot produce")

        r = alice.download(control)
        rec.show(f"{'control: untouched document':<64} -> HTTP {r.status_code}")
        rec.check(r.status_code == 200 and r.get_data() == (b"control body " * 80), "control: the untouched document is still served byte-for-byte")
        scan = admin.post("/admin/security/scan").get_data(as_text=True)

        def scan_failed(doc):
            i = scan.index(f"{doc[:12]}...")
            return "FAILED" in scan[i:scan.index("</tr>", i)]

        flagged = [n for n, doc in (("a", a), ("b", b), ("c", c), ("d", d), ("e", e), ("f", f)) if scan_failed(doc)]
        rec.show(f"administrator's storage scan (cannot decrypt anything) flags documents: {flagged}")
        rec.check(flagged == ["a", "b"], "storage scan flags (a) and (b); (c)-(f) were forged consistently at the storage layer and are caught at read time instead")
        rec.show("audit log:")
        for line in env.audit("INTEGRITY_FAILURE", limit=6):
            rec.show("  " + line)
        rec.check(len(env.audit("INTEGRITY_FAILURE", limit=50)) >= 8, "every detection is in the audit log (6 refused downloads + 2 from the storage scan)")


# ============================================================ 5
@scenario(5, "Privilege misuse",
          "A user attempts an operation beyond their assigned permissions: a viewer writing or sharing, an editor deleting, a normal user using admin functions, a registrant choosing their own role, an administrator reading user documents.",
          "The role model: document roles (owner/editor/viewer) and system roles (admin/user).",
          "Each over-reach is refused server-side (403 for known objects, 404 where existence must stay hidden), changes nothing, and is audited with the reason. "
          "Administrators have no route to document content at all.",
          "Authorization decisions are only as good as the role assignments: an owner can still hand an editor role to the wrong person, and an administrator can promote another account to admin (audited, but not dual-controlled). "
          "Recommended hardening: two-person approval for admin promotion and for the purge function.")
def s5(rec):
    with Env() as env:
        env.user("root", role="admin")
        alice, _ = make_web_user(env, "alice", ip="10.0.0.1")
        bob, _ = make_web_user(env, "bob", ip="10.0.0.2")
        erin, _ = make_web_user(env, "erin", ip="10.0.0.3")
        doc = alice.new_doc("budget.txt", MARK(5).encode(), "Budget 2027")
        alice.share(doc, "bob", "viewer")
        alice.share(doc, "erin", "editor")
        rec.step("alice owns a document; bob is a VIEWER, erin an EDITOR; root is an administrator; mallory is an ordinary user.")
        up = lambda: {"file": (io.BytesIO(b"tampered by viewer"), "budget.txt")}  # noqa: E731
        table = [
            ("bob (viewer)  update content", lambda: bob.post(f"/docs/{doc}/update", files=up()), 403),
            ("bob (viewer)  delete", lambda: bob.post(f"/docs/{doc}/delete"), 403),
            ("bob (viewer)  share with someone", lambda: bob.share(doc, "root", "viewer"), 403),
            ("bob (viewer)  revoke erin", lambda: bob.revoke(doc, env.uid("erin")), 403),
            ("erin (editor) share with someone", lambda: erin.share(doc, "root", "viewer"), 403),
            ("erin (editor) delete", lambda: erin.post(f"/docs/{doc}/delete"), 403),
            ("erin (editor) revoke bob", lambda: erin.revoke(doc, env.uid("bob")), 403),
            ("erin (editor) update content (ALLOWED)", lambda: erin.post(f"/docs/{doc}/update", files={"file": (io.BytesIO(b"editor revision"), "budget.txt")}), 302),
            ("bob (user)    GET  /admin/users", lambda: bob.get("/admin/users"), 403),
            ("bob (user)    GET  /admin/audit", lambda: bob.get("/admin/audit"), 403),
            ("bob (user)    GET  /admin/documents", lambda: bob.get("/admin/documents"), 403),
            ("bob (user)    GET  /admin/security", lambda: bob.get("/admin/security"), 403),
            ("bob (user)    POST /admin/users/<id>/status (disable root)", lambda: bob.post(f"/admin/users/{env.uid('root')}/status", {"status": "disabled"}), 403),
            ("bob (user)    POST /admin/users/<id>/role (make myself admin)", lambda: bob.post(f"/admin/users/{env.uid('bob')}/role", {"role": "admin"}), 403),
            ("bob (user)    POST /admin/documents/<id>/purge", lambda: bob.post(f"/admin/documents/{doc}/purge"), 403),
            ("bob (user)    POST /admin/audit/verify", lambda: bob.post("/admin/audit/verify"), 403),
            ("bob (user)    POST /admin/security/scan", lambda: bob.post("/admin/security/scan"), 403),
        ]
        rec.step("Each user attempts the operations below with a valid session and CSRF token.")
        got = []
        for label, fn, want in table:
            r = fn()
            got.append((label, r.status_code, want))
            rec.show(f"HTTP {r.status_code} (expected {want})  {label}")
        rec.check(all(g == w for _, g, w in got), "all 17 attempts behave exactly as the role matrix says (16 refused, the editor's legitimate update allowed)")
        rec.check(alice.download(doc).get_data() == b"editor revision" and env.db().execute("SELECT COUNT(*) FROM documents WHERE deleted_at IS NOT NULL").fetchone()[0] == 0,
                  "document survived: only the editor's legitimate revision changed it; viewer's tampering and deletes had no effect")
        page = bob.text(f"/docs/{doc}")
        rec.check("Sharing" not in page and "Recent activity" not in page and "Delete this document" not in page and "Upload a new version" not in page,
                  "the viewer's page does not even offer owner/editor actions (and the server would refuse them anyway)")
        reg = env.web("10.0.0.50")
        reg.post("/register", {"username": "mallory", "password": PASSWORD, "password2": PASSWORD, "role": "admin", "is_admin": "true", "status": "active"})
        role = env.db().execute("SELECT role FROM users WHERE username='mallory'").fetchone()[0]
        rec.show(f"registration with injected fields role=admin&is_admin=true -> stored role = '{role}'")
        rec.check(role == "user", "role cannot be chosen at registration (mass assignment ignored)")
        root = env.web("10.0.0.9"); root.login("root")
        r1, r2 = root.get(f"/docs/{doc}"), root.download(doc)
        listing = root.text("/admin/documents")
        rec.show(f"root (administrator) GET /docs/<id> -> HTTP {r1.status_code}; GET /docs/<id>/download -> HTTP {r2.status_code}")
        rec.check(r1.status_code == 404 and r2.status_code == 404, "an administrator has no document permission and no key: 404 on view and download")
        rec.check(doc[:12] in listing and "Budget 2027" not in listing and "budget.txt" not in listing and MARK(5) not in listing,
                  "the admin storage page shows ids, owners and sizes but never titles, names or contents")
        reasons = Counter(json.loads(r["details"])["reason"] for r in audit.query(env.db(), event="ACCESS_DENIED", limit=200))
        rec.show(f"audit: ACCESS_DENIED by reason = {dict(reasons)}")
        rec.check(reasons["insufficient_role"] == 7 and reasons["insufficient_system_role"] == 9 and reasons["no_grant"] == 2,
                  "every refusal is audited with the correct reason (7 role, 9 system-role, 2 no-grant)")


# ============================================================ 6
@scenario(6, "Permission revocation",
          "A user whose access was revoked (or has expired) keeps trying to read the document; or tries to use a wrapped key / ciphertext they kept earlier.",
          "Continued confidentiality of the document after the owner withdraws access.",
          "After revocation the former reader is refused immediately (404). The document key is rotated, so the key material they once held no longer opens the current ciphertext. "
          "Time-limited grants expire by themselves and trigger a re-key on the owner's next visit.",
          "Nothing can recall bytes a user already downloaded, photographed or copied, and an OLD backup of the ciphertext plus the user's OLD wrapped key still opens that OLD copy. "
          "Mitigations: short expiries for sensitive documents, backup retention limits, watermarking or view-only delivery (out of scope), and organisational controls. "
          "Expiry-triggered re-keying is lazy: it completes when the owner next opens the document, because only the owner's session holds the key needed.")
def s6(rec):
    with Env() as env:
        alice, _ = make_web_user(env, "alice", ip="10.0.0.1")
        bob, _ = make_web_user(env, "bob", ip="10.0.0.2")
        carol, _ = make_web_user(env, "carol", ip="10.0.0.3")
        content = (MARK(6) + " board minutes\n").encode() * 60
        doc = alice.new_doc("board-minutes.txt", content, "Board minutes")
        alice.share(doc, "bob", "viewer")
        rec.step("alice shares the document with bob (viewer). bob downloads it and keeps the file.")
        r = bob.download(doc)
        bob_copy = r.get_data()
        rec.show(f"bob   GET /docs/<id>/download (while authorised) -> HTTP {r.status_code}, {len(bob_copy)} bytes saved locally")
        rec.check(r.status_code == 200 and bob_copy == content, "while authorised, bob can read and download")
        db = env.db()
        bob_id = env.uid("bob")
        old_wrap = bytes(db.execute("SELECT wrapped_dek FROM doc_access WHERE doc_id=? AND user_id=?", (doc, bob_id)).fetchone()[0])
        old_blob_name = db.execute("SELECT blob_name FROM documents WHERE id=?", (doc,)).fetchone()[0]
        old_blob = (env.cfg.blob_dir / old_blob_name).read_bytes()
        rec.step("A backup/leak gives bob his own old wrapped key and the old ciphertext (worst case for the owner).")
        rec.step("alice revokes bob's access.")
        r = alice.revoke(doc, bob_id)
        rec.show(f"alice POST /docs/<id>/revoke/<bob>                    -> HTTP {r.status_code}")
        results = {"detail": bob.get(f"/docs/{doc}").status_code, "download": bob.download(doc).status_code}
        rec.show(f"bob   GET /docs/<id> -> HTTP {results['detail']};  GET /docs/<id>/download -> HTTP {results['download']}")
        rec.check(results == {"detail": 404, "download": 404} and "Board minutes" not in bob.text("/docs"), "after revocation bob is refused at once and the title disappears from his list")
        rec.check(db.execute("SELECT COUNT(*) FROM doc_access WHERE doc_id=? AND user_id=?", (doc, bob_id)).fetchone()[0] == 0, "bob's wrapped key row is deleted from the database")
        rev = env.audit("DOC_REVOKE", limit=1)[0]
        rec.show("audit: " + rev)
        rec.check('"rekeyed":true' in rev and '"key_epoch":2' in rev, "audit shows the key was rotated (epoch 1 -> 2)")
        bob_ctx, _ = env.ctx("bob")
        old_dek = crypto.unwrap_dek(old_wrap, bob_ctx.keys.enc_priv, doc, bob_id, 1)
        new_name = db.execute("SELECT blob_name FROM documents WHERE id=?", (doc,)).fetchone()[0]
        new_blob = (env.cfg.blob_dir / new_name).read_bytes()
        rec.show(f"bob's old wrapped key still unwraps with his private key; blob file changed: {new_name != old_blob_name}")
        try:
            crypto.decrypt_content(old_dek, new_blob, doc, 1)
            cracked = True
        except crypto.CryptoError:
            cracked = False
        rec.check(not cracked and new_blob != old_blob, "the OLD document key cannot decrypt the CURRENT ciphertext (key rotation on revoke)")
        rec.check(crypto.decrypt_content(old_dek, old_blob, doc, 1) == content and bob_copy == content,
                  "documented limit reproduced: bob's already-downloaded copy, and an old ciphertext backup with his old key, still open")
        rec.check(alice.download(doc).get_data() == content, "control: the owner still reads the current version")

        a_ctx, a_db = env.ctx("alice")
        D.share_document(a_db, env.cfg, env.srv, a_ctx, doc, "carol", "viewer", expires_in=1)
        rec.step("alice shares with carol for 1 second (expiry); carol reads, waits, tries again; the housekeeping job runs; alice opens the document.")
        ok = carol.download(doc).status_code
        time.sleep(1.3)
        late = carol.download(doc).status_code
        rec.show(f"carol GET download before expiry -> HTTP {ok};  after expiry -> HTTP {late}")
        rec.check(ok == 200 and late == 404, "expired grant is refused even though nobody revoked it and the row still existed")
        removed = D.cleanup_expired_grants(a_db)
        pending = a_db.execute("SELECT rekey_pending FROM documents WHERE id=?", (doc,)).fetchone()[0]
        detail = D.get_document_detail(a_db, env.cfg, env.srv, a_ctx, doc)
        rec.show(f"housekeeping removed {removed} expired grant(s); re-key pending={pending}; owner's next view re-keyed: {detail.get('rekeyed_now')} (epoch {detail['key_epoch']})")
        rec.check(removed == 1 and pending == 1 and detail.get("rekeyed_now") and detail["key_epoch"] == 3, "expiry cleans up the wrapped key and the owner's next view rotates the document key (epoch 3)")


# ============================================================ 7
@scenario(7, "Audit tampering",
          "Someone (a rogue user, or an intruder with file access) tries to alter or delete audit records to hide their actions.",
          "Integrity and completeness of the audit trail.",
          "The application cannot modify or delete audit rows (database triggers). A file-level attacker who edits, removes or truncates rows is detected by chain verification "
          "(per-entry HMAC chain plus an HMAC-protected checkpoint in a separate folder), even if they recompute hashes without the key.",
          "Detection needs the HMAC key to stay secret: an insider holding the audit key AND write access to the checkpoint folder can rewrite history consistently (reproduced below), "
          "and restoring an old matching DB+checkpoint pair (rollback) is invisible. Mitigation: ship each entry (or periodic signed checkpoints) to a remote append-only log the server cannot rewrite, "
          "and keep the audit key outside the application host.")
def s7(rec):
    from app.core import db as dbm
    from app.core.audit import GENESIS, _anchor_mac, _payload
    with Env() as env:
        alice, _ = make_web_user(env, "alice", ip="10.0.0.1")
        mallory, _ = make_web_user(env, "mallory", ip="10.0.0.66")
        doc = alice.new_doc("evidence.txt", b"x" * 100, "Evidence")
        for _ in range(3):
            mallory.get(f"/docs/{doc}")
        env.web("10.0.0.66").post("/login", {"username": "alice", "password": "wrong-wrong-wrong"})  # a fresh, signed-out client
        victim = env.db().execute("SELECT MIN(seq) FROM audit_log WHERE event='ACCESS_DENIED'").fetchone()[0]
        base = audit.verify_chain(env.db())
        rec.step(f"Baseline: {base['entries']} audit entries including mallory's three ACCESS_DENIED rows (the first is #{victim}) and a failed login. Chain verifies: {base['ok']}.")
        rec.check(base["ok"] and base["entries"] >= 9 and base["anchor"].endswith("matches"), "baseline: the chain and the checkpoint verify")

        db = env.db()
        rec.step("(a) mallory-level attacker with the application's own database connection runs UPDATE / DELETE on audit_log.")
        blocked = []
        for sql in ("UPDATE audit_log SET outcome='SUCCESS' WHERE event='ACCESS_DENIED'", "DELETE FROM audit_log WHERE event='ACCESS_DENIED'", "DELETE FROM audit_log"):
            try:
                db.execute(sql)
                blocked.append((sql, "EXECUTED"))
            except sqlite3.IntegrityError as exc:
                blocked.append((sql, f"blocked: {exc}"))
            rec.show(f"  {sql[:62]:<62} -> {blocked[-1][1]}")
        rec.check(all(b.startswith("blocked") for _, b in blocked) and audit.verify_chain(db)["entries"] == base["entries"], "(a) append-only triggers block every UPDATE/DELETE; no row changed")

        def stolen(name):
            d = env.dir / name
            d.mkdir()
            shutil.copy(env.cfg.db_path, d / "dms.sqlite3")
            shutil.copy(env.cfg.anchor_path, d / "audit_head.json")
            raw = sqlite3.connect(str(d / "dms.sqlite3"))
            raw.row_factory = sqlite3.Row
            for trig in ("audit_no_update", "audit_no_delete"):
                raw.execute(f"DROP TRIGGER {trig}")  # a file-level attacker is not bound by triggers
            return raw, lambda: audit.verify_chain(dbm.connect(d / "dms.sqlite3", env.srv.audit, d / "audit_head.json")), d

        rec.step("(b) File-level attacker copies the DB, drops the triggers and rewrites mallory's row (actor 'nobody', outcome SUCCESS).")
        raw, verify, _ = stolen("attack-b")
        raw.execute("UPDATE audit_log SET actor_name='nobody', outcome='SUCCESS' WHERE seq=?", (victim,)); raw.commit()
        res = verify(); rec.show(f"  verify -> ok={res['ok']}; " + "; ".join(res["problems"][:2]))
        rec.check(not res["ok"] and any(f"#{victim}" in p and "HMAC" in p for p in res["problems"]), "(b) edited row detected and pinpointed")

        rec.step("(c) Attacker deletes the incriminating row entirely.")
        raw, verify, _ = stolen("attack-c")
        raw.execute("DELETE FROM audit_log WHERE seq=?", (victim,)); raw.commit()
        res = verify(); rec.show(f"  verify -> ok={res['ok']}; " + "; ".join(res["problems"][:2]))
        rec.check(not res["ok"] and any("gap" in p for p in res["problems"]), "(c) deleted row detected as a sequence gap / broken link")

        rec.step("(d) Attacker deletes the newest 3 entries (the chain stays internally consistent).")
        raw, verify, _ = stolen("attack-d")
        raw.execute("DELETE FROM audit_log WHERE seq > (SELECT MAX(seq) - 3 FROM audit_log)"); raw.commit()
        res = verify(); rec.show(f"  verify -> ok={res['ok']}; " + "; ".join(res["problems"][:2]))
        rec.check(not res["ok"] and any("truncated" in p for p in res["problems"]), "(d) tail truncation detected by the checkpoint in the separate folder")

        rec.step("(e) Attacker edits a row and re-chains every later entry with plain SHA-256 (they do not have the HMAC key).")
        raw, verify, _ = stolen("attack-e")
        import hashlib
        raw.execute("UPDATE audit_log SET actor_name='nobody' WHERE seq=?", (victim,))
        prev = bytes(raw.execute("SELECT entry_hash FROM audit_log WHERE seq=?", (victim - 1,)).fetchone()[0])
        for r in raw.execute("SELECT * FROM audit_log WHERE seq>=? ORDER BY seq", (victim,)).fetchall():
            payload = _payload(r["seq"], r["ts_ms"], r["actor_id"], "nobody" if r["seq"] == victim else r["actor_name"], r["event"], r["outcome"], r["doc_id"], r["target"], r["ip"], r["details"])
            h = hashlib.sha256(prev + payload).digest()
            raw.execute("UPDATE audit_log SET prev_hash=?, entry_hash=? WHERE seq=?", (prev, h, r["seq"]))
            prev = h
        raw.commit()
        res = verify(); rec.show(f"  verify -> ok={res['ok']}; {len(res['problems'])} problem(s), first: {res['problems'][0]}")
        rec.check(not res["ok"], "(e) a keyless 'repair' of the chain is detected: only the HMAC key holder can produce valid links")

        rec.step("(f) LIMIT: an insider who holds the audit key AND can write the checkpoint folder rewrites the history consistently.")
        raw, verify, folder = stolen("attack-f")
        key, prev, last = env.srv.audit, GENESIS, 0
        for r in raw.execute("SELECT * FROM audit_log ORDER BY seq").fetchall():
            actor, outcome = ("nobody", "SUCCESS") if r["seq"] == victim else (r["actor_name"], r["outcome"])
            h = crypto.hmac_sha256(key, prev + _payload(r["seq"], r["ts_ms"], r["actor_id"], actor, r["event"], outcome, r["doc_id"], r["target"], r["ip"], r["details"]))
            raw.execute("UPDATE audit_log SET actor_name=?, outcome=?, prev_hash=?, entry_hash=? WHERE seq=?", (actor, outcome, prev, h, r["seq"]))
            prev, last = h, r["seq"]
        raw.commit()
        (folder / "audit_head.json").write_text(json.dumps({"seq": last, "head": prev.hex(), "mac": _anchor_mac(key, last, prev)}))
        res = verify(); rec.show(f"  verify -> ok={res['ok']}  (history was rewritten and NOT detected)")
        rec.check(res["ok"], "documented limit reproduced: with the audit key and checkpoint access the chain can be forged; remote append-only shipping is the mitigation")
