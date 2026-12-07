"""Crypto primitives, authentication service and document service (no HTTP)."""
from __future__ import annotations

import time
import unicodedata

from app.core import AccessDenied, AuthError, IntegrityViolation, ValidationError, access, admin, audit, auth, crypto
from app.core import documents as D

from .helpers import PASSWORD, Env, raises, test


# ------------------------------------------------------------------ crypto
@test("crypto: AES-256-GCM round-trips; bit flips, truncation and wrong AAD are rejected")
def t_aead():
    key = crypto.new_dek()
    ct = crypto.aead_encrypt(key, b"hello", b"ctx")
    assert crypto.aead_decrypt(key, ct, b"ctx") == b"hello"
    flipped = ct[:15] + bytes([ct[15] ^ 1]) + ct[16:]
    for bad in (flipped, ct[:-1], b"short"):
        raises(crypto.CryptoError, crypto.aead_decrypt, key, bad, b"ctx")
    raises(crypto.CryptoError, crypto.aead_decrypt, key, ct, b"other-context")
    raises(crypto.CryptoError, crypto.aead_decrypt, crypto.new_dek(), ct, b"ctx")


@test("crypto: document ciphertext is bound to its document id and version")
def t_doc_aad():
    dek = crypto.new_dek()
    ct = crypto.encrypt_content(dek, b"data", "a" * 32, 1)
    assert crypto.decrypt_content(dek, ct, "a" * 32, 1) == b"data"
    raises(crypto.CryptoError, crypto.decrypt_content, dek, ct, "b" * 32, 1)
    raises(crypto.CryptoError, crypto.decrypt_content, dek, ct, "a" * 32, 2)
    meta = crypto.encrypt_meta(dek, {"title": "t"}, "a" * 32, 1)
    raises(crypto.CryptoError, crypto.decrypt_content, dek, meta, "a" * 32, 1)  # metadata cannot masquerade as content


@test("crypto: wrapped document keys are bound to document, user and key epoch; wrong key fails")
def t_wrap():
    alice, mallory, dek = crypto.generate_user_keys(), crypto.generate_user_keys(), crypto.new_dek()
    blob = crypto.wrap_dek(dek, alice.enc_pub, "d" * 32, 7, 1)
    assert crypto.unwrap_dek(blob, alice.enc_priv, "d" * 32, 7, 1) == dek
    raises(crypto.CryptoError, crypto.unwrap_dek, blob, mallory.enc_priv, "d" * 32, 7, 1)
    for args in (("e" * 32, 7, 1), ("d" * 32, 8, 1), ("d" * 32, 7, 2)):
        raises(crypto.CryptoError, crypto.unwrap_dek, blob, alice.enc_priv, *args)
    assert crypto.wrap_dek(dek, alice.enc_pub, "d" * 32, 7, 1) != blob  # fresh ephemeral key every time


@test("crypto: nonces and data keys are never reused (2000 samples)")
def t_nonce():
    key = crypto.new_dek()
    assert len({crypto.aead_encrypt(key, b"x", b"")[:12] for _ in range(2000)}) == 2000
    assert len({crypto.new_dek() for _ in range(500)}) == 500


@test("crypto: Ed25519 signature binds document id, version and content hash")
def t_sig():
    k = crypto.generate_user_keys()
    h = crypto.sha256(b"content")
    sig = crypto.sign_document(k.sig_priv, "d" * 32, 3, h)
    assert crypto.verify_document(k.sig_pub, sig, "d" * 32, 3, h)
    assert not crypto.verify_document(k.sig_pub, sig, "d" * 32, 4, h)
    assert not crypto.verify_document(k.sig_pub, sig, "e" * 32, 3, h)
    assert not crypto.verify_document(k.sig_pub, sig, "d" * 32, 3, crypto.sha256(b"other"))
    assert not crypto.verify_document(crypto.generate_user_keys().sig_pub, sig, "d" * 32, 3, h)


@test("crypto: Argon2id output splits into independent KEK and verifier; password is NFKC-normalised")
def t_kdf():
    p = crypto.KdfParams(1, 8192, 1)
    kek, ver = crypto.derive_credentials("Pässword-Example-1", b"s" * 16, p)
    assert kek != ver and len(kek) == len(ver) == 32
    assert crypto.derive_credentials("Pässword-Example-1", b"s" * 16, p) == (kek, ver)
    assert crypto.derive_credentials("Pässword-Example-1", b"t" * 16, p)[0] != kek
    decomposed = unicodedata.normalize("NFD", "Pässword-Example-1")
    assert decomposed != "Pässword-Example-1" and crypto.derive_credentials(decomposed, b"s" * 16, p)[0] == kek


@test("crypto: recovery key round-trips, tolerates case/dashes and rejects garbage")
def t_recovery_key():
    raw, shown = crypto.new_recovery_key()
    assert crypto.parse_recovery_key(shown.lower().replace("-", " ")) == raw
    for bad in ("", "nonsense", shown[:-4], "1" * 52, "!" * 52):
        raises(crypto.CryptoError, crypto.parse_recovery_key, bad)


# ---------------------------------------------------------- authentication
@test("auth: password policy rejects short, common, repetitive and username-containing passwords")
def t_policy():
    with Env() as env:
        for bad in ("short1!", "password1234", "aaaaaaaaaaaaaaaa", "alice-alice-alice", "x" * 200):
            raises(ValidationError, auth.validate_password, bad, "alice", env.cfg)
        auth.validate_password(PASSWORD, "alice", env.cfg)
        for bad in ("A", "bad name", "x" * 40, "-lead"):
            raises(ValidationError, auth.validate_username, bad)
        assert auth.validate_username("  Alice_01 ") == "alice_01"


@test("auth: private keys are stored only encrypted; DB holds no password or plaintext key")
def t_priv_storage():
    with Env() as env:
        env.user("alice")
        db = env.db()
        row = db.execute("SELECT * FROM users WHERE username='alice'").fetchone()
        ctx, _ = env.ctx("alice")
        raw = open(env.cfg.db_path, "rb").read()
        assert ctx.keys.enc_priv not in raw and ctx.keys.sig_priv not in raw and PASSWORD.encode() not in raw
        assert bytes(row["enc_priv"]) != ctx.keys.pack() and len(bytes(row["enc_priv"])) == 12 + 64 + 16


@test("auth: sessions - DB stores neither the cookie token nor a usable key")
def t_session_storage():
    with Env() as env:
        env.user("alice")
        db = env.db()
        token, _ = auth.login(db, env.cfg, "alice", PASSWORD, ip="1.1.1.1")
        sid, wrap = crypto.derive_session_keys(token)
        row = db.execute("SELECT * FROM sessions").fetchone()
        assert bytes(row["sid"]) == sid and token.encode() not in open(env.cfg.db_path, "rb").read()
        raises(crypto.CryptoError, crypto.open_session_keys, crypto.new_dek(), sid, bytes(row["key_blob"]))
        assert crypto.open_session_keys(wrap, sid, bytes(row["key_blob"])).pack() == env.ctx("alice")[0].keys.pack()


@test("auth: unknown user and wrong password are indistinguishable; lockout holds even for the right password")
def t_lockout():
    with Env(lockout_threshold=3) as env:
        env.user("alice")
        db = env.db()
        e1 = raises(AuthError, auth.login, db, env.cfg, "nobody", "whatever-whatever", "9.9.9.9")
        e2 = raises(AuthError, auth.login, db, env.cfg, "alice", "wrong-wrong-wrong", "9.9.9.9")
        assert str(e1) == str(e2) and e1.status == e2.status
        raises(AuthError, auth.login, db, env.cfg, "alice", "wrong-again-again", "9.9.9.9")
        raises(AuthError, auth.login, db, env.cfg, "alice", "wrong-thrice-here", "9.9.9.9")  # 3rd failure locks
        raises(AuthError, auth.login, db, env.cfg, "alice", PASSWORD, "9.9.9.9")  # correct password, still locked
        assert env.audit("ACCOUNT_LOCKED")
        admin_ctx = env.user("root", role="admin") and env.ctx("root")[0]
        admin.unlock_user(db, admin_ctx, env.uid("alice"))
        assert auth.login(db, env.cfg, "alice", PASSWORD, "9.9.9.9")[0]


@test("auth: idle sessions expire server-side and the event is audited")
def t_idle():
    with Env(session_idle_seconds=1) as env:
        env.user("alice")
        db = env.db()
        token, _ = auth.login(db, env.cfg, "alice", PASSWORD, "1.1.1.1")
        assert auth.load_session(db, env.cfg, token) is not None
        time.sleep(1.3)
        assert auth.load_session(db, env.cfg, token) is None
        assert db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0 and env.audit("SESSION_EXPIRED")


@test("auth: password change re-wraps keys, retires the old password and ends other sessions")
def t_change_password():
    with Env() as env:
        env.user("alice")
        ctx, db = env.ctx("alice")
        doc = D.create_document(db, env.cfg, env.srv, ctx, "n.txt", b"keep me")
        tok1, _ = auth.login(db, env.cfg, "alice", PASSWORD, "1.1.1.1")
        tok2, _ = auth.login(db, env.cfg, "alice", PASSWORD, "1.1.1.1")
        cur = auth.load_session(db, env.cfg, tok1)
        raises(AuthError, auth.change_password, db, env.cfg, cur, "wrong-current-pass", "Brand-New-Passphrase-1")
        auth.change_password(db, env.cfg, cur, PASSWORD, "Brand-New-Passphrase-1")
        assert auth.load_session(db, env.cfg, tok2) is None and auth.load_session(db, env.cfg, tok1) is not None
        raises(AuthError, auth.unlock_context, db, env.cfg, "alice", PASSWORD)
        new_ctx = auth.unlock_context(db, env.cfg, "alice", "Brand-New-Passphrase-1")
        assert D.read_document(db, env.cfg, env.srv, new_ctx, doc).data == b"keep me"


@test("auth: recovery key resets a forgotten password without losing documents; old recovery key is retired")
def t_recovery():
    with Env() as env:
        _, recovery = env.user("alice")
        ctx, db = env.ctx("alice")
        doc = D.create_document(db, env.cfg, env.srv, ctx, "n.txt", b"survives")
        raises(AuthError, auth.recover_account, db, env.cfg, "alice", "AAAA-BBBB", "Another-Strong-Pass-77", "5.5.5.5")
        new_recovery = auth.recover_account(db, env.cfg, "alice", recovery, "Another-Strong-Pass-77", "5.5.5.5")
        assert new_recovery != recovery
        raises(AuthError, auth.recover_account, db, env.cfg, "alice", recovery, "Third-Strong-Pass-3!", "5.5.5.5")
        raises(AuthError, auth.unlock_context, db, env.cfg, "alice", PASSWORD)
        c2 = auth.unlock_context(db, env.cfg, "alice", "Another-Strong-Pass-77")
        assert D.read_document(db, env.cfg, env.srv, c2, doc).data == b"survives"


# ------------------------------------------------------- document service
@test("access: role matrix - owner, editor, viewer and stranger against every operation")
def t_matrix():
    with Env() as env:
        for n in ("owner", "editor", "viewer", "stranger", "target"):
            env.user(n)
        o, db = env.ctx("owner")
        e, _ = env.ctx("editor")
        v, _ = env.ctx("viewer")
        s, _ = env.ctx("stranger")
        doc = D.create_document(db, env.cfg, env.srv, o, "m.txt", b"v1")
        D.share_document(db, env.cfg, env.srv, o, doc, "editor", "editor")
        D.share_document(db, env.cfg, env.srv, o, doc, "viewer", "viewer")
        read = lambda c: D.read_document(db, env.cfg, env.srv, c, doc)  # noqa: E731
        upd = lambda c: D.update_document(db, env.cfg, env.srv, c, doc, "m.txt", b"v-" + c.user["username"].encode())  # noqa: E731
        shr = lambda c: D.share_document(db, env.cfg, env.srv, c, doc, "target", "viewer")  # noqa: E731
        for c in (o, e, v):
            read(c)
        assert raises(AccessDenied, read, s).status == 404
        for c, want in ((v, 403), (s, 404)):
            assert raises(AccessDenied, upd, c).status == want
        upd(e)
        upd(o)
        for c, want in ((e, 403), (v, 403), (s, 404)):
            assert raises(AccessDenied, shr, c).status == want
            assert raises(AccessDenied, D.delete_document, db, env.cfg, c, doc).status == want
            assert raises(AccessDenied, D.revoke_share, db, env.cfg, env.srv, c, doc, env.uid("viewer")).status == want
        shr(o)
        assert len(env.audit("ACCESS_DENIED", limit=50)) >= 9  # every denial is audited


@test("docs: update bumps the version, re-signs as the editor and removes the old ciphertext")
def t_update():
    with Env() as env:
        env.user("alice"); env.user("erin")
        a, db = env.ctx("alice"); e, _ = env.ctx("erin")
        doc = D.create_document(db, env.cfg, env.srv, a, "r.txt", b"one", "Report")
        D.share_document(db, env.cfg, env.srv, a, doc, "erin", "editor")
        first = set(p.name for p in env.blob_files())
        assert D.update_document(db, env.cfg, env.srv, e, doc, "r.txt", b"two") == 2
        assert D.read_document(db, env.cfg, env.srv, a, doc).data == b"two"
        d = D.get_document_detail(db, env.cfg, env.srv, a, doc)
        assert d["signer"] == "erin" and d["version"] == 2 and d["title"] == "Report" and d["verified"]
        assert len(env.blob_files()) == 1 and not (first & set(p.name for p in env.blob_files()))


@test("docs: delete removes the ciphertext file and every wrapped key (crypto-shredding)")
def t_delete():
    with Env() as env:
        env.user("alice"); env.user("bob")
        a, db = env.ctx("alice")
        doc = D.create_document(db, env.cfg, env.srv, a, "d.txt", b"bye")
        D.share_document(db, env.cfg, env.srv, a, doc, "bob", "viewer")
        D.delete_document(db, env.cfg, a, doc)
        assert env.blob_files() == []
        assert db.execute("SELECT COUNT(*) FROM doc_access WHERE doc_id=?", (doc,)).fetchone()[0] == 0
        row = db.execute("SELECT * FROM documents WHERE id=?", (doc,)).fetchone()
        assert row["deleted_at"] and row["meta_ct"] is None and row["blob_name"] is None
        assert raises(AccessDenied, D.read_document, db, env.cfg, env.srv, a, doc).status == 404


@test("docs: expired grants are denied, flagged for re-keying, and the owner's next view re-keys")
def t_expiry():
    with Env() as env:
        env.user("alice"); env.user("bob")
        a, db = env.ctx("alice"); b, _ = env.ctx("bob")
        doc = D.create_document(db, env.cfg, env.srv, a, "e.txt", b"temp")
        D.share_document(db, env.cfg, env.srv, a, doc, "bob", "viewer", expires_in=1)
        assert D.read_document(db, env.cfg, env.srv, b, doc).data == b"temp"
        time.sleep(1.2)
        assert raises(AccessDenied, D.read_document, db, env.cfg, env.srv, b, doc).status == 404
        assert D.cleanup_expired_grants(db) == 1
        assert db.execute("SELECT rekey_pending, key_epoch FROM documents").fetchone()[:] == (1, 1)
        detail = D.get_document_detail(db, env.cfg, env.srv, a, doc)
        assert detail["rekeyed_now"] and detail["key_epoch"] == 2
        assert db.execute("SELECT rekey_pending FROM documents").fetchone()[0] == 0


@test("docs: a damaged document can never keep a revoked user's access alive (fail-safe revoke)")
def t_failsafe_revoke():
    with Env() as env:
        env.user("alice"); env.user("bob")
        a, db = env.ctx("alice"); b, _ = env.ctx("bob")
        doc = D.create_document(db, env.cfg, env.srv, a, "f.txt", b"x" * 100)
        D.share_document(db, env.cfg, env.srv, a, doc, "bob", "viewer")
        blob = env.blob_files()[0]
        blob.write_bytes(blob.read_bytes()[:-1] + b"\x00")  # corrupt storage
        D.revoke_share(db, env.cfg, env.srv, a, doc, env.uid("bob"))
        assert raises(AccessDenied, D.read_document, db, env.cfg, env.srv, b, doc).status == 404
        assert db.execute("SELECT rekey_pending FROM documents").fetchone()[0] == 1


@test("docs: key rotation keeps every document readable, retires old keys, flags shared-in documents")
def t_rotation():
    with Env() as env:
        env.user("alice"); env.user("bob")
        a, db = env.ctx("alice"); b, _ = env.ctx("bob")
        mine = D.create_document(db, env.cfg, env.srv, a, "mine.txt", b"alice doc")
        theirs = D.create_document(db, env.cfg, env.srv, b, "theirs.txt", b"bob doc")
        D.share_document(db, env.cfg, env.srv, a, mine, "bob", "viewer")
        D.share_document(db, env.cfg, env.srv, b, theirs, "alice", "editor")
        old_fp = crypto.fingerprint(a.user["enc_pub"], a.user["sig_pub"])
        new_recovery = D.rotate_user_keys(db, env.cfg, env.srv, a, PASSWORD)
        assert new_recovery and crypto.fingerprint(a.user["enc_pub"], a.user["sig_pub"]) != old_fp
        a2 = auth.unlock_context(db, env.cfg, "alice", PASSWORD)
        assert D.read_document(db, env.cfg, env.srv, a2, mine).data == b"alice doc"
        assert D.read_document(db, env.cfg, env.srv, a2, theirs).data == b"bob doc"
        assert D.read_document(db, env.cfg, env.srv, b, mine).data == b"alice doc"  # grantee unaffected
        assert db.execute("SELECT key_epoch FROM documents WHERE id=?", (mine,)).fetchone()[0] == 2  # owned doc re-keyed
        assert db.execute("SELECT rekey_pending FROM documents WHERE id=?", (theirs,)).fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM retired_keys").fetchone()[0] == 1
        # signatures made with the retired key still verify
        assert D.get_document_detail(db, env.cfg, env.srv, b, theirs)["verified"]
        assert D.get_document_detail(db, env.cfg, env.srv, a2, mine)["verified"]


@test("audit: logs contain no passwords, recovery keys, file names or document content")
def t_audit_clean():
    with Env() as env:
        _, recovery = env.user("alice")
        a, db = env.ctx("alice")
        auth.login(db, env.cfg, "alice", PASSWORD, "1.1.1.1")
        doc = D.create_document(db, env.cfg, env.srv, a, "payroll-secret.txt", b"TOP-SECRET-MARKER-9981", "Payroll 2026")
        D.read_document(db, env.cfg, env.srv, a, doc)
        raises(AuthError, auth.login, db, env.cfg, "alice", "Wrong-Password-Wrong", "1.1.1.1")
        dump = " ".join(" ".join(str(v) for v in row) for row in db.execute("SELECT * FROM audit_log"))
        for forbidden in (PASSWORD, "Wrong-Password-Wrong", recovery, "payroll-secret", "Payroll 2026", "TOP-SECRET-MARKER"):
            assert forbidden not in dump, forbidden
        assert audit.scrub({"password": "x", "recovery_key": "y", "ok": 1, "dek": "z"}) == {"ok": 1}
        assert audit.verify_chain(db)["ok"]


@test("admin: account management works, is audited, and cannot be aimed at yourself")
def t_admin():
    with Env() as env:
        env.user("root", role="admin"); env.user("alice")
        r, db = env.ctx("root")
        alice_id = env.uid("alice")
        token, _ = auth.login(db, env.cfg, "alice", PASSWORD, "1.1.1.1")
        admin.set_user_status(db, r, alice_id, "disabled")
        assert auth.load_session(db, env.cfg, token) is None  # sessions die immediately
        raises(AuthError, auth.login, db, env.cfg, "alice", PASSWORD, "1.1.1.1")
        admin.set_user_status(db, r, alice_id, "active")
        assert auth.login(db, env.cfg, "alice", PASSWORD, "1.1.1.1")[0]
        raises(ValidationError, admin.set_user_status, db, r, r.user_id, "disabled")
        raises(ValidationError, admin.set_user_role, db, r, r.user_id, "user")
        alice_ctx, _ = env.ctx("alice")
        assert raises(AccessDenied, admin.list_users, db, alice_ctx).status == 403
        assert len(env.audit("ADMIN_USER_STATUS")) == 2 and env.audit("ACCESS_DENIED")


@test("audit: triage rules flag brute force and access probing")
def t_alerts():
    with Env() as env:
        for n in ("alice", "bob"):
            env.user(n)
        db = env.db()
        for i in range(6):
            raises(AuthError, auth.login, db, env.cfg, f"victim{i % 3}", "guess-guess-guess", "6.6.6.6")
        a, _ = env.ctx("alice"); b, _ = env.ctx("bob")
        doc = D.create_document(db, env.cfg, env.srv, a, "x.txt", b"x")
        for _ in range(3):
            raises(AccessDenied, D.read_document, db, env.cfg, env.srv, b, doc)
        rules = {f["rule"].split()[0]: f["severity"] for f in audit.suspicious_activity(db)}
        assert rules.get("R1") == "high" and rules.get("R3") == "high", rules


@test("docs: an ACL row planted by a database-write attacker authorises but yields no key (T2)")
def t_planted_acl():
    import os
    import sqlite3
    with Env() as env:
        env.user("alice"); env.user("mallory")
        a, db = env.ctx("alice"); m, _ = env.ctx("mallory")
        doc = D.create_document(db, env.cfg, env.srv, a, "s.txt", b"alice only " * 20)
        mid = env.uid("mallory")
        raw = sqlite3.connect(str(env.cfg.db_path))
        raw.execute("INSERT INTO doc_access (doc_id, user_id, role, granted_by, granted_at, wrap_epoch, wrapped_dek) VALUES (?,?,?,?,?,?,?)",
                    (doc, mid, "owner", mid, time.time(), 1, os.urandom(92))); raw.commit()
        err = raises(IntegrityViolation, D.read_document, db, env.cfg, env.srv, m, doc)  # authorised, but no usable key
        assert err.reason == "wrapped_key_invalid"
        own_dek = crypto.new_dek()  # attacker wraps a DEK of their own choosing to their own public key
        raw.execute("UPDATE doc_access SET wrapped_dek=? WHERE doc_id=? AND user_id=?", (crypto.wrap_dek(own_dek, m.user["enc_pub"], doc, mid, 1), doc, mid)); raw.commit()
        err = raises(IntegrityViolation, D.read_document, db, env.cfg, env.srv, m, doc)
        assert err.reason == "authentication_tag_invalid"  # the key opens nothing: the blob is encrypted under alice's DEK
        assert D.read_document(db, env.cfg, env.srv, a, doc).data.startswith(b"alice only")
        assert len(env.audit("INTEGRITY_FAILURE", limit=20)) == 2


@test("audit: control characters in attacker-controlled fields cannot forge log lines or break the chain")
def t_log_injection():
    with Env() as env:
        env.user("alice")
        db = env.db()
        evil = "alice\nLOGIN_SUCCESS root\x00 forged\r\n#999"
        raises(AuthError, auth.login, db, env.cfg, evil, "whatever-whatever", "1.2.3.4\nspoof")
        w = env.web()
        w.login("alice"); w.get("/docs/" + "a" * 31 + "%00x\r\ny")
        rows = db.execute("SELECT actor_name, target, doc_id, ip, details FROM audit_log").fetchall()
        for row in rows:
            for value in row:
                assert value is None or all(ch.isprintable() for ch in str(value)), repr(value)
        assert audit.verify_chain(db)["ok"]
