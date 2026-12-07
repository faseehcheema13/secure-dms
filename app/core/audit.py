"""Tamper-evident audit trail.

Protection layers (see docs/05 and docs/08, scenario 7):
  1. SQLite triggers make audit_log append-only for every application connection.
  2. Each entry is chained: entry_hash = HMAC(audit_key, prev_hash || entry fields).
     Editing, deleting or inserting a row breaks the chain; without the HMAC key an
     attacker cannot repair it.
  3. The newest (seq, hash) is mirrored to an HMAC-protected anchor file in a
     separate directory, which exposes truncation of the tail of the log.
Known limit: someone holding BOTH the DB and audit key (and the anchor) can rewrite
history; ship logs to a remote append-only sink to close that gap.
"""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .crypto import constant_time_equal, hmac_sha256
from .db import DB, tx

GENESIS = b"\x00" * 32
_anchor_lock = threading.Lock()

EVENTS = [
    "REGISTER", "LOGIN_SUCCESS", "LOGIN_FAIL", "LOGIN_THROTTLED", "ACCOUNT_LOCKED", "LOGOUT",
    "SESSION_EXPIRED", "PASSWORD_CHANGE", "RECOVERY_RESET", "RECOVERY_FAIL", "KEY_ROTATE",
    "DOC_UPLOAD", "DOC_VIEW", "DOC_DOWNLOAD", "DOC_UPDATE", "DOC_DELETE", "DOC_SHARE",
    "DOC_REVOKE", "DOC_REKEY", "GRANT_EXPIRED", "ACCESS_DENIED", "INTEGRITY_FAILURE",
    "CSRF_FAILURE", "ADMIN_USER_STATUS", "ADMIN_USER_ROLE", "ADMIN_USER_UNLOCK",
    "ADMIN_SESSIONS_REVOKE", "ADMIN_DOC_PURGE", "ADMIN_STORAGE_SCAN", "ADMIN_AUDIT_VERIFY",
    "SESSIONS_REVOKED",
]

# Keys that must never be written to the log, whatever the caller passes.
_FORBIDDEN = ("password", "passwd", "secret", "token", "private", "recovery", "plaintext",
              "content", "cookie", "dek", "wrapped", "filename", "title")


def scrub(details: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Drop secret-looking keys and clamp values: logs never hold passwords, keys or content."""
    clean: Dict[str, Any] = {}
    for key, value in (details or {}).items():
        if any(bad in str(key).lower() for bad in _FORBIDDEN):
            continue
        if isinstance(value, (int, float, bool)) or value is None:
            clean[str(key)] = value
        else:
            clean[str(key)] = "".join(ch for ch in str(value)[:200] if ch.isprintable())
    return clean


def _clean(value, limit: int = 64):
    """Attacker-controlled strings (user names, ids, addresses) lose control characters:
    no log-line forging with CR/LF and no NUL truncation that could desynchronise the hash chain."""
    if value is None:
        return None
    return "".join(ch for ch in str(value)[:limit] if ch.isprintable())


def _payload(seq, ts_ms, actor_id, actor_name, event, outcome, doc_id, target, ip, details_json) -> bytes:
    return json.dumps(
        [seq, ts_ms, actor_id, actor_name, event, outcome, doc_id, target, ip, details_json],
        separators=(",", ":"), ensure_ascii=True,
    ).encode()


def append(db: DB, event: str, outcome: str, *, actor_id=None, actor_name=None, doc_id=None,
           target=None, ip=None, details=None) -> int:
    """Append one chained entry. Joins the caller's transaction if one is open."""
    details_json = json.dumps(scrub(details), sort_keys=True, separators=(",", ":"))
    with tx(db):
        last = db.execute("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        seq = (last["seq"] + 1) if last else 1
        prev = bytes(last["entry_hash"]) if last else GENESIS
        ts_ms = int(time.time() * 1000)
        actor_name, doc_id, target, ip = _clean(actor_name), _clean(doc_id), _clean(target), _clean(ip, 45)
        event, outcome = _clean(event, 40), _clean(outcome, 20)
        payload = _payload(seq, ts_ms, actor_id, actor_name, event, outcome, doc_id, target, ip, details_json)
        entry_hash = hmac_sha256(db.audit_key, prev + payload)
        db.execute(
            "INSERT INTO audit_log (seq, ts_ms, actor_id, actor_name, event, outcome, doc_id, target, ip,"
            " details, prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (seq, ts_ms, actor_id, actor_name, event, outcome, doc_id, target, ip, details_json, prev, entry_hash),
        )
        db.after_commit.append(lambda: _write_anchor(db.anchor_path, db.audit_key, seq, entry_hash))
    return seq


# ------------------------------------------------------------------- anchor
def _anchor_mac(key: bytes, seq: int, head: bytes) -> str:
    return hmac_sha256(key, b"anchor|" + str(seq).encode() + b"|" + head).hex()


def _write_anchor(path: Optional[Path], key: Optional[bytes], seq: int, head: bytes) -> None:
    if path is None or key is None:
        return
    with _anchor_lock:
        current = _read_anchor_raw(path)
        if current and int(current.get("seq", 0)) >= seq:
            return
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"seq": seq, "head": head.hex(), "mac": _anchor_mac(key, seq, head)}))
        tmp.replace(path)


def _read_anchor_raw(path: Path) -> Optional[dict]:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


# ------------------------------------------------------------------ verify
def verify_chain(db: DB) -> Dict[str, Any]:
    """Recompute the whole chain; compare with the anchor. Returns a report dict."""
    problems: List[str] = []
    prev_expected = GENESIS
    expected_seq = 1
    count = 0
    last_seq = 0
    hashes: Dict[int, bytes] = {}
    for row in db.execute("SELECT * FROM audit_log ORDER BY seq"):
        count += 1
        seq = row["seq"]
        if seq != expected_seq:
            problems.append(f"sequence gap before #{seq} (expected #{expected_seq}): entries were removed or inserted")
        if not constant_time_equal(bytes(row["prev_hash"]), prev_expected):
            problems.append(f"#{seq}: link to the previous entry is broken")
        payload = _payload(seq, row["ts_ms"], row["actor_id"], row["actor_name"], row["event"],
                           row["outcome"], row["doc_id"], row["target"], row["ip"], row["details"])
        calc = hmac_sha256(db.audit_key, bytes(row["prev_hash"]) + payload)
        if not constant_time_equal(calc, bytes(row["entry_hash"])):
            problems.append(f"#{seq}: entry content does not match its HMAC (row was modified)")
        prev_expected = bytes(row["entry_hash"])
        hashes[seq] = prev_expected
        expected_seq = seq + 1
        last_seq = seq

    anchor_note = "no anchor file"
    anchor = _read_anchor_raw(db.anchor_path) if db.anchor_path else None
    if anchor is None:
        if count:
            problems.append("anchor file missing: tail truncation cannot be ruled out")
    else:
        try:
            a_seq, a_head = int(anchor["seq"]), bytes.fromhex(anchor["head"])
            good_mac = constant_time_equal(bytes.fromhex(anchor["mac"]), bytes.fromhex(_anchor_mac(db.audit_key, a_seq, a_head)))
        except (KeyError, ValueError):
            a_seq, a_head, good_mac = 0, b"", False
        if not good_mac:
            problems.append("anchor file failed its HMAC check (tampered)")
            anchor_note = "anchor invalid"
        elif a_seq > last_seq:
            problems.append(f"log truncated: anchor records entry #{a_seq} but the newest row is #{last_seq}")
            anchor_note = f"anchor at #{a_seq}"
        elif hashes.get(a_seq) is not None and not constant_time_equal(hashes[a_seq], a_head):
            problems.append(f"entry #{a_seq} differs from the checkpoint (history was rewritten)")
            anchor_note = f"anchor at #{a_seq}"
        else:
            anchor_note = f"anchor at #{a_seq} matches"
    return {
        "ok": not problems,
        "entries": count,
        "head_seq": last_seq,
        "head": prev_expected.hex() if count else "",
        "anchor": anchor_note,
        "problems": problems,
    }


# -------------------------------------------------------------------- query
def query(db: DB, *, event: str = "", actor: str = "", outcome: str = "", doc_id: str = "",
          limit: int = 100, offset: int = 0) -> List[dict]:
    sql, args = "SELECT * FROM audit_log WHERE 1=1", []
    if event:
        sql += " AND event = ?"; args.append(event)
    if actor:
        sql += " AND actor_name = ?"; args.append(actor.lower())
    if outcome:
        sql += " AND outcome = ?"; args.append(outcome)
    if doc_id:
        sql += " AND doc_id = ?"; args.append(doc_id)
    sql += " ORDER BY seq DESC LIMIT ? OFFSET ?"
    args += [max(1, min(limit, 500)), max(0, offset)]
    return [dict(r) for r in db.execute(sql, args)]


def count_recent(db: DB, event: str, ip: Optional[str], since_ms: int) -> int:
    row = db.execute("SELECT COUNT(*) AS n FROM audit_log WHERE event=? AND ip IS ? AND ts_ms>=?",
                     (event, ip, since_ms)).fetchone()
    return int(row["n"])


# ------------------------------------------------- suspicious-activity rules
def suspicious_activity(db: DB, window_s: int = 24 * 3600) -> List[dict]:
    """Rule-based triage that helps an investigator separate noise from attacks."""
    since = int((time.time() - window_s) * 1000)
    out: List[dict] = []

    def add(rule, severity, subject, count, why, benign):
        out.append({"rule": rule, "severity": severity, "subject": subject, "count": count,
                    "why": why, "benign": benign})

    rows = lambda sql, *a: db.execute(sql, a).fetchall()  # noqa: E731
    for r in rows("SELECT ip, COUNT(*) n, COUNT(DISTINCT target) users FROM audit_log WHERE event='LOGIN_FAIL' "
                  "AND ts_ms>=? GROUP BY ip HAVING n>=5", since):
        sev = "high" if r["users"] >= 3 else "medium"
        add("R1 repeated login failures", sev, f"ip {r['ip']}", r["n"],
            f"{r['n']} failed logins against {r['users']} account(s)",
            "one user mistyping a password; check whether the account later logged in successfully")
    for r in rows("SELECT target, COUNT(*) n FROM audit_log WHERE event='ACCOUNT_LOCKED' AND ts_ms>=? GROUP BY target", since):
        add("R2 account lockout", "medium", f"user {r['target']}", r["n"], "lockout threshold reached",
            "forgotten password; becomes suspicious if repeated or paired with R1")
    for r in rows("SELECT actor_name, COUNT(*) n FROM audit_log WHERE event='ACCESS_DENIED' AND ts_ms>=? "
                  "GROUP BY actor_name HAVING n>=3", since):
        add("R3 access probing", "high", f"user {r['actor_name']}", r["n"],
            "repeated authorization failures (guessing document identifiers or abusing roles)",
            "a stale bookmark after a revoked share produces one or two denials, not many")
    for r in rows("SELECT doc_id, actor_name, ts_ms FROM audit_log WHERE event='INTEGRITY_FAILURE' AND ts_ms>=?", since):
        add("R4 integrity failure", "high", f"doc {r['doc_id']}", 1,
            "stored document failed authentication; tampering or corruption of storage",
            "disk corruption is possible but rare; treat as tampering until storage is verified")
    for r in rows("SELECT actor_name, COUNT(*) n FROM audit_log WHERE event='DOC_DOWNLOAD' AND ts_ms>=? "
                  "GROUP BY actor_name HAVING n>=10", since):
        add("R5 bulk download", "medium", f"user {r['actor_name']}", r["n"],
            "unusually many downloads (possible data exfiltration)", "a legitimate backup or export task")
    for r in rows("SELECT COUNT(*) n FROM audit_log WHERE event='CSRF_FAILURE' AND ts_ms>=?", since):
        if r["n"]:
            add("R6 CSRF failures", "medium", "web requests", r["n"],
                "state-changing requests without a valid token", "an expired page left open in a tab")
    for r in rows("SELECT actor_name, ip FROM audit_log WHERE event='LOGIN_SUCCESS' AND ts_ms>=? GROUP BY actor_name, ip", since):
        seen_before = db.execute("SELECT 1 FROM audit_log WHERE event='LOGIN_SUCCESS' AND actor_name=? AND ts_ms<? LIMIT 1",
                                 (r["actor_name"], since)).fetchone()
        known_ip = db.execute("SELECT 1 FROM audit_log WHERE event='LOGIN_SUCCESS' AND actor_name=? AND ip IS ? AND ts_ms<? LIMIT 1",
                              (r["actor_name"], r["ip"], since)).fetchone()
        if seen_before and not known_ip:
            add("R7 login from new address", "low", f"user {r['actor_name']}", 1, f"first login from {r['ip']}",
                "travel, new network or VPN")
    for r in rows("SELECT event, actor_name, COUNT(*) n FROM audit_log WHERE event LIKE 'ADMIN_%' AND ts_ms>=? "
                  "GROUP BY event, actor_name", since):
        add("R8 privileged action", "low", f"{r['actor_name']}: {r['event']}", r["n"],
            "administrative operation (always reviewable)", "normal administration")
    order = {"high": 0, "medium": 1, "low": 2}
    out.sort(key=lambda f: order[f["severity"]])
    return out
