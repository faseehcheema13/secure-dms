"""Every cryptographic operation in the system lives in this one module.

Rules this module follows
-------------------------
* No algorithm is implemented here. All primitives come from the audited
  `cryptography` package (AES-256-GCM, X25519, Ed25519, HKDF-SHA256, HMAC-SHA256)
  or `argon2-cffi` (Argon2id). This file only *composes* them.
* Every AEAD call carries an AAD "context string" that binds the ciphertext to
  its purpose (and document / version / user), so a valid ciphertext cannot be
  replayed somewhere else.
* Failures surface as CryptoError - callers never handle library exceptions.

Key hierarchy (see docs/05_cryptographic_design.md)
    password --Argon2id--> master --HKDF--> KEK (wraps private keys) + verifier (login)
    recovery key --HKDF--> recovery KEK (second wrap of the same private keys)
    user private keys: X25519 (receive document keys) + Ed25519 (sign documents)
    per-document random DEK (AES-256-GCM) wrapped per user with X25519 + HKDF (ECIES style)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import unicodedata
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32


class CryptoError(Exception):
    """Authenticated decryption / signature verification failed or input was malformed."""


# ---------------------------------------------------------------- primitives
def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def constant_time_equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


def hkdf(ikm: bytes, info: bytes, length: int = KEY_LEN, salt: bytes | None = None) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """AES-256-GCM with a fresh random 96-bit nonce. Output: nonce || ciphertext || tag."""
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < NONCE_LEN + TAG_LEN:
        raise CryptoError("ciphertext too short")
    try:
        return AESGCM(key).decrypt(bytes(blob[:NONCE_LEN]), bytes(blob[NONCE_LEN:]), aad)
    except InvalidTag:
        raise CryptoError("authentication failed") from None


def new_dek() -> bytes:
    """Fresh random 256-bit data-encryption key for one document."""
    return AESGCM.generate_key(bit_length=256)


# ------------------------------------------------------------ password -> keys
@dataclass(frozen=True)
class KdfParams:
    time_cost: int
    memory_kib: int
    parallelism: int

    def to_json(self) -> str:
        return json.dumps({"t": self.time_cost, "m": self.memory_kib, "p": self.parallelism})

    @staticmethod
    def from_json(text: str) -> "KdfParams":
        d = json.loads(text)
        return KdfParams(int(d["t"]), int(d["m"]), int(d["p"]))


def derive_credentials(password: str, salt: bytes, params: KdfParams) -> tuple[bytes, bytes]:
    """Argon2id(password, salt) -> HKDF-split into (kek, verifier).

    * verifier is stored in the DB and checked at login.
    * kek never leaves memory; it only unwraps the user's private keys.
    HKDF with distinct `info` labels makes the two outputs independent: learning
    the verifier (DB leak) does not reveal the KEK without guessing the password.
    """
    secret = unicodedata.normalize("NFKC", password).encode("utf-8")
    master = hash_secret_raw(
        secret=secret,
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_kib,
        parallelism=params.parallelism,
        hash_len=32,
        type=Type.ID,
    )
    return hkdf(master, b"dms/kek/v1"), hkdf(master, b"dms/auth/v1")


# ------------------------------------------------------------- user key pairs
def _x_pub(priv: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _ed_pub(priv: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


@dataclass
class UserKeys:
    enc_priv: bytes  # X25519, 32 raw bytes: receives document keys
    sig_priv: bytes  # Ed25519, 32 raw bytes: signs documents

    @property
    def enc_pub(self) -> bytes:
        return _x_pub(self.enc_priv)

    @property
    def sig_pub(self) -> bytes:
        return _ed_pub(self.sig_priv)

    def pack(self) -> bytes:
        return self.enc_priv + self.sig_priv

    @staticmethod
    def unpack(blob: bytes) -> "UserKeys":
        if len(blob) != 64:
            raise CryptoError("bad key bundle")
        return UserKeys(bytes(blob[:32]), bytes(blob[32:]))


def generate_user_keys() -> UserKeys:
    raw = lambda k: k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())  # noqa: E731
    return UserKeys(raw(X25519PrivateKey.generate()), raw(Ed25519PrivateKey.generate()))


def _priv_aad(username: str, purpose: str) -> bytes:
    return f"dms/priv/v1|{purpose}|{username}".encode()


def wrap_private(kek: bytes, username: str, keys: UserKeys, purpose: str = "pw") -> bytes:
    """Encrypt the user's private keys under a KEK. purpose: 'pw' (password) or 'rec' (recovery key)."""
    return aead_encrypt(kek, keys.pack(), _priv_aad(username, purpose))


def unwrap_private(kek: bytes, username: str, blob: bytes, purpose: str = "pw") -> UserKeys:
    return UserKeys.unpack(aead_decrypt(kek, blob, _priv_aad(username, purpose)))


# --------------------------------------------------------------- recovery key
_RECOVERY_RE = re.compile(r"[\s-]+")


def new_recovery_key() -> tuple[bytes, str]:
    raw = os.urandom(32)
    return raw, format_recovery_key(raw)


def format_recovery_key(raw: bytes) -> str:
    text = base64.b32encode(raw).decode().rstrip("=")
    return "-".join(text[i : i + 4] for i in range(0, len(text), 4))


def parse_recovery_key(text: str) -> bytes:
    cleaned = _RECOVERY_RE.sub("", text or "").upper()
    try:
        raw = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
    except Exception:
        raise CryptoError("malformed recovery key") from None
    if len(raw) != 32:
        raise CryptoError("malformed recovery key")
    return raw


def recovery_kek(raw: bytes) -> bytes:
    return hkdf(raw, b"dms/recovery/v1")


# ------------------------------------------------------------------- sessions
def derive_session_keys(token: str) -> tuple[bytes, bytes]:
    """From the cookie token derive (lookup id, key-wrapping key).

    The DB stores only the lookup id and the private keys encrypted under the
    wrapping key. A stolen DB therefore contains neither a usable session
    token nor a usable key - both exist only in the user's cookie.
    """
    raw = token.encode()
    return hkdf(raw, b"dms/session/id/v1"), hkdf(raw, b"dms/session/wrap/v1")


def seal_session_keys(wrap_key: bytes, sid: bytes, keys: UserKeys) -> bytes:
    return aead_encrypt(wrap_key, keys.pack(), b"dms/session/v1|" + sid)


def open_session_keys(wrap_key: bytes, sid: bytes, blob: bytes) -> UserKeys:
    return UserKeys.unpack(aead_decrypt(wrap_key, blob, b"dms/session/v1|" + sid))


# --------------------------------------------------- per-document key wrapping
def _wrap_aad(doc_id: str, user_id: int, epoch: int) -> bytes:
    return f"dms/dek/v1|{doc_id}|{user_id}|{epoch}".encode()


def wrap_dek(dek: bytes, recipient_enc_pub: bytes, doc_id: str, user_id: int, epoch: int) -> bytes:
    """ECIES-style hybrid wrap: ephemeral X25519 -> HKDF -> AES-256-GCM.

    Needs only the recipient's PUBLIC key, so a document can be shared with a
    user who is offline. Output: ephemeral_pub(32) || nonce || ciphertext || tag.
    """
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    try:
        shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient_enc_pub))
    except ValueError:
        raise CryptoError("invalid recipient public key") from None
    key = hkdf(shared, b"dms/dek-wrap/v1", salt=eph_pub + recipient_enc_pub)
    return eph_pub + aead_encrypt(key, dek, _wrap_aad(doc_id, user_id, epoch))


def unwrap_dek(blob: bytes, enc_priv: bytes, doc_id: str, user_id: int, epoch: int) -> bytes:
    if len(blob) < 32 + NONCE_LEN + TAG_LEN:
        raise CryptoError("wrapped key too short")
    eph_pub = bytes(blob[:32])
    try:
        priv = X25519PrivateKey.from_private_bytes(enc_priv)
        my_pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        shared = priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    except ValueError:
        raise CryptoError("invalid key material") from None
    key = hkdf(shared, b"dms/dek-wrap/v1", salt=eph_pub + my_pub)
    return aead_decrypt(key, bytes(blob[32:]), _wrap_aad(doc_id, user_id, epoch))


# ------------------------------------------------------- document content/meta
def _doc_aad(doc_id: str, version: int, purpose: str) -> bytes:
    return f"dms/doc/v1|{purpose}|{doc_id}|{version}".encode()


def encrypt_content(dek: bytes, data: bytes, doc_id: str, version: int) -> bytes:
    return aead_encrypt(dek, data, _doc_aad(doc_id, version, "content"))


def decrypt_content(dek: bytes, blob: bytes, doc_id: str, version: int) -> bytes:
    return aead_decrypt(dek, blob, _doc_aad(doc_id, version, "content"))


def encrypt_meta(dek: bytes, meta: dict, doc_id: str, version: int) -> bytes:
    raw = json.dumps(meta, sort_keys=True, separators=(",", ":")).encode()
    return aead_encrypt(dek, raw, _doc_aad(doc_id, version, "meta"))


def decrypt_meta(dek: bytes, blob: bytes, doc_id: str, version: int) -> dict:
    try:
        return json.loads(aead_decrypt(dek, blob, _doc_aad(doc_id, version, "meta")))
    except ValueError:
        raise CryptoError("metadata is not valid JSON") from None


# ----------------------------------------------------------------- signatures
def _sig_message(doc_id: str, version: int, plain_sha256: bytes) -> bytes:
    return b"dms/sig/v1|" + doc_id.encode() + b"|" + str(version).encode() + b"|" + plain_sha256


def sign_document(sig_priv: bytes, doc_id: str, version: int, plain_sha256: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(sig_priv).sign(_sig_message(doc_id, version, plain_sha256))


def verify_document(sig_pub: bytes, signature: bytes, doc_id: str, version: int, plain_sha256: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(sig_pub).verify(signature, _sig_message(doc_id, version, plain_sha256))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def fingerprint(enc_pub: bytes, sig_pub: bytes) -> str:
    """Human-comparable fingerprint of a user's public keys (for out-of-band verification)."""
    digest = sha256(b"dms/fp/v1|" + enc_pub + sig_pub).hex()[:32]
    return " ".join(digest[i : i + 4] for i in range(0, 32, 4))
