"""Security core: crypto, storage, access control, audit. No Flask imports here."""
from __future__ import annotations


class DMSError(Exception):
    """Base class for errors that are safe to show to the user."""

    status = 400

    def __init__(self, message: str = "", status: int | None = None):
        super().__init__(message)
        if status is not None:
            self.status = status


class ValidationError(DMSError):
    status = 400


class AuthError(DMSError):
    status = 401


class Conflict(DMSError):
    status = 409


class IntegrityViolation(DMSError):
    """Stored data failed an authenticity / integrity check (tampering or corruption)."""

    status = 409

    def __init__(self, doc_id, reason: str):
        super().__init__(f"integrity check failed ({reason})")
        self.doc_id = doc_id
        self.reason = reason


class AccessDenied(DMSError):
    """Authorization failed. `status` is 404 when we must not reveal that the object exists."""

    def __init__(self, status: int, reason: str, permission: str = "", doc_id=None):
        super().__init__(reason, status)
        self.reason = reason
        self.permission = permission
        self.doc_id = doc_id
