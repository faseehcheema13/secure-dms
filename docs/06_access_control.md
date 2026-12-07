# Access-Control Design (Part 5, item 5)

## Models used and why
| Model | Where | Why |
|---|---|---|
| **RBAC** (system role) | `users.role`: `admin`, `user` | a small fixed set of operational duties (account and storage administration) |
| **DAC** (per-document ACL) | `doc_access.role`: `owner`, `editor`, `viewer` | document owners decide who may do what with *their* data |
| **ABAC-lite** (attribute rule) | `doc_access.expires_at`, `users.status` | time-limited grants and disabled accounts are attributes of the request |
| **Cryptographic enforcement** | wrapped DEK per grant | even if an ACL check were bypassed, no wrapped key means no plaintext |
Principle of least privilege applies throughout: **administrators have no document permission and no document key.**

## Permission matrix (document level)
| Operation | Owner | Editor | Viewer | Signed-in non-member | Administrator |
|---|---|---|---|---|---|
| See in list, open detail, verify integrity | yes | yes | yes | 404 | 404 |
| Download | yes | yes | yes | 404 | 404 |
| Upload a new version | yes | yes | 403 | 404 | 404 |
| Share, change role, revoke, re-key | yes | 403 | 403 | 404 | 404 |
| Delete | yes | 403 | 403 | 404 | 404 |
| See the document's activity trail | yes | no | no | 404 | 404 |
| Upload a **new** document | any signed-in user | | | | |

Status codes: **404** when the caller has no live grant (revoked, expired, never granted, malformed or unknown id - all indistinguishable, so ids cannot be enumerated); **403** when a grant exists but the role lacks the permission. Verified by the `access: role matrix` test and scenarios 1, 2 and 5.

## System permissions (account level)
| Permission | Admin | User | Used by |
|---|---|---|---|
| `user.list`, `user.manage` | yes | no | list users; disable/enable, unlock, end sessions, change role (cannot target yourself) |
| `audit.read`, `audit.verify` | yes | no | audit log, suspicious-activity rules, chain verification |
| `storage.scan` | yes | no | hash/MAC scan of all blobs (no key needed) |
| `doc.list_metadata` | yes | no | ids, owners, sizes, grants, state - never titles |
| `doc.purge` | yes | no | destroy a document's keys and ciphertext (audited) |

## How the check works on every operation (complete mediation)
1. A request carries only a session cookie; the **server** maps it to a user and role (a `role` form field is ignored - tested).
2. The route calls a service function with that context. Routes contain no policy.
3. Inside the service, **in the same transaction that performs the operation**, `access.authorize_doc` runs:
   account active -> id has the 32-hex pattern -> document exists and is not deleted -> a `doc_access` row exists for this user -> the row has not expired -> the role's permission set contains the requested permission.
4. Any failure raises `AccessDenied(status, reason)`, the transaction rolls back, the denial is written to the audit log (actor, document id, reason, address) and the user sees 404 or 403.
5. Only then is key material touched: the wrapped DEK is unwrapped with the *user's own* private key from their session.
The data-access code lives only in `documents.py`. Every function that acts on **one** document calls `authorize_doc`; listings and key rotation only ever query the caller's *own* `doc_access` rows; administrator functions call `check_system` instead and hold no key, so they cannot decrypt anything even if called.

## Authentication and session controls (inputs to authorisation)
- Passwords: Argon2id, 12-128 characters, blocklist, not containing the username; lockout (5 failures, 5 minutes); per-address throttle (20 failures / 10 min, then 429); generic error text and equalised timing for unknown users.
- Session: random 256-bit token in a cookie (`HttpOnly`, `SameSite=Strict`, `Secure` under TLS), server-side record, new token at every login, idle timeout 15 min, absolute 8 h, killed on logout, password change (other sessions), key rotation, account disable.
- CSRF: HMAC token bound to the session (or an anonymous id for login/register) required on every state-changing request.
- An administrator cannot disable or demote their own account (prevents lock-out of the last admin); every administrative change is audited.
- Registration always creates role `user`; administrators are created by the operator (`./run.sh admin NAME`, the first-start bootstrap, or promoted by another admin).

## Revocation semantics
Owner revokes -> grant row deleted (authorisation fails at once) -> wrapped key deleted -> **document key rotated** and re-wrapped for the remaining people -> audited. Expiry: past `expires_at` the row is ignored immediately; housekeeping deletes it and flags the document so the owner's next visit rotates the key. Details and limits: `01_research_and_design.md` section 4.3.

## Not implemented (honest list)
Groups/teams, delegated administration, fine-grained per-action ABAC (location, device), multi-factor authentication, dual control for admin promotion and purge, per-user rate limits beyond sign-in.
