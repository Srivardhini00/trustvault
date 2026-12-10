# TrustVault Threat Model (`THREATS.md`)

This document enumerates the concrete attack paths against TrustVault, the exact server-side and database controls that stop each one, and the automated tests in [`tests/trustvault.test.js`](tests/trustvault.test.js) that prove each control holds.

---

## 1. Direct Object Reference / ID Guessing (G1)
- **Attack**: An authenticated ordinary user (Bob or Charlie) guesses, enumerates, or copies another user's document UUID and calls `GET /api/documents/:id`, `GET /api/documents/:id/view`, or `GET /api/documents/:id/download` directly, bypassing the UI.
- **Mitigation**:
  - Documents use UUIDv4 IDs (`crypto.randomUUID()`), never sequential integers.
  - More importantly, every single document endpoint calls `getDocumentWithAccess(db, documentId, req.user)` in `src/services/documentService.js`, querying live database ownership and `document_shares` for `req.user.id` before returning metadata or bytes.
  - Uploaded file bytes live in the `document_blobs` SQL table rather than a static directory, so there is no unauthenticated file path or directory listing to guess.
- **Proven by test**: `"enforces G1 (private by default), G3 (view vs download), G2 (immediate revoke), and G4 (owners only)"` — verifies Bob and Charlie receive `403` on metadata, `/view`, and `/download` for Alice's private document.

## 2. Share Token Theft / Forwarding (G1)
- **Attack**: Bob receives a share URL (`/share/<token>` or `/api/shares/<token>`) and forwards it to Charlie (or Charlie intercepts the URL in browser history/logs) and attempts to access the document while signed in as Charlie or unauthenticated.
- **Mitigation**:
  - `createShareTokenRouter` in `src/routes/shares.js` requires `requireAuth` (valid server-side cookie session) and executes `resolveAuthorizedShare`.
  - It checks `share.user_id !== req.user.id`; if another user presents Bob's valid `share_token`, the server rejects with `403 Forbidden` and records an `access_denied` audit entry.
- **Proven by test**: `"enforces G1 (private by default)..."` — Charlie calling `/api/shares/:token`, `/view`, and `/download` with Bob's valid token receives `403`.

## 3. Stale Access After Revocation / Cached Responses (G2)
- **Attack**: After the owner revokes Bob's access, Bob replays a previously saved `/api/documents/:id/download` URL, `/api/shares/:token` link, or relies on browser/proxy HTTP caching or cached session claims.
- **Mitigation**:
  - Permissions are **never** stored inside the session cookie or a stateless JWT. Every request re-queries `document_shares` in the database.
  - `revokeShare` in `src/services/shareService.js` executes `DELETE FROM document_shares WHERE id = $1` inside a transaction alongside writing the `revoke` audit entry, invalidating both direct document access and the `share_token` atomically.
  - All document and share responses set `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`, and `Expires: 0`.
- **Proven by test**: `"enforces G1 ... G2 (immediate revoke)..."` — immediately after Alice revokes Bob, all 7 access paths (`/api/documents/:id`, `/view`, `/download`, old & upgraded `/api/shares/:token`, `/view`, `/download`) return `403`.

## 4. Privilege Escalation from `view` to `download` (G3)
- **Attack**: A colleague granted `view` permission bypasses the hidden UI Download button by calling `GET /api/documents/:id/download`, `GET /api/shares/:token/download`, or using `/view` on a non-previewable binary archive to force a file download.
- **Mitigation**:
  - `handleDocumentDownload` in `src/routes/documents.js` strictly enforces `access.canDownload` (`isOwner || share?.permission === 'download'`), returning `403 Forbidden` and logging `access_denied` for `view`-only recipients.
  - `handleDocumentView` only sets `Content-Disposition: inline` for safe previewable types (`application/pdf`, `image/*`, plain text) and returns `415 Unsupported Media Type` for arbitrary binaries (e.g. `.zip`) so `/view` cannot act as a binary download bypass.
- **Proven by test**: `"enforces G1 ... G3 (view vs download)..."` and `"prevents Stored XSS on HTML/SVG uploads and blocks binary inline download bypass"`.

## 5. Non-Owner Sharing, Revoking, or Deleting (G4)
- **Attack**: A shared user (even with `download` permission) or unrelated user calls `POST /api/documents/:id/shares`, `DELETE /api/documents/:id/shares/:userId`, or `DELETE /api/documents/:id` targeting someone else's document ID.
- **Mitigation**:
  - All share management and delete routes enforce `access.canManage` (`doc.ownerId === req.user.id || req.user.role === 'admin'`). Ordinary users who are not the owner receive `403 Forbidden` and trigger an `access_denied` audit record.
- **Proven by test**: `"enforces G1 ... G4 (owners only)..."` — Bob attempting to share or delete Alice's document receives `403`.

## 6. Mass-Assignment Role Escalation on Signup (G4)
- **Attack**: An attacker sends `{"name":"Mallory","email":"m@evil.com","password":"Password123!","role":"admin"}` to `POST /api/auth/signup` to self-promote to `admin` and read everyone's audit logs.
- **Mitigation**:
  - `signupSchema` in `src/routes/auth.js` strips unknown fields, and `signupUser` in `src/services/authService.js` hardcodes `'user'` in the SQL `INSERT`. Admin accounts can only be provisioned out-of-band via `src/scripts/seed-admin.js`.
- **Proven by test**: `"rejects unauthenticated requests and prevents role escalation on signup"`.

## 7. Session Hijacking, Replay After Logout, & Client Identity Spoofing (G1)
- **Attack**: An attacker sends forged headers (`X-User-Id`), guesses session tokens, reads cookies via JS, or replays a captured session cookie after the user logged out.
- **Mitigation**:
  - `createAuthMiddleware` in `src/middleware/auth.js` reads only the `HttpOnly`, `SameSite=Lax` cookie `tv_session`, hashes it with SHA-256, and verifies an active, unrevoked, unexpired row in the `sessions` table.
  - `POST /api/auth/logout` marks `sessions.revoked_at` in the DB immediately.
- **Proven by test**: `"revokes session token server-side on logout"`.

## 8. Audit Trail Tampering, Deletion, or Cascade Wipe (G5)
- **Attack**:
  1. An attacker or compromised client calls `PUT`/`PATCH`/`DELETE /api/audit/:id` to erase traces of unauthorized access.
  2. An owner deletes a document expecting `ON DELETE CASCADE` to wipe its historical audit trail.
  3. Someone with raw DB access edits or deletes a row in `audit_logs`.
- **Mitigation**:
  - `src/routes/audit.js` exposes only `GET` routes and explicitly rejects `POST`, `PUT`, `PATCH`, and `DELETE` with `405 Method Not Allowed`.
  - `audit_logs.document_id` has **no** foreign-key cascade; `deleteDocument` soft-deletes `documents` (`deleted_at`) and deletes `document_blobs`/`document_shares` while preserving all `audit_logs` rows.
  - Both `migrations/pg/001_init.sql` and `migrations/sqlite/001_init.sql` install database triggers (`trg_audit_logs_no_update`, `trg_audit_logs_no_delete`) that abort any `UPDATE` or `DELETE` at the database engine level.
  - Every row is cryptographically linked (`prev_hash` -> `row_hash` SHA-256 / optional HMAC-SHA256) and serialized inside a transaction (`LOCK TABLE audit_logs IN EXCLUSIVE MODE` on PostgreSQL; `BEGIN IMMEDIATE` on SQLite). `GET /api/audit/verify` recomputes and verifies the entire chain.
- **Proven by test**: `"enforces G5: append-only audit API, DB immutability triggers, and hash chain tamper detection"`.

## 9. Stored XSS & Header Injection via Uploaded Files
- **Attack**: An attacker uploads `evil.html` or `payload.svg` containing `<script>fetch('/api/documents...')</script>`, or injects CRLF/quotes into `originalname` to spoof `Content-Disposition`.
- **Mitigation**:
  - `sanitizeFilename` strips directory paths, control characters, quotes, and newlines.
  - `resolveSafeMimeType` downgrades `.html`, `.htm`, `.svg`, and `.js` uploads to `text/plain`.
  - `/view` sets `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`.
- **Proven by test**: `"prevents Stored XSS on HTML/SVG uploads and blocks binary inline download bypass"`.
