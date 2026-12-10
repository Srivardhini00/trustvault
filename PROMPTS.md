# AI Prompt & Decision Log (`PROMPTS.md`)

This log documents key prompts, what the AI generated or suggested, concrete flaws or security gaps caught during review, and how they were fixed.

---

### Entry 1 — 2026-12-10: File Storage Architecture & Render Ephemeral Disk Trap
- **Commit**: [`b3fc22b`](../../commit/b3fc22b)
- **What I asked for**: Set up document file upload with `multer` and save uploaded files safely on disk so they aren't directly reachable via static URLs.
- **What the AI produced**: Initial guidance suggested saving uploads into an unserved `uploads/` folder on disk using `multer.diskStorage()` and storing only the file path in the database.
- **What was wrong with it**: Free cloud hosts like Render spin down idle containers and wipe ephemeral container disks on every restart or redeploy. An uploaded document would return `ENOENT` after the service sleeps, breaking functionality and persistence guarantees during evaluation. Disk paths also introduce path-traversal risks if filenames aren't strictly isolated.
- **What I did instead**: Switched to `multer.memoryStorage()` (capped at 10 MB) and stored file bytes directly in a dedicated `document_blobs` PostgreSQL `BYTEA` / SQLite `BLOB` table inside the same transaction as metadata and the `upload` audit entry (`src/services/documentService.js`), eliminating both ephemeral-disk loss and filesystem path traversal.

---

### Entry 2 — 2026-12-10: Hash-Chained Audit Trail vs. PostgreSQL `TIMESTAMPTZ` & `IDENTITY` Gaps
- **Commit**: [`87c5cc5`](../../commit/87c5cc5)
- **What I asked for**: Build a tamper-evident append-only audit log that works identically on local SQLite and production PostgreSQL.
- **What the AI produced**: Used `TIMESTAMPTZ` for `audit_logs.created_at` and enforced strict `seq === prevSeq + 1` continuity in `verifyAuditChain`, with concurrent `INSERT`s reading `MAX(seq)` without table locking.
- **What was wrong with it**:
  1. PostgreSQL returns `TIMESTAMPTZ` formatted differently from JS `toISOString()`, which causes `computeAuditRowHash` to produce a different hash on readback than on insert.
  2. Two concurrent requests could read the same `lastRow.row_hash` and fork the hash chain.
  3. In PostgreSQL, an aborted transaction consumes an `IDENTITY` sequence value, leaving a `seq` gap (`1 -> 3`) that would trigger a false-positive tamper alert under `seq === prevSeq + 1`.
- **What I did instead**: Stored canonical ISO-8601 UTC strings (`new Date().toISOString()`) in `created_at TEXT`, added `LOCK TABLE audit_logs IN EXCLUSIVE MODE` for PostgreSQL transactions (`BEGIN IMMEDIATE` on SQLite) in `src/services/auditService.js`, and updated `verifyAuditChain` to enforce strictly monotonic `seq` + `prev_hash === expectedPrevHash` + `row_hash === expectedHash`.

---

### Entry 3 — 2026-12-10: Preserving Audit Logs When Owners Delete Documents (G5)
- **Commit**: [`b3fc22b`](../../commit/b3fc22b)
- **What I asked for**: Add `DELETE /api/documents/:id` so owners can delete documents while keeping the audit trail intact.
- **What the AI produced**: Initial relational schema used `document_id TEXT REFERENCES documents(id) ON DELETE CASCADE` on `audit_logs`, and `DELETE /api/documents/:id` executed `DELETE FROM documents WHERE id = $1`.
- **What was wrong with it**: Hard-deleting the document with `ON DELETE CASCADE` would either fail against the `trg_audit_logs_no_delete` immutability trigger or silently wipe the entire audit history for that document — violating G5 ("entries cannot be altered or removed through the app. No gaps, no edits.").
- **What I did instead**: Removed the foreign key cascade from `audit_logs.document_id`, snapshotted `document_title` and `document_owner_id` onto each `audit_logs` row (`migrations/pg/001_init.sql`), and implemented `deleteDocument` (`src/services/documentService.js`) to purge `document_shares` and `document_blobs`, set `documents.deleted_at`, and append a `delete` audit entry.

---

### Entry 4 — 2026-12-10: Stored XSS & Binary Download Bypass via `/view` Endpoint (G3)
- **Commit**: [`b3fc22b`](../../commit/b3fc22b)
- **What I asked for**: Implement separate `view` and `download` endpoints enforcing G3 so a `view`-only colleague cannot download a document.
- **What the AI produced**: Served `GET /api/documents/:id/view` with whatever `mimetype` the uploader supplied (`req.file.mimetype`) and `Content-Disposition: inline` for every file type.
- **What was wrong with it**:
  1. An attacker could upload a malicious `.html` or `.svg` file, share it with a victim, and execute JavaScript on the TrustVault origin (Stored XSS stealing authenticated session access to the victim's own documents).
  2. Serving `.zip` or `.docx` with `Content-Disposition: inline` causes browsers to trigger a file save dialog anyway, bypassing `view`-only restrictions.
- **What I did instead**: Added `resolveSafeMimeType` (downgrading `.html`, `.htm`, `.svg`, `.js` to `text/plain`), enforced `X-Content-Type-Options: nosniff` + `Content-Security-Policy: default-src 'none'; sandbox` on `/view`, and gated `/view` with `isPreviewableMime` so non-previewable binary files return `415` instead of leaking as downloads (`src/routes/documents.js`).

---

### Entry 5 — 2026-12-10: Same-Origin Deployment vs. Split Frontend/Backend Cookies + `multer` v2 Upgrade
- **Commit**: [`d9314ad`](../../commit/d9314ad) (and [`f125837`](../../commit/f125837) for dependency upgrade)
- **What I asked for**: Set up session cookies and deployment configuration so the live app works reliably in private/incognito browsers.
- **What the AI produced**: Suggested deploying a static frontend on Vercel talking cross-origin to an Express backend on Render with `SameSite=None` cookies, and originally pinned `multer@^1.4.5-lts.2`.
- **What was wrong with it**:
  1. Private/incognito browser windows increasingly block third-party `SameSite=None` cookies across different domains (`*.vercel.app` -> `*.onrender.com`), breaking authentication for evaluators testing in private windows.
  2. `npm install` flagged `multer@1.4.5-lts.2` as deprecated with known CVEs.
- **What I did instead**: Served the frontend statically from the same Express origin (`src/app.js`) with `trust proxy` enabled and `SameSite=Lax; HttpOnly` cookies so private windows always work cleanly, and upgraded `multer` to `^2.0.0` (`package.json`).
