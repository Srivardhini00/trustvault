# TrustVault

Zero-trust, server-enforced confidential document sharing with immediate revocation and a tamper-evident, append-only audit trail.

Live Demo: https://trustvault-dloc.onrender.com

## Security Guarantees
- **G1 — Server-side authorization**: Every API route authenticates via server-side DB-backed `HttpOnly` cookie sessions (`scrypt` password hashes) and checks ownership / active `document_shares` on every request. Documents are private by default; uploaded bytes are stored in PostgreSQL `BYTEA` (or SQLite `BLOB`), never in a static web directory.
- **G2 — Immediate revocation**: Revoking a user deletes their `document_shares` row & `share_token` atomically inside a transaction. Every endpoint (`/api/documents/:id`, `/view`, `/download`, `/api/shares/:token`) re-queries the DB live and sends `Cache-Control: no-store`.
- **G3 — Permission levels**: `view` allows inline preview only (`415` on non-previewable binaries; `403` on `/download`). Only `owner` or `download` grantees can download.
- **G4 — Owners only**: Only the document owner (or seeded `admin`) can share, revoke, delete, or read a document's audit log. Signup hardcodes `role = 'user'`.
- **G5 — Tamper-evident append-only audit trail**: `audit_logs` has no `UPDATE`/`DELETE` API routes, blocks mutations at the DB engine level via SQL triggers, preserves logs even after document deletion, and chains every entry via SHA-256 (`prev_hash` -> `row_hash`) verifiable at `GET /api/audit/verify`.

## Local Setup

Requirements: Node.js `>= 22` (uses built-in `node:sqlite` for zero-config local dev & tests, and `pg` for PostgreSQL in production).

```bash
npm install
cp .env.example .env
npm run migrate
npm start
```

Open `http://localhost:3000`.

### Seed an Admin Account (optional)
```bash
ADMIN_EMAIL=admin@example.com ADMIN_PASSWORD=StrongPassword123! npm run seed:admin
```

### Run Security & Integration Tests
```bash
npm test
```

## Deploying to Render (Free Tier + PostgreSQL)
1. Push this repository to a **private** GitHub repo (make it public only after the submission deadline as instructed).
2. On [Render](https://render.com), click **New + -> Blueprint** and select your repo (uses [`render.yaml`](render.yaml)), or create:
   - A free **PostgreSQL** database (`trustvault-db`)
   - A free **Web Service** (`Build Command: npm install`, `Start Command: npm run migrate && npm start`) with `DATABASE_URL` linked from the Postgres database and `NODE_ENV=production`.
3. Open your `https://<app>.onrender.com` URL in a private browser window to verify sign up, upload, sharing, revocation, and audit verification.

## Documentation
- [`THREATS.md`](THREATS.md) — Attack surface analysis and automated test proofs
- [`PROMPTS.md`](PROMPTS.md) — Engineering & AI prompt decision log
## 📸 Project Screenshots
[View TrustVault Screenshots (PDF)](screenshots.%281%29.pdf)
