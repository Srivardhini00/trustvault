import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, describe, it } from 'node:test';
import { createApp } from '../src/app.js';
import { createDatabase } from '../src/db/index.js';
import { runMigrations } from '../src/db/migrate.js';
import { hashPassword } from '../src/security/crypto.js';
import { verifyAuditChain } from '../src/services/auditService.js';

class CookieClient {
  constructor(baseUrl) {
    this.baseUrl = baseUrl;
    this.cookies = new Map();
  }

  _updateCookies(res) {
    const setCookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    for (const raw of setCookies) {
      const firstPart = raw.split(';')[0];
      const eqIdx = firstPart.indexOf('=');
      if (eqIdx <= 0) continue;
      const name = firstPart.slice(0, eqIdx).trim();
      const val = firstPart.slice(eqIdx + 1).trim();
      if (!val) {
        this.cookies.delete(name);
      } else {
        this.cookies.set(name, val);
      }
    }
  }

  _cookieHeader() {
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  async request(path, options = {}) {
    const headers = new Headers(options.headers || {});
    const cookieStr = this._cookieHeader();
    if (cookieStr) {
      headers.set('cookie', cookieStr);
    }

    let body = options.body;
    if (body && !(body instanceof FormData) && typeof body === 'object') {
      headers.set('content-type', 'application/json');
      body = JSON.stringify(body);
    }

    const res = await fetch(`${this.baseUrl}${path}`, {
      method: options.method || 'GET',
      headers,
      body,
      redirect: 'manual',
    });
    this._updateCookies(res);
    const contentType = res.headers.get('content-type') || '';
    const data = contentType.includes('application/json')
      ? await res.json()
      : await res.text();
    return { status: res.status, headers: res.headers, data };
  }
}

describe('TrustVault Security Guarantees (G1-G5)', () => {
  let db;
  let server;
  let baseUrl;
  let aliceClient;
  let bobClient;
  let charlieClient;
  let adminClient;
  let aliceUser;
  let bobUser;
  let charlieUser;

  before(async () => {
    db = createDatabase({ sqlitePath: ':memory:' });
    await runMigrations(db);

    // Seed an admin account directly in DB (never via HTTP signup)
    const adminPasswordHash = await hashPassword('AdminSecret123!');
    await db.query(
      `INSERT INTO users (id, email, name, role, password_hash, created_at)
       VALUES ($1, $2, $3, 'admin', $4, $5)`,
      [crypto.randomUUID(), 'admin@trustvault.local', 'Vault Admin', adminPasswordHash, new Date().toISOString()]
    );

    const app = createApp(db);
    await new Promise((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });

    aliceClient = new CookieClient(baseUrl);
    bobClient = new CookieClient(baseUrl);
    charlieClient = new CookieClient(baseUrl);
    adminClient = new CookieClient(baseUrl);
  });

  after(async () => {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    if (db) {
      await db.close();
    }
  });

  it('rejects unauthenticated requests and prevents role escalation on signup', async () => {
    const unauthDocs = await new CookieClient(baseUrl).request('/api/documents');
    assert.equal(unauthDocs.status, 401);

    const unauthAudit = await new CookieClient(baseUrl).request('/api/audit');
    assert.equal(unauthAudit.status, 401);

    // Attempt mass-assignment privilege escalation via signup
    const signupRes = await aliceClient.request('/api/auth/signup', {
      method: 'POST',
      body: {
        name: 'Alice Owner',
        email: 'alice@example.com',
        password: 'AlicePassword123!',
        role: 'admin',
      },
    });
    assert.equal(signupRes.status, 201);
    assert.equal(signupRes.data.user.role, 'user');
    aliceUser = signupRes.data.user;

    const bobSignup = await bobClient.request('/api/auth/signup', {
      method: 'POST',
      body: { name: 'Bob Reader', email: 'bob@example.com', password: 'BobPassword123!' },
    });
    assert.equal(bobSignup.status, 201);
    bobUser = bobSignup.data.user;

    const charlieSignup = await charlieClient.request('/api/auth/signup', {
      method: 'POST',
      body: { name: 'Charlie Outsider', email: 'charlie@example.com', password: 'CharliePassword123!' },
    });
    assert.equal(charlieSignup.status, 201);
    charlieUser = charlieSignup.data.user;

    // Wrong password logs login_failed and returns 401
    const badLogin = await adminClient.request('/api/auth/login', {
      method: 'POST',
      body: { email: 'admin@trustvault.local', password: 'WrongPassword!' },
    });
    assert.equal(badLogin.status, 401);

    const adminLogin = await adminClient.request('/api/auth/login', {
      method: 'POST',
      body: { email: 'admin@trustvault.local', password: 'AdminSecret123!' },
    });
    assert.equal(adminLogin.status, 200);
    assert.equal(adminLogin.data.user.role, 'admin');
  });

  it('revokes session token server-side on logout', async () => {
    const tempClient = new CookieClient(baseUrl);
    const loginRes = await tempClient.request('/api/auth/login', {
      method: 'POST',
      body: { email: 'bob@example.com', password: 'BobPassword123!' },
    });
    assert.equal(loginRes.status, 200);
    const capturedCookie = tempClient._cookieHeader();

    const logoutRes = await tempClient.request('/api/auth/logout', { method: 'POST' });
    assert.equal(logoutRes.status, 200);

    // Replay the captured cookie after server-side logout
    const replay = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { cookie: capturedCookie },
    });
    assert.equal(replay.status, 401);
  });

  it('enforces G1 (private by default), G3 (view vs download), G2 (immediate revoke), and G4 (owners only)', async () => {
    // 1. Alice uploads a confidential text document
    const form = new FormData();
    form.append('title', 'Q4 Merger Plan');
    form.append('file', new Blob(['TOP SECRET MERGER DETAILS'], { type: 'text/plain' }), 'merger.txt');

    const uploadRes = await aliceClient.request('/api/documents', {
      method: 'POST',
      body: form,
    });
    assert.equal(uploadRes.status, 201);
    const docId = uploadRes.data.document.id;

    // 2. G1: Bob and Charlie cannot see or reach the private document
    const bobList1 = await bobClient.request('/api/documents');
    assert.equal(bobList1.data.sharedWithMe.length, 0);

    assert.equal((await bobClient.request(`/api/documents/${docId}`)).status, 403);
    assert.equal((await bobClient.request(`/api/documents/${docId}/view`)).status, 403);
    assert.equal((await bobClient.request(`/api/documents/${docId}/download`)).status, 403);
    assert.equal((await charlieClient.request(`/api/documents/${docId}`)).status, 403);

    // 3. Alice shares with Bob as VIEW ONLY
    const shareRes = await aliceClient.request(`/api/documents/${docId}/shares`, {
      method: 'POST',
      body: { email: 'bob@example.com', permission: 'view' },
    });
    assert.equal(shareRes.status, 201);
    const bobShareToken = shareRes.data.share.shareToken;

    // 4. G3: Bob can view, CANNOT download; no-store cache headers set
    const bobMeta = await bobClient.request(`/api/documents/${docId}`);
    assert.equal(bobMeta.status, 200);
    assert.equal(bobMeta.data.document.permission, 'view');
    assert.equal(bobMeta.data.document.canDownload, false);

    const bobView = await bobClient.request(`/api/documents/${docId}/view`);
    assert.equal(bobView.status, 200);
    assert.equal(bobView.data, 'TOP SECRET MERGER DETAILS');
    assert.match(bobView.headers.get('cache-control') || '', /no-store/);
    assert.match(bobView.headers.get('content-disposition') || '', /^inline/);

    const bobDownloadDenied = await bobClient.request(`/api/documents/${docId}/download`);
    assert.equal(bobDownloadDenied.status, 403);

    const bobTokenDownloadDenied = await bobClient.request(`/api/shares/${bobShareToken}/download`);
    assert.equal(bobTokenDownloadDenied.status, 403);

    // 5. G1: Charlie cannot use Bob's share token!
    assert.equal((await charlieClient.request(`/api/shares/${bobShareToken}`)).status, 403);
    assert.equal((await charlieClient.request(`/api/shares/${bobShareToken}/view`)).status, 403);
    assert.equal((await charlieClient.request(`/api/shares/${bobShareToken}/download`)).status, 403);

    // 6. G4: Bob (even with share) cannot share, revoke, delete, or read Alice's audit log
    const bobShareAttempt = await bobClient.request(`/api/documents/${docId}/shares`, {
      method: 'POST',
      body: { email: 'charlie@example.com', permission: 'view' },
    });
    assert.equal(bobShareAttempt.status, 403);

    const bobDeleteAttempt = await bobClient.request(`/api/documents/${docId}`, {
      method: 'DELETE',
    });
    assert.equal(bobDeleteAttempt.status, 403);

    const bobAuditAttempt = await bobClient.request(`/api/audit?documentId=${docId}`);
    assert.equal(bobAuditAttempt.status, 403);

    // 7. Alice upgrades Bob to DOWNLOAD
    const upgradeRes = await aliceClient.request(`/api/documents/${docId}/shares`, {
      method: 'POST',
      body: { email: 'bob@example.com', permission: 'download' },
    });
    assert.equal(upgradeRes.status, 201);
    const upgradedToken = upgradeRes.data.share.shareToken;

    const bobDownloadOk = await bobClient.request(`/api/documents/${docId}/download`);
    assert.equal(bobDownloadOk.status, 200);
    assert.equal(bobDownloadOk.data, 'TOP SECRET MERGER DETAILS');
    assert.match(bobDownloadOk.headers.get('content-disposition') || '', /^attachment/);

    const bobTokenDownloadOk = await bobClient.request(`/api/shares/${upgradedToken}/download`);
    assert.equal(bobTokenDownloadOk.status, 200);

    // 8. G2: Alice revokes Bob — every single path fails immediately
    const revokeRes = await aliceClient.request(`/api/documents/${docId}/shares/${bobUser.id}`, {
      method: 'DELETE',
    });
    assert.equal(revokeRes.status, 200);

    assert.equal((await bobClient.request(`/api/documents/${docId}`)).status, 403);
    assert.equal((await bobClient.request(`/api/documents/${docId}/view`)).status, 403);
    assert.equal((await bobClient.request(`/api/documents/${docId}/download`)).status, 403);
    assert.equal((await bobClient.request(`/api/shares/${bobShareToken}`)).status, 403);
    assert.equal((await bobClient.request(`/api/shares/${upgradedToken}`)).status, 403);
    assert.equal((await bobClient.request(`/api/shares/${upgradedToken}/view`)).status, 403);
    assert.equal((await bobClient.request(`/api/shares/${upgradedToken}/download`)).status, 403);

    const bobListAfter = await bobClient.request('/api/documents');
    assert.equal(bobListAfter.data.sharedWithMe.length, 0);

    // 9. Deleting document preserves audit trail for Alice & Admin
    const delRes = await aliceClient.request(`/api/documents/${docId}`, { method: 'DELETE' });
    assert.equal(delRes.status, 200);

    const aliceAudit = await aliceClient.request(`/api/audit?documentId=${docId}`);
    assert.equal(aliceAudit.status, 200);
    const actions = aliceAudit.data.entries.map((e) => e.action);
    for (const expectedAction of ['upload', 'share', 'view', 'download', 'revoke', 'delete']) {
      assert.ok(actions.includes(expectedAction), `Expected audit log to contain ${expectedAction}`);
    }
    // Exactly one upload, one view, one download, one revoke, one delete
    assert.equal(actions.filter((a) => a === 'upload').length, 1);
    assert.equal(actions.filter((a) => a === 'view').length, 1);
    assert.equal(actions.filter((a) => a === 'download').length, 2); // 1 via doc endpoint + 1 via share token
    assert.equal(actions.filter((a) => a === 'revoke').length, 1);
    assert.equal(actions.filter((a) => a === 'delete').length, 1);

    // Admin can also read the document audit log
    const adminAudit = await adminClient.request(`/api/audit?documentId=${docId}`);
    assert.equal(adminAudit.status, 200);
    assert.equal(adminAudit.data.entries.length, aliceAudit.data.entries.length);
  });

  it('prevents Stored XSS on HTML/SVG uploads and blocks binary inline download bypass', async () => {
    const htmlForm = new FormData();
    htmlForm.append('title', 'XSS Probe');
    htmlForm.append(
      'file',
      new Blob(['<script>alert("xss")</script>'], { type: 'text/html' }),
      '../../evil"\r\nX-Inject: 1.html'
    );
    const htmlUpload = await aliceClient.request('/api/documents', {
      method: 'POST',
      body: htmlForm,
    });
    assert.equal(htmlUpload.status, 201);
    assert.equal(htmlUpload.data.document.mimeType, 'text/plain');
    assert.ok(!htmlUpload.data.document.originalFilename.includes('\n'));
    assert.ok(!htmlUpload.data.document.originalFilename.includes('"'));

    const htmlView = await aliceClient.request(`/api/documents/${htmlUpload.data.document.id}/view`);
    assert.equal(htmlView.status, 200);
    assert.match(htmlView.headers.get('content-type') || '', /^text\/plain/);
    assert.equal(htmlView.headers.get('x-content-type-options'), 'nosniff');
    assert.match(htmlView.headers.get('content-security-policy') || '', /sandbox/);

    // Binary file shared as view-only cannot be pulled via /view
    const binForm = new FormData();
    binForm.append('title', 'Binary Archive');
    binForm.append('file', new Blob([new Uint8Array([0x50, 0x4b, 0x03, 0x04])], { type: 'application/zip' }), 'archive.zip');
    const binUpload = await aliceClient.request('/api/documents', {
      method: 'POST',
      body: binForm,
    });
    assert.equal(binUpload.status, 201);

    await aliceClient.request(`/api/documents/${binUpload.data.document.id}/shares`, {
      method: 'POST',
      body: { email: 'bob@example.com', permission: 'view' },
    });

    const binView = await bobClient.request(`/api/documents/${binUpload.data.document.id}/view`);
    assert.equal(binView.status, 415);
    const binDl = await bobClient.request(`/api/documents/${binUpload.data.document.id}/download`);
    assert.equal(binDl.status, 403);
  });

  it('enforces G5: append-only audit API, DB immutability triggers, and hash chain tamper detection', async () => {
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
      const res = await adminClient.request('/api/audit/1', { method });
      assert.equal(res.status, 405, `Expected 405 for ${method} /api/audit/1`);
    }

    const verifyRes = await aliceClient.request('/api/audit/verify');
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.data.valid, true);
    assert.ok(verifyRes.data.totalEntries >= 10);

    // DB-level immutability triggers block direct SQL UPDATE and DELETE
    await assert.rejects(
      () => db.query("UPDATE audit_logs SET action = 'view' WHERE seq = 1"),
      /append-only/i
    );
    await assert.rejects(
      () => db.query('DELETE FROM audit_logs WHERE seq = 1'),
      /append-only/i
    );

    // Verify hash chain catches tampering if triggers were ever bypassed by a superuser
    await db.exec('DROP TRIGGER trg_audit_logs_no_update');
    await db.query("UPDATE audit_logs SET actor_email = 'tampered@evil.com' WHERE seq = 2");

    const brokenCheck = await verifyAuditChain(db);
    assert.equal(brokenCheck.valid, false);
    assert.equal(brokenCheck.brokenAtSeq, 2);
  });
});
