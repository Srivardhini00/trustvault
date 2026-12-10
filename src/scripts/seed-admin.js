import crypto from 'node:crypto';
import { createDatabase } from '../db/index.js';
import { runMigrations } from '../db/migrate.js';
import { hashPassword } from '../security/password.js';

const email = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const password = process.env.ADMIN_PASSWORD || '';
const name = (process.env.ADMIN_NAME || 'TrustVault Admin').trim();

if (!email || !password || password.length < 8) {
  console.error('Set ADMIN_EMAIL and ADMIN_PASSWORD (min 8 chars) to seed an admin user.');
  process.exit(1);
}

const db = createDatabase();
try {
  await runMigrations(db);
  const { rows } = await db.query('SELECT id, role FROM users WHERE email = $1', [email]);
  const passwordHash = await hashPassword(password);
  const nowIso = new Date().toISOString();

  if (rows.length > 0) {
    await db.query(
      "UPDATE users SET role = 'admin', name = $1, password_hash = $2 WHERE id = $3",
      [name, passwordHash, rows[0].id]
    );
    console.log(`Promoted existing user ${email} to admin.`);
  } else {
    await db.query(
      `INSERT INTO users (id, email, name, role, password_hash, created_at)
       VALUES ($1, $2, $3, 'admin', $4, $5)`,
      [crypto.randomUUID(), email, name, passwordHash, nowIso]
    );
    console.log(`Created admin user ${email}.`);
  }
} finally {
  await db.close();
}
