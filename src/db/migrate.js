import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createDatabase } from './index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const migrationsRoot = path.resolve(__dirname, '..', '..', 'migrations');

export async function runMigrations(db) {
  await db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL
    );
  `);

  const dir = path.join(migrationsRoot, db.dialect === 'pg' ? 'pg' : 'sqlite');
  const files = fs
    .readdirSync(dir)
    .filter((f) => f.endsWith('.sql'))
    .sort();

  const { rows: appliedRows } = await db.query('SELECT version FROM schema_migrations');
  const applied = new Set(appliedRows.map((r) => r.version));

  for (const file of files) {
    if (applied.has(file)) continue;
    const sql = fs.readFileSync(path.join(dir, file), 'utf8');
    await db.withTransaction(async (tx) => {
      await tx.exec(sql);
      await tx.query(
        'INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2)',
        [file, new Date().toISOString()]
      );
    });
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const db = createDatabase();
  try {
    await runMigrations(db);
    console.log(`Migrations applied (${db.dialect}).`);
  } finally {
    await db.close();
  }
}
