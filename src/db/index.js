import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import pg from 'pg';
import { config } from '../config.js';

const { Pool } = pg;

function convertPgPlaceholdersToSqlite(sql, params) {
  const orderedParams = [];
  let inSingleQuote = false;
  let out = '';

  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (ch === "'" && sql[i - 1] !== '\\') {
      inSingleQuote = !inSingleQuote;
      out += ch;
      continue;
    }
    if (!inSingleQuote && ch === '$') {
      let j = i + 1;
      while (j < sql.length && sql[j] >= '0' && sql[j] <= '9') j++;
      if (j > i + 1) {
        const idx = Number.parseInt(sql.slice(i + 1, j), 10) - 1;
        if (idx < 0 || idx >= params.length) {
          throw new Error(`SQL parameter $${idx + 1} out of range`);
        }
        orderedParams.push(params[idx]);
        out += '?';
        i = j - 1;
        continue;
      }
    }
    out += ch;
  }

  return { sql: out, params: orderedParams };
}

function createSqliteAdapter(sqlitePath) {
  if (sqlitePath !== ':memory:') {
    const dir = path.dirname(path.resolve(sqlitePath));
    fs.mkdirSync(dir, { recursive: true });
  }

  const raw = new DatabaseSync(sqlitePath);
  raw.exec('PRAGMA foreign_keys = ON;');
  if (sqlitePath !== ':memory:') {
    raw.exec('PRAGMA journal_mode = WAL;');
  }

  // Serialize async transactions in-process so BEGIN IMMEDIATE never nests/collides
  let txQueue = Promise.resolve();

  const runQuery = (sql, params = []) => {
    const { sql: converted, params: bound } = convertPgPlaceholdersToSqlite(sql, params);
    const trimmed = converted.trim().toUpperCase();
    const stmt = raw.prepare(converted);
    if (trimmed.startsWith('SELECT') || trimmed.startsWith('PRAGMA') || trimmed.includes('RETURNING')) {
      const rows = stmt.all(...bound);
      return { rows, rowCount: rows.length };
    }
    const info = stmt.run(...bound);
    return { rows: [], rowCount: Number(info.changes ?? 0) };
  };

  return {
    dialect: 'sqlite',
    async query(sql, params = []) {
      return runQuery(sql, params);
    },
    async exec(sql) {
      raw.exec(sql);
    },
    async withTransaction(fn) {
      const run = async () => {
        raw.exec('BEGIN IMMEDIATE;');
        try {
          const tx = {
            dialect: 'sqlite',
            async query(sql, params = []) {
              return runQuery(sql, params);
            },
            async exec(sql) {
              raw.exec(sql);
            },
          };
          const result = await fn(tx);
          raw.exec('COMMIT;');
          return result;
        } catch (err) {
          try {
            raw.exec('ROLLBACK;');
          } catch {
            // ignore rollback error
          }
          throw err;
        }
      };

      const next = txQueue.then(run, run);
      txQueue = next.catch(() => {});
      return next;
    },
    async close() {
      raw.close();
    },
  };
}

function createPostgresAdapter(databaseUrl) {
  const needsSsl =
    databaseUrl.includes('sslmode=require') ||
    (config.isProd && !databaseUrl.includes('localhost') && !databaseUrl.includes('127.0.0.1'));

  const pool = new Pool({
    connectionString: databaseUrl,
    ssl: needsSsl ? { rejectUnauthorized: false } : false,
  });

  return {
    dialect: 'pg',
    async query(sql, params = []) {
      const res = await pool.query(sql, params);
      return { rows: res.rows, rowCount: res.rowCount ?? res.rows.length };
    },
    async exec(sql) {
      await pool.query(sql);
    },
    async withTransaction(fn) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const tx = {
          dialect: 'pg',
          async query(sql, params = []) {
            const res = await client.query(sql, params);
            return { rows: res.rows, rowCount: res.rowCount ?? res.rows.length };
          },
          async exec(sql) {
            await client.query(sql);
          },
        };
        const result = await fn(tx);
        await client.query('COMMIT');
        return result;
      } catch (err) {
        try {
          await client.query('ROLLBACK');
        } catch {
          // ignore rollback error
        }
        throw err;
      } finally {
        client.release();
      }
    },
    async close() {
      await pool.end();
    },
  };
}

export function createDatabase(options = {}) {
  const databaseUrl = options.databaseUrl ?? config.databaseUrl;
  if (databaseUrl) {
    return createPostgresAdapter(databaseUrl);
  }
  const sqlitePath = options.sqlitePath ?? config.sqlitePath;
  return createSqliteAdapter(sqlitePath);
}
