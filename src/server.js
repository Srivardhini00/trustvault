import { createApp } from './app.js';
import { config } from './config.js';
import { createDatabase } from './db/index.js';
import { runMigrations } from './db/migrate.js';

const db = createDatabase();
await runMigrations(db);

const app = createApp(db);
const server = app.listen(config.port, () => {
  console.log(`TrustVault listening on http://localhost:${config.port} (db: ${db.dialect})`);
});

async function shutdown() {
  server.close(async () => {
    await db.close();
    process.exit(0);
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
