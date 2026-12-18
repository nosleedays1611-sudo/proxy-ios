const path = require("path");
const fs = require("fs");
// SQLite nativo do Node.js: não exige compilação nem scripts de instalação.
const { DatabaseSync } = require("node:sqlite");

const databaseFile = path.resolve(
  process.env.DATABASE_FILE || path.join(__dirname, "data", "proxy-generator.sqlite")
);
fs.mkdirSync(path.dirname(databaseFile), { recursive: true });

const db = new DatabaseSync(databaseFile);
db.exec("PRAGMA journal_mode = WAL");
db.exec("PRAGMA foreign_keys = ON");
db.exec("PRAGMA busy_timeout = 5000");
db.exec("PRAGMA synchronous = NORMAL");

db.exec(`
  CREATE TABLE IF NOT EXISTS keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    license_key TEXT NOT NULL UNIQUE,
    plan TEXT NOT NULL,
    access_plan TEXT NOT NULL DEFAULT 'basic' CHECK(access_plan IN ('basic', 'advanced')),
    duration_ms INTEGER,
    status TEXT NOT NULL DEFAULT 'unused' CHECK(status IN ('unused', 'active', 'paused', 'disabled', 'expired')),
    created_at INTEGER NOT NULL,
    activated_at INTEGER,
    expires_at INTEGER,
    paused_at INTEGER,
    remaining_ms INTEGER,
    last_seen_at INTEGER,
    bound_ipv4 TEXT,
    device_token TEXT,
    ip_changes_used INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT ''
  );

  CREATE INDEX IF NOT EXISTS idx_keys_status ON keys(status);
  CREATE INDEX IF NOT EXISTS idx_keys_expires_at ON keys(expires_at);
  CREATE INDEX IF NOT EXISTS idx_keys_bound_ipv4 ON keys(bound_ipv4);
  CREATE INDEX IF NOT EXISTS idx_keys_access_plan ON keys(access_plan);
`);

module.exports = db;
