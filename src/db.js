const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3');

const ROOT = path.join(__dirname, '..');
const DATA_DIR = path.join(ROOT, 'data');
const VAULT_DIR = path.join(ROOT, 'vault');
const DB_PATH = process.env.SDMS_DB || path.join(DATA_DIR, 'sdms.db');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(VAULT_DIR, { recursive: true });

const db = new Database(DB_PATH);
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL CHECK (role IN ('admin','user')),
  created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS documents (
  id            TEXT PRIMARY KEY,              -- random UUID used in API URLs
  owner_id      INTEGER NOT NULL REFERENCES users(id),
  original_name TEXT NOT NULL,
  mime_type     TEXT NOT NULL,
  size_bytes    INTEGER NOT NULL,
  storage_name  TEXT NOT NULL UNIQUE,          -- random UUID, file is vault/<storage_name>.enc
  file_iv       TEXT NOT NULL,                 -- AES-GCM IV for the file (base64)
  file_tag      TEXT NOT NULL,                 -- AES-GCM auth tag for the file (base64)
  wrapped_dek   TEXT NOT NULL,                 -- DEK encrypted by the KEK (base64)
  dek_iv        TEXT NOT NULL,
  dek_tag       TEXT NOT NULL,
  sha256        TEXT NOT NULL,                 -- SHA-256 of the original plaintext
  version       INTEGER NOT NULL DEFAULT 1,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS permissions (
  document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
  user_id     INTEGER NOT NULL REFERENCES users(id),
  role        TEXT NOT NULL CHECK (role IN ('owner','editor','viewer')),
  granted_by  INTEGER NOT NULL REFERENCES users(id),
  granted_at  TEXT NOT NULL,
  PRIMARY KEY (document_id, user_id)
);

-- No foreign keys here on purpose: logs must survive after docs/users are deleted.
CREATE TABLE IF NOT EXISTS audit_logs (
  id          INTEGER PRIMARY KEY,
  ts          TEXT NOT NULL,
  user_id     INTEGER,
  username    TEXT,
  action      TEXT NOT NULL,
  document_id TEXT,
  ip          TEXT,
  success     INTEGER NOT NULL,
  details     TEXT,
  prev_hash   TEXT NOT NULL,
  entry_hash  TEXT NOT NULL
);
`);

module.exports = { db, DB_PATH, VAULT_DIR };