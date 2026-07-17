// config/db.js
//
// Sets up the SQLite database and makes sure the tables we need exist.
// Using better-sqlite3 because it's synchronous and simple - fine for a
// small project like this, no need for async callbacks everywhere.

const path = require("path");
const Database = require("better-sqlite3");

const dbPath = path.join(__dirname, "..", "data", "app.db");
const db = new Database(dbPath);

// A couple of sane defaults for SQLite
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

// Users table. Note we NEVER store the plain-text password, only the
// bcrypt hash. twofa_secret is only filled in once a user turns 2FA on.
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username       TEXT NOT NULL UNIQUE,
    email          TEXT NOT NULL UNIQUE,
    password_hash  TEXT NOT NULL,
    twofa_secret   TEXT,
    twofa_enabled  INTEGER NOT NULL DEFAULT 0,
    failed_logins  INTEGER NOT NULL DEFAULT 0,
    locked_until   INTEGER,
    created_at     TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

module.exports = db;
