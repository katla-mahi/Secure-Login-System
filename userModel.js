// config/userModel.js
//
// All the raw SQL for the users table lives here, in one place, so it's
// easy to check that every query uses "?" placeholders instead of string
// concatenation. Placeholders are what actually stop SQL injection -
// better-sqlite3 sends the values separately from the query itself, so
// user input is never treated as SQL code, no matter what characters
// someone types into the login form.

const db = require("./db");

const LOCK_THRESHOLD = 5; // failed attempts before we lock the account
const LOCK_MINUTES = 15; // how long the lock lasts

function findByUsername(username) {
  return db.prepare("SELECT * FROM users WHERE username = ?").get(username);
}

function findByEmail(email) {
  return db.prepare("SELECT * FROM users WHERE email = ?").get(email);
}

function findById(id) {
  return db.prepare("SELECT * FROM users WHERE id = ?").get(id);
}

function createUser({ username, email, passwordHash }) {
  const stmt = db.prepare(
    "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)"
  );
  const result = stmt.run(username, email, passwordHash);
  return findById(result.lastInsertRowid);
}

function recordFailedLogin(userId) {
  const user = findById(userId);
  const failedLogins = user.failed_logins + 1;
  let lockedUntil = user.locked_until;

  if (failedLogins >= LOCK_THRESHOLD) {
    lockedUntil = Date.now() + LOCK_MINUTES * 60 * 1000;
  }

  db.prepare(
    "UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?"
  ).run(failedLogins, lockedUntil, userId);
}

function resetFailedLogins(userId) {
  db.prepare(
    "UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?"
  ).run(userId);
}

function isLocked(user) {
  return Boolean(user.locked_until && user.locked_until > Date.now());
}

function setTwoFactorSecret(userId, secret) {
  db.prepare("UPDATE users SET twofa_secret = ? WHERE id = ?").run(
    secret,
    userId
  );
}

function enableTwoFactor(userId) {
  db.prepare("UPDATE users SET twofa_enabled = 1 WHERE id = ?").run(userId);
}

function disableTwoFactor(userId) {
  db.prepare(
    "UPDATE users SET twofa_enabled = 0, twofa_secret = NULL WHERE id = ?"
  ).run(userId);
}

module.exports = {
  findByUsername,
  findByEmail,
  findById,
  createUser,
  recordFailedLogin,
  resetFailedLogins,
  isLocked,
  setTwoFactorSecret,
  enableTwoFactor,
  disableTwoFactor,
  LOCK_MINUTES,
};
