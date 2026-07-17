# Secure Login System

A small login/registration web app built with Node.js, Express, and SQLite.
Made this as an internship project to practice the core building blocks of
authentication: password hashing, input validation, session management,
and two-factor authentication.

## Features

- **User registration & login** with passwords hashed using bcrypt (via
  `bcryptjs`, 12 salt rounds) — plain-text passwords are never stored.
- **Input validation** on both registration and login using
  `express-validator` (username format, email format, password strength,
  matching confirm-password field).
- **SQL injection protection** — every database query goes through
  `better-sqlite3`'s parameterized statements (`?` placeholders), so user
  input is never concatenated into SQL strings.
- **Session-based authentication** using `express-session`, with:
  - `httpOnly` cookies (JavaScript can't read them)
  - `sameSite: lax` (baseline CSRF protection)
  - session regeneration on login (prevents session fixation)
  - a logout route that fully destroys the session
- **Brute-force protection**: rate limiting on the login route (IP-based)
  plus a per-account lockout after 5 failed attempts (15-minute cooldown).
- **Optional 2FA** using TOTP (the same standard as Google
  Authenticator/Authy), implemented with `speakeasy` + a QR code you scan
  to set it up.
- **Security headers** via `helmet` (CSP, no-sniff, frame protections, etc).
- Generic error messages on login failures, so the app never reveals
  whether it was the username or the password that was wrong.

## Project structure

```
secure-login-app/
├── server.js              # app entry point
├── config/
│   ├── db.js               # SQLite connection + schema
│   └── userModel.js         # all user-related SQL (parameterized queries)
├── middleware/
│   └── auth.js              # requireAuth / requireGuest guards
├── routes/
│   ├── auth.js               # register, login, logout, 2FA
│   └── dashboard.js          # protected dashboard page
├── views/                   # EJS templates
├── public/css/style.css      # styling
└── data/app.db                # SQLite database (created automatically)
```

## Getting started

1. **Install dependencies**

   ```bash
   npm install
   ```

2. **Set up environment variables**

   ```bash
   cp .env.example .env
   ```

   Then open `.env` and set `SESSION_SECRET` to a long random string. You
   can generate one with:

   ```bash
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```

3. **Run the app**

   ```bash
   npm start
   ```

   The app will be available at `http://localhost:3000`. The SQLite
   database file is created automatically in `data/app.db` on first run.

4. **(Optional) run with auto-restart during development**

   ```bash
   npm run dev
   ```

## How the pieces fit together

- **Registration** (`/register`): validates the form, checks the username
  and email aren't already taken, hashes the password with bcrypt, and
  inserts the new user.
- **Login** (`/login`): looks up the user by username, checks the account
  isn't locked, compares the submitted password against the stored hash
  with `bcrypt.compare`, and on success either logs the user in directly
  or — if they've enabled 2FA — sends them to `/verify-2fa` first.
- **2FA setup** (`/setup-2fa`, from the dashboard): generates a TOTP
  secret, shows it as a QR code, and only turns 2FA on once the user
  proves they've actually added it to their authenticator app by
  submitting a valid code.
- **Dashboard** (`/dashboard`): a protected page, only reachable with a
  valid session (enforced by the `requireAuth` middleware).
- **Logout** (`/logout`): destroys the session server-side and clears the
  cookie.

## Troubleshooting

If something errors out, the fastest way to find out why is to look at
the **terminal window where you ran `npm start`** — that's where the real
error gets printed. As of this version, when `NODE_ENV=development` (the
default from `.env.example`), the browser itself will also show the full
error and stack trace on a crash page instead of hiding it.

Common issues:

- **"Missing SESSION_SECRET" and the app won't start** — you haven't
  created `.env` yet. Run `cp .env.example .env` and fill in
  `SESSION_SECRET` (see step 2 above).
- **"Cannot find module ..."** — dependencies aren't installed. Run
  `npm install` from inside the `secure-login-app` folder (the one with
  `package.json`).
- **`better-sqlite3` fails to install / build errors during `npm
  install`** — this happens if npm can't download a prebuilt binary for
  your OS/Node version and tries to compile it from source, which needs
  Python and a C++ compiler installed. Easiest fix: install
  [Node.js LTS](https://nodejs.org) (even-numbered versions, e.g. 20 or
  22), delete `node_modules` and `package-lock.json`, and run
  `npm install` again.
- **Port 3000 already in use** — either stop whatever else is using that
  port, or change `PORT` in `.env`.
- **You get errors after successfully registering/logging in** — this was
  a real bug in an earlier version (a page-title variable wasn't declared
  properly, which could behave inconsistently depending on the EJS
  version). It's fixed in this version — titles are now set centrally in
  `server.js` instead of inside the templates. If you still hit an error
  post-login, check the terminal / the on-page stack trace and it should
  point straight at the problem.
- **Stuck on an old database** — if you ran an earlier version of this
  project before, delete `data/app.db` (and the `-wal`/`-shm` files next
  to it, if present) and restart the app; it will recreate a fresh
  database with the current schema.

If you hit an error that isn't covered here, copy the exact text from the
terminal (or the red stack-trace box in the browser) — that's the
quickest way to pin down the actual cause.

## Notes / things I'd add with more time

- Email verification on signup
- Password reset via email
- CSRF tokens (currently relying on `sameSite: lax` cookies + no simple
  GET actions that change state)
- Moving from SQLite to Postgres/MySQL for a real deployment
- An admin panel for managing users

## Security decisions worth explaining (useful for a viva/demo)

- **Why bcrypt over plain hashing (MD5/SHA-256)?** bcrypt is deliberately
  slow and includes a random salt automatically, which makes brute-force
  and rainbow-table attacks impractical. Fast hashes like SHA-256 are
  built for speed, which is exactly the wrong property for passwords.
- **Why parameterized queries?** Because the query structure and the
  user's input are sent to SQLite separately, there's no way for input
  like `' OR '1'='1` to be interpreted as part of the SQL command.
- **Why regenerate the session on login?** If an attacker somehow got a
  victim to use a session ID they controlled before login (session
  fixation), regenerating the ID on successful login invalidates that
  trick.
- **Why a generic "Invalid username or password" message?** Returning a
  different message for "user not found" vs. "wrong password" lets an
  attacker enumerate which usernames exist in the system.
