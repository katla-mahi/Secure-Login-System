// server.js
//
// Entry point. Wires up Express, session handling, security headers,
// and the two route files (auth + dashboard).

require("dotenv").config();

const path = require("path");
const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const flash = require("connect-flash");

const authRoutes = require("./routes/auth");
const dashboardRoutes = require("./routes/dashboard");

const app = express();
const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === "production";

if (!process.env.SESSION_SECRET) {
  console.error(
    "Missing SESSION_SECRET in your .env file. Copy .env.example to .env and set one before starting the app."
  );
  process.exit(1);
}

// View engine
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

// Security headers (sets things like X-Content-Type-Options, a default
// Content-Security-Policy, etc.)
app.use(helmet());

// Parse form submissions and JSON bodies
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

// Static assets (CSS)
app.use(express.static(path.join(__dirname, "public")));

// Sessions. In production this should sit behind HTTPS so `secure: true`
// actually takes effect - the cookie won't be sent over plain HTTP then.
app.use(
  session({
    name: "connect.sid",
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true, // JS on the page can't read the cookie
      secure: isProduction, // only send cookie over HTTPS in production
      sameSite: "lax", // decent baseline CSRF protection for cookies
      maxAge: 1000 * 60 * 60 * 2, // 2 hours
    },
  })
);

app.use(flash());

// Make a couple of things available to every template without having to
// pass them in each time
const PAGE_TITLES = {
  "/register": "Register - SecureLoginApp",
  "/login": "Login - SecureLoginApp",
  "/dashboard": "Dashboard - SecureLoginApp",
  "/verify-2fa": "Verify 2FA - SecureLoginApp",
  "/setup-2fa": "Set up 2FA - SecureLoginApp",
};

app.use((req, res, next) => {
  res.locals.isLoggedIn = Boolean(req.session.userId && !req.session.pendingTwoFactor);
  res.locals.currentUsername = req.session.username || null;
  res.locals.title = PAGE_TITLES[req.path] || "Secure Login App";
  next();
});

// Routes
app.get("/", (req, res) => {
  res.redirect(res.locals.isLoggedIn ? "/dashboard" : "/login");
});

app.use(authRoutes);
app.use(dashboardRoutes);

// 404
app.use((req, res) => {
  res.status(404).render("404");
});

// Fallback error handler.
// In development we print the real error to the page and the terminal,
// which makes bugs much easier to track down. In production we hide the
// details from the response (but still log them server-side) so we don't
// leak internals to users.
app.use((err, req, res, next) => {
  console.error("Unhandled error:", err);

  if (isProduction) {
    return res
      .status(500)
      .send("Something went wrong on our end. Please try again.");
  }

  res.status(500).send(`
    <h1>Something broke (dev mode - full detail below)</h1>
    <pre style="white-space:pre-wrap;background:#f4f4f4;padding:1rem;border-radius:6px;">${err.stack}</pre>
    <p>This detailed view only shows because NODE_ENV is not "production".</p>
  `);
});

app.listen(PORT, () => {
  console.log(`Secure login app running at http://localhost:${PORT}`);
});

// Safety net: if something throws outside of a request (a bug we missed),
// log it clearly instead of letting the process die with no explanation.
process.on("unhandledRejection", (reason) => {
  console.error("Unhandled promise rejection:", reason);
});
process.on("uncaughtException", (err) => {
  console.error("Uncaught exception:", err);
});
