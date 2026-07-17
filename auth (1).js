// routes/auth.js
//
// All the authentication-related routes: register, login, logout, and the
// optional 2FA setup/verify flow. Input validation happens with
// express-validator before we ever touch the database, and all database
// access goes through userModel.js, which uses parameterized queries.

const express = require("express");
const bcrypt = require("bcryptjs");
const speakeasy = require("speakeasy");
const QRCode = require("qrcode");
const rateLimit = require("express-rate-limit");
const { body, validationResult } = require("express-validator");

const router = express.Router();
const userModel = require("../config/userModel");
const { requireAuth, requireGuest } = require("../middleware/auth");

const SALT_ROUNDS = 12;

// Slow down brute-force login attempts. This limits by IP on top of the
// per-account lockout in userModel.js, so both angles are covered.
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10,
  message: "Too many login attempts from this device. Please try again later.",
  standardHeaders: true,
  legacyHeaders: false,
});

// ---------- Validation rules ----------

const registerValidation = [
  body("username")
    .trim()
    .isLength({ min: 3, max: 20 })
    .withMessage("Username must be between 3 and 20 characters.")
    .matches(/^[a-zA-Z0-9_]+$/)
    .withMessage("Username can only contain letters, numbers, and underscores."),
  body("email")
    .trim()
    .isEmail()
    .withMessage("Please enter a valid email address.")
    .normalizeEmail(),
  body("password")
    .isLength({ min: 8 })
    .withMessage("Password must be at least 8 characters long.")
    .matches(/[A-Z]/)
    .withMessage("Password must contain at least one uppercase letter.")
    .matches(/[a-z]/)
    .withMessage("Password must contain at least one lowercase letter.")
    .matches(/[0-9]/)
    .withMessage("Password must contain at least one number."),
  body("confirmPassword").custom((value, { req }) => {
    if (value !== req.body.password) {
      throw new Error("Passwords do not match.");
    }
    return true;
  }),
];

const loginValidation = [
  body("username").trim().notEmpty().withMessage("Username is required."),
  body("password").notEmpty().withMessage("Password is required."),
];

// ---------- Registration ----------

router.get("/register", requireGuest, (req, res) => {
  res.render("register", { errors: [], old: {} });
});

router.post("/register", requireGuest, registerValidation, async (req, res) => {
  const errors = validationResult(req);
  const { username, email, password } = req.body;

  if (!errors.isEmpty()) {
    return res.status(400).render("register", {
      errors: errors.array(),
      old: { username, email },
    });
  }

  try {
    // Check for existing username/email using parameterized lookups -
    // never string-concatenated SQL.
    if (userModel.findByUsername(username)) {
      return res.status(400).render("register", {
        errors: [{ msg: "That username is already taken." }],
        old: { username, email },
      });
    }
    if (userModel.findByEmail(email)) {
      return res.status(400).render("register", {
        errors: [{ msg: "An account with that email already exists." }],
        old: { username, email },
      });
    }

    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
    userModel.createUser({ username, email, passwordHash });

    req.flash("success", "Account created! You can now log in.");
    res.redirect("/login");
  } catch (err) {
    console.error("Registration error:", err);
    res.status(500).render("register", {
      errors: [{ msg: "Something went wrong. Please try again." }],
      old: { username, email },
    });
  }
});

// ---------- Login ----------

router.get("/login", requireGuest, (req, res) => {
  res.render("login", {
    errors: [],
    old: {},
    successMessages: req.flash("success"),
  });
});

router.post(
  "/login",
  requireGuest,
  loginLimiter,
  loginValidation,
  async (req, res) => {
    const errors = validationResult(req);
    const { username, password } = req.body;

    // Generic error message on purpose - we don't want to reveal whether
    // it was the username or the password that was wrong. That kind of
    // detail helps attackers enumerate valid usernames.
    const genericError = "Invalid username or password.";

    if (!errors.isEmpty()) {
      return res.status(400).render("login", {
        errors: errors.array(),
        old: { username },
        successMessages: [],
      });
    }

    try {
      const user = userModel.findByUsername(username);

      if (!user) {
        return res.status(400).render("login", {
          errors: [{ msg: genericError }],
          old: { username },
          successMessages: [],
        });
      }

      if (userModel.isLocked(user)) {
        return res.status(423).render("login", {
          errors: [
            {
              msg: `Account temporarily locked due to repeated failed attempts. Try again in ${userModel.LOCK_MINUTES} minutes.`,
            },
          ],
          old: { username },
          successMessages: [],
        });
      }

      const passwordMatches = await bcrypt.compare(password, user.password_hash);

      if (!passwordMatches) {
        userModel.recordFailedLogin(user.id);
        return res.status(400).render("login", {
          errors: [{ msg: genericError }],
          old: { username },
          successMessages: [],
        });
      }

      // Correct password - clear any failed-attempt counter
      userModel.resetFailedLogins(user.id);

      // Regenerate the session on privilege change (login) to prevent
      // session fixation attacks.
      req.session.regenerate((err) => {
        if (err) {
          console.error("Session regenerate error:", err);
          return res.status(500).render("login", {
            errors: [{ msg: "Something went wrong. Please try again." }],
            old: { username },
            successMessages: [],
          });
        }

        if (user.twofa_enabled) {
          // Don't fully log them in yet - they still need to pass the
          // 2FA challenge.
          req.session.pendingTwoFactor = user.id;
          return res.redirect("/verify-2fa");
        }

        req.session.userId = user.id;
        req.session.username = user.username;
        res.redirect("/dashboard");
      });
    } catch (err) {
      console.error("Login error:", err);
      res.status(500).render("login", {
        errors: [{ msg: "Something went wrong. Please try again." }],
        old: { username },
        successMessages: [],
      });
    }
  }
);

// ---------- 2FA verification (during login) ----------

router.get("/verify-2fa", (req, res) => {
  if (!req.session.pendingTwoFactor) {
    return res.redirect("/login");
  }
  res.render("verify-2fa", { errors: [] });
});

router.post(
  "/verify-2fa",
  loginLimiter,
  body("token")
    .trim()
    .isLength({ min: 6, max: 6 })
    .withMessage("Enter the 6-digit code from your authenticator app.")
    .isNumeric()
    .withMessage("The code should only contain numbers."),
  (req, res) => {
    if (!req.session.pendingTwoFactor) {
      return res.redirect("/login");
    }

    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).render("verify-2fa", { errors: errors.array() });
    }

    const user = userModel.findById(req.session.pendingTwoFactor);
    const verified = speakeasy.totp.verify({
      secret: user.twofa_secret,
      encoding: "base32",
      token: req.body.token,
      window: 1, // allow 1 step of clock drift (~30s) either side
    });

    if (!verified) {
      return res.status(400).render("verify-2fa", {
        errors: [{ msg: "That code is invalid or has expired." }],
      });
    }

    // Passed 2FA - finish logging them in.
    delete req.session.pendingTwoFactor;
    req.session.userId = user.id;
    req.session.username = user.username;
    res.redirect("/dashboard");
  }
);

// ---------- 2FA setup (from the dashboard, once already logged in) ----------

router.get("/setup-2fa", requireAuth, (req, res) => {
  const user = userModel.findById(req.session.userId);

  if (user.twofa_enabled) {
    req.flash("success", "Two-factor authentication is already enabled.");
    return res.redirect("/dashboard");
  }

  const secret = speakeasy.generateSecret({
    name: `SecureLoginApp (${user.username})`,
  });

  // Stash temporarily until they confirm with a valid code
  req.session.pendingSecret = secret.base32;

  QRCode.toDataURL(secret.otpauth_url, (err, qrCodeDataUrl) => {
    if (err) {
      console.error("QR code generation error:", err);
      req.flash("error", "Could not generate QR code. Please try again.");
      return res.redirect("/dashboard");
    }
    res.render("setup-2fa", { qrCodeDataUrl, manualKey: secret.base32, errors: [] });
  });
});

router.post(
  "/setup-2fa",
  requireAuth,
  body("token")
    .trim()
    .isLength({ min: 6, max: 6 })
    .isNumeric()
    .withMessage("Enter the 6-digit code from your authenticator app."),
  async (req, res, next) => {
    try {
      const errors = validationResult(req);
      const secret = req.session.pendingSecret;

      if (!secret) {
        req.flash("error", "Your setup session expired. Please start again.");
        return res.redirect("/setup-2fa");
      }

      if (!errors.isEmpty()) {
        const qrCodeDataUrl = await QRCode.toDataURL(
          speakeasy.otpauthURL({ secret, label: "SecureLoginApp", encoding: "base32" })
        );
        return res.status(400).render("setup-2fa", {
          qrCodeDataUrl,
          manualKey: secret,
          errors: errors.array(),
        });
      }

      const verified = speakeasy.totp.verify({
        secret,
        encoding: "base32",
        token: req.body.token,
        window: 1,
      });

      if (!verified) {
        const qrCodeDataUrl = await QRCode.toDataURL(
          speakeasy.otpauthURL({ secret, label: "SecureLoginApp", encoding: "base32" })
        );
        return res.status(400).render("setup-2fa", {
          qrCodeDataUrl,
          manualKey: secret,
          errors: [{ msg: "That code didn't match. Please try again." }],
        });
      }

      userModel.setTwoFactorSecret(req.session.userId, secret);
      userModel.enableTwoFactor(req.session.userId);
      delete req.session.pendingSecret;

      req.flash("success", "Two-factor authentication is now enabled on your account.");
      res.redirect("/dashboard");
    } catch (err) {
      // Pass to the central error handler in server.js instead of letting
      // an async error go unhandled (which can crash the whole process).
      next(err);
    }
  }
);

router.post("/disable-2fa", requireAuth, (req, res) => {
  userModel.disableTwoFactor(req.session.userId);
  req.flash("success", "Two-factor authentication has been turned off.");
  res.redirect("/dashboard");
});

// ---------- Logout ----------

router.post("/logout", requireAuth, (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      console.error("Logout error:", err);
    }
    res.clearCookie("connect.sid");
    res.redirect("/login");
  });
});

module.exports = router;
