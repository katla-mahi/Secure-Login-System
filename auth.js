// middleware/auth.js
//
// Small guards used by our routes. requireAuth makes sure someone is
// actually logged in (and, if they have 2FA on, that they finished the
// 2FA step) before they can reach a protected page. requireGuest is the
// opposite - keeps logged-in users away from the login/register pages.

function requireAuth(req, res, next) {
  if (req.session && req.session.userId && !req.session.pendingTwoFactor) {
    return next();
  }
  req.flash("error", "Please log in to continue.");
  return res.redirect("/login");
}

function requireGuest(req, res, next) {
  if (req.session && req.session.userId && !req.session.pendingTwoFactor) {
    return res.redirect("/dashboard");
  }
  return next();
}

module.exports = { requireAuth, requireGuest };
