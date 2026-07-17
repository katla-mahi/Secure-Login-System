// routes/dashboard.js
//
// Just the protected home page a user lands on after logging in.

const express = require("express");
const router = express.Router();

const userModel = require("../config/userModel");
const { requireAuth } = require("../middleware/auth");

router.get("/dashboard", requireAuth, (req, res) => {
  const user = userModel.findById(req.session.userId);
  res.render("dashboard", {
    user,
    successMessages: req.flash("success"),
    errorMessages: req.flash("error"),
  });
});

module.exports = router;
