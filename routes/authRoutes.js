
const express = require("express");
const router = express.Router();

const authController = require("../controllers/authController");

// Signup
router.post("/signup", authController.signup);

// Login - password verification
router.post("/login", authController.login);

// Two-factor authentication
router.post(
  "/verify-login-otp",
  authController.verifyLoginOtp
);

router.post(
  "/resend-login-otp",
  authController.resendLoginOtp
);

// Logout
router.post("/logout", authController.logout);

// Forgot password
router.post(
  "/forgot-password",
  authController.forgotPassword
);

// Reset password
router.post(
  "/reset-password/:token",
  authController.resetPassword
);

module.exports = router;
