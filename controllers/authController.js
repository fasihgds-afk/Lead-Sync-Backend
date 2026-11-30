
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const { Resend } = require("resend");

const User = require("../models/User");
const LoginChallenge = require("../models/LoginChallenge");

const statusCodes = require("../utils/statusCodes");
const httpError = require("../utils/httpError");
const asyncHandler = require("../middlewares/asyncHandler");
const constants = require("../utils/constants");
const tokenService = require("../utils/tokenService");

const {
  buildForgotPasswordEmailHtml,
} = require("../utils/emailTemplates");

const {
  buildLoginOtpEmailHtml,
} = require("../utils/loginOtpEmailTemplate");

const resend = new Resend(process.env.RESEND_API_KEY);

// OTP configuration
const OTP_EXPIRY_MINUTES = 10;
const OTP_RESEND_SECONDS = 60;

// --------------------------------------------------
// GENERAL HELPERS
// --------------------------------------------------

function safeString(value) {
  if (value === undefined || value === null) return "";
  return String(value).trim();
}

function safeEmail(value) {
  return safeString(value).toLowerCase();
}

function safeLower(value) {
  return safeString(value).toLowerCase();
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email || "");
}

function isAllowedCompanyEmail(email) {
  return String(email || "")
    .toLowerCase()
    .endsWith("@globaldigitsolutions.com");
}

function isInList(value, list) {
  return Array.isArray(list) && list.includes(value);
}

function getSaltRounds() {
  const rounds = parseInt(
    process.env.BCRYPT_SALT_ROUNDS || "10",
    10
  );

  if (isNaN(rounds) || rounds < 8) return 10;
  if (rounds > 14) return 12;

  return rounds;
}

function hashToken(token) {
  return crypto
    .createHash("sha256")
    .update(token)
    .digest("hex");
}

function hashOtp(otp, salt) {
  return crypto
    .createHash("sha256")
    .update(`${salt}:${otp}`)
    .digest("hex");
}

function generateOtp() {
  return crypto.randomInt(0, 1000000)
    .toString()
    .padStart(6, "0");
}

function generateChallengeToken() {
  return crypto.randomBytes(32).toString("hex");
}

function isSuperAdmin(user) {
  return user.role === "Super Admin";
}

function getUserResponse(user) {
  return {
    id: user._id,
    name: user.name,
    email: user.email,
    sex: user.sex,
    department: user.department,
    role: user.role,
    profileImage:
      user.profileImage && user.profileImage.url
        ? user.profileImage.url
        : "",
  };
}

function validateActiveUser(user) {
  return user && user.status === constants.userStatus.APPROVED;
}

// --------------------------------------------------
// SIGNUP VALIDATION
// --------------------------------------------------

function validateSignupInput(body) {
  if (!body) {
    return { ok: false, message: "Invalid request body" };
  }

  const data = {
    name: safeString(body.name),
    email: safeEmail(body.email),
    sex: safeLower(body.sex),
    department: safeString(body.department),
    password: body.password ? String(body.password) : "",
    confirmPassword: body.confirmPassword
      ? String(body.confirmPassword)
      : "",
  };

  if (
    !data.name ||
    !data.email ||
    !data.sex ||
    !data.department ||
    !data.password ||
    !data.confirmPassword
  ) {
    return {
      ok: false,
      message: "All fields are required",
    };
  }

  if (!isValidEmail(data.email)) {
    return { ok: false, message: "Invalid email" };
  }

  if (!isAllowedCompanyEmail(data.email)) {
    return {
      ok: false,
      message: "Only @globaldigitsolutions.com emails are allowed",
    };
  }

  if (!isInList(data.sex, constants.sexOptions)) {
    return { ok: false, message: "Invalid sex value" };
  }

  if (!isInList(data.department, constants.departments)) {
    return { ok: false, message: "Invalid department value" };
  }

  if (data.password.length < 6) {
    return {
      ok: false,
      message: "Password must be at least 6 characters",
    };
  }

  if (data.password !== data.confirmPassword) {
    return {
      ok: false,
      message: "Passwords do not match",
    };
  }

  return { ok: true, data };
}

// --------------------------------------------------
// LOGIN VALIDATION
// --------------------------------------------------

function validateLoginInput(body) {
  if (!body) {
    return { ok: false, message: "Invalid request body" };
  }

  const data = {
    email: safeEmail(body.email),
    password: body.password ? String(body.password) : "",
  };

  if (!data.email || !data.password) {
    return {
      ok: false,
      message: "Email and password are required",
    };
  }

  if (!isValidEmail(data.email)) {
    return { ok: false, message: "Invalid email" };
  }

  if (!isAllowedCompanyEmail(data.email)) {
    return {
      ok: false,
      message: "Only @globaldigitsolutions.com emails are allowed",
    };
  }

  return { ok: true, data };
}

// --------------------------------------------------
// FORGOT PASSWORD VALIDATION
// --------------------------------------------------

function validateForgotPasswordInput(body) {
  if (!body) {
    return { ok: false, message: "Invalid request body" };
  }

  const data = {
    email: safeEmail(body.email),
  };

  if (!data.email) {
    return { ok: false, message: "Email is required" };
  }

  if (!isValidEmail(data.email)) {
    return { ok: false, message: "Invalid email" };
  }

  if (!isAllowedCompanyEmail(data.email)) {
    return {
      ok: false,
      message: "Only @globaldigitsolutions.com emails are allowed",
    };
  }

  return { ok: true, data };
}

// --------------------------------------------------
// RESET PASSWORD VALIDATION
// --------------------------------------------------

function validateResetPasswordInput(body) {
  if (!body) {
    return { ok: false, message: "Invalid request body" };
  }

  const data = {
    password: body.password ? String(body.password) : "",
    confirmPassword: body.confirmPassword
      ? String(body.confirmPassword)
      : "",
  };

  if (!data.password || !data.confirmPassword) {
    return {
      ok: false,
      message: "Password and confirm password are required",
    };
  }

  if (data.password.length < 6) {
    return {
      ok: false,
      message: "Password must be at least 6 characters",
    };
  }

  if (data.password !== data.confirmPassword) {
    return {
      ok: false,
      message: "Passwords do not match",
    };
  }

  return { ok: true, data };
}

// --------------------------------------------------
// PASSWORD RESET TOKEN
// --------------------------------------------------

function createPasswordResetToken() {
  const rawToken = crypto.randomBytes(32).toString("hex");

  const hashedToken = hashToken(rawToken);

  return {
    rawToken,
    hashedToken,
    expiresAt: new Date(Date.now() + 30 * 60 * 1000),
  };
}

// --------------------------------------------------
// CREATE AND SEND LOGIN OTP
// --------------------------------------------------

async function createLoginChallenge(user) {
  if (!process.env.RESEND_API_KEY) {
    throw new Error("RESEND_API_KEY is not configured");
  }

  if (!process.env.EMAIL_FROM) {
    throw new Error("EMAIL_FROM is not configured");
  }

  const otp = generateOtp();
  const challengeToken = generateChallengeToken();
  const otpSalt = crypto.randomBytes(16).toString("hex");

  const now = new Date();

  const challenge = await LoginChallenge.create({
    user: user._id,
    challengeTokenHash: hashToken(challengeToken),
    otpHash: hashOtp(otp, otpSalt),
    otpSalt,
    expiresAt: new Date(
      now.getTime() + OTP_EXPIRY_MINUTES * 60 * 1000
    ),
    resendAvailableAt: new Date(
      now.getTime() + OTP_RESEND_SECONDS * 1000
    ),
  });

  try {
    const html = buildLoginOtpEmailHtml({
      name: user.name,
      otp,
    });

    const result = await resend.emails.send({
      from: process.env.EMAIL_FROM,
      to: user.email,
      subject: "Your LeadSyncFlow login verification code",
      html,
    });

    if (result && result.error) {
      throw new Error("Email provider rejected the OTP email");
    }
  } catch (error) {
    await LoginChallenge.deleteOne({ _id: challenge._id });
    throw error;
  }

  return {
    challengeToken,
    expiresIn: OTP_EXPIRY_MINUTES * 60,
    resendAfter: OTP_RESEND_SECONDS,
  };
}

// --------------------------------------------------
// SIGNUP
// --------------------------------------------------

const signup = asyncHandler(async function (req, res, next) {
  const validation = validateSignupInput(req.body);

  if (!validation.ok) {
    return next(
      httpError(statusCodes.BAD_REQUEST, validation.message)
    );
  }

  const data = validation.data;

  const existing = await User.findOne({
    email: data.email,
  }).select("_id");

  if (existing) {
    return next(
      httpError(statusCodes.CONFLICT, "Email already registered")
    );
  }

  const passwordHash = await bcrypt.hash(
    data.password,
    getSaltRounds()
  );

  const user = await User.create({
    name: data.name,
    email: data.email,
    sex: data.sex,
    department: data.department,
    status: constants.userStatus.PENDING,
    passwordHash,
    profileImage: {
      url: "",
      publicId: "",
    },
  });

  return res.status(statusCodes.CREATED).json({
    success: true,
    message: "Signup request submitted. Waiting for approval.",
    user: {
      id: user._id,
      name: user.name,
      email: user.email,
      status: user.status,
    },
  });
});

// --------------------------------------------------
// LOGIN
// POST /api/auth/login
//
// Super Admin: Direct login
// All other approved roles: Email OTP required
// --------------------------------------------------

const login = asyncHandler(async function (req, res, next) {
  const validation = validateLoginInput(req.body);

  if (!validation.ok) {
    return next(
      httpError(statusCodes.BAD_REQUEST, validation.message)
    );
  }

  const data = validation.data;

  const user = await User.findOne({
    email: data.email,
  }).select(
    "name email passwordHash status role department sex profileImage"
  );

  if (!user) {
    return next(
      httpError(statusCodes.UNAUTHORIZED, "Invalid credentials")
    );
  }

  if (!validateActiveUser(user)) {
    return next(
      httpError(
        statusCodes.FORBIDDEN,
        "Your account is not approved or has been blocked"
      )
    );
  }

  const passwordMatches = await bcrypt.compare(
    data.password,
    user.passwordHash
  );

  if (!passwordMatches) {
    return next(
      httpError(statusCodes.UNAUTHORIZED, "Invalid credentials")
    );
  }

  // Super Admin is excluded from 2FA.
  if (isSuperAdmin(user)) {
    const token = tokenService.signAuthToken(user._id);

    return res.status(statusCodes.OK).json({
      success: true,
      requiresTwoFactor: false,
      message: "Login successful",
      token,
      expiresIn: process.env.JWT_EXPIRES_IN || "12h",
      user: getUserResponse(user),
    });
  }

  // Every other role must verify a fresh OTP.
  try {
    const challenge = await createLoginChallenge(user);

    return res.status(statusCodes.OK).json({
      success: true,
      requiresTwoFactor: true,
      message: "Verification code sent to your registered email",
      challengeToken: challenge.challengeToken,
      expiresIn: challenge.expiresIn,
      resendAfter: challenge.resendAfter,
      email: user.email,
    });
  } catch (error) {
    console.error("Login OTP email error:", error);

    return next(
      httpError(
        statusCodes.INTERNAL_SERVER_ERROR,
        "Unable to send login verification code. Please try again."
      )
    );
  }
});

// --------------------------------------------------
// VERIFY LOGIN OTP
// POST /api/auth/verify-login-otp
//
// Body:
// {
//   "challengeToken": "...",
//   "otp": "123456"
// }
// --------------------------------------------------

const verifyLoginOtp = asyncHandler(async function (req, res, next) {
  const challengeToken = safeString(
    req.body && req.body.challengeToken
  );

  const otp = safeString(req.body && req.body.otp);

  if (!challengeToken || !otp) {
    return next(
      httpError(
        statusCodes.BAD_REQUEST,
        "Challenge token and OTP are required"
      )
    );
  }

  if (!/^\d{6}$/.test(otp)) {
    return next(
      httpError(
        statusCodes.BAD_REQUEST,
        "OTP must contain exactly 6 digits"
      )
    );
  }

  if (!/^[a-f0-9]{64}$/i.test(challengeToken)) {
    return next(
      httpError(statusCodes.UNAUTHORIZED, "Invalid login challenge")
    );
  }

  const challenge = await LoginChallenge.findOne({
    challengeTokenHash: hashToken(challengeToken),
    expiresAt: { $gt: new Date() },
  });

  if (!challenge) {
    return next(
      httpError(
        statusCodes.UNAUTHORIZED,
        "Invalid or expired login verification session"
      )
    );
  }

  const submittedOtpHash = hashOtp(otp, challenge.otpSalt);

  const submittedBuffer = Buffer.from(submittedOtpHash, "hex");
  const storedBuffer = Buffer.from(challenge.otpHash, "hex");

  const otpMatches =
    submittedBuffer.length === storedBuffer.length &&
    crypto.timingSafeEqual(submittedBuffer, storedBuffer);

  if (!otpMatches) {
    return next(
      httpError(
        statusCodes.UNAUTHORIZED,
        "Incorrect verification code"
      )
    );
  }

  // Atomically consume the challenge.
  // This prevents the same OTP session from being reused.
  const consumedChallenge = await LoginChallenge.findOneAndDelete({
    _id: challenge._id,
    challengeTokenHash: hashToken(challengeToken),
    otpHash: submittedOtpHash,
    expiresAt: { $gt: new Date() },
  });

  if (!consumedChallenge) {
    return next(
      httpError(
        statusCodes.UNAUTHORIZED,
        "Verification session has already been used or expired"
      )
    );
  }

  // Recheck account status immediately before issuing JWT.
  const user = await User.findById(challenge.user).select(
    "name email status role department sex profileImage"
  );

  if (!validateActiveUser(user)) {
    return next(
      httpError(
        statusCodes.FORBIDDEN,
        "Your account is not approved or has been blocked"
      )
    );
  }

  // Defensive check: Super Admin must not use the OTP flow.
  if (isSuperAdmin(user)) {
    return next(
      httpError(
        statusCodes.BAD_REQUEST,
        "Super Admin accounts do not use OTP verification"
      )
    );
  }

  const token = tokenService.signAuthToken(user._id);

  return res.status(statusCodes.OK).json({
    success: true,
    message: "Login verified successfully",
    token,
    expiresIn: process.env.JWT_EXPIRES_IN || "12h",
    user: getUserResponse(user),
  });
});

// --------------------------------------------------
// RESEND LOGIN OTP
// POST /api/auth/resend-login-otp
//
// Body:
// {
//   "challengeToken": "..."
// }
// --------------------------------------------------

const resendLoginOtp = asyncHandler(async function (req, res, next) {
  const challengeToken = safeString(
    req.body && req.body.challengeToken
  );

  if (!challengeToken) {
    return next(
      httpError(statusCodes.BAD_REQUEST, "Challenge token is required")
    );
  }

  if (!/^[a-f0-9]{64}$/i.test(challengeToken)) {
    return next(
      httpError(statusCodes.UNAUTHORIZED, "Invalid login challenge")
    );
  }

  const challenge = await LoginChallenge.findOne({
    challengeTokenHash: hashToken(challengeToken),
    expiresAt: { $gt: new Date() },
  });

  if (!challenge) {
    return next(
      httpError(
        statusCodes.UNAUTHORIZED,
        "Invalid or expired login verification session. Please log in again."
      )
    );
  }

  const now = new Date();

  if (challenge.resendAvailableAt > now) {
    const remainingSeconds = Math.ceil(
      (challenge.resendAvailableAt.getTime() - now.getTime()) / 1000
    );

    return res.status(statusCodes.TOO_MANY_REQUESTS || 429).json({
      success: false,
      message: `Please wait ${remainingSeconds} seconds before requesting another code`,
      retryAfter: remainingSeconds,
    });
  }

  const user = await User.findById(challenge.user).select(
    "name email status role"
  );

  if (!validateActiveUser(user) || isSuperAdmin(user)) {
    await LoginChallenge.deleteOne({ _id: challenge._id });

    return next(
      httpError(
        statusCodes.FORBIDDEN,
        "Account is not eligible for OTP verification"
      )
    );
  }

  const otp = generateOtp();
  const otpSalt = crypto.randomBytes(16).toString("hex");

  const newExpiry = new Date(
    now.getTime() + OTP_EXPIRY_MINUTES * 60 * 1000
  );

  const newResendTime = new Date(
    now.getTime() + OTP_RESEND_SECONDS * 1000
  );

  // Rotate OTP and salt. Previous OTP becomes invalid.
  const updatedChallenge = await LoginChallenge.findOneAndUpdate(
    {
      _id: challenge._id,
      expiresAt: { $gt: now },
      resendAvailableAt: { $lte: now },
    },
    {
      $set: {
        otpHash: hashOtp(otp, otpSalt),
        otpSalt,
        expiresAt: newExpiry,
        resendAvailableAt: newResendTime,
      },
    },
    { new: true }
  );

  if (!updatedChallenge) {
    return next(
      httpError(
        statusCodes.TOO_MANY_REQUESTS || 429,
        "Please wait before requesting another code"
      )
    );
  }

  try {
    const html = buildLoginOtpEmailHtml({
      name: user.name,
      otp,
    });

    const result = await resend.emails.send({
      from: process.env.EMAIL_FROM,
      to: user.email,
      subject: "Your new LeadSyncFlow login verification code",
      html,
    });

    if (result && result.error) {
      throw new Error("Email provider rejected the OTP email");
    }
  } catch (error) {
    console.error("Resend OTP email error:", error);

    // Invalidate the challenge if delivery fails.
    await LoginChallenge.deleteOne({
      _id: updatedChallenge._id,
    });

    return next(
      httpError(
        statusCodes.INTERNAL_SERVER_ERROR,
        "Unable to resend verification code. Please log in again."
      )
    );
  }

  return res.status(statusCodes.OK).json({
    success: true,
    message: "A new verification code has been sent",
    expiresIn: OTP_EXPIRY_MINUTES * 60,
    resendAfter: OTP_RESEND_SECONDS,
  });
});

// --------------------------------------------------
// FORGOT PASSWORD
// Existing functionality preserved
// --------------------------------------------------

const forgotPassword = asyncHandler(async function (req, res, next) {
  const validation = validateForgotPasswordInput(req.body);

  if (!validation.ok) {
    return next(
      httpError(statusCodes.BAD_REQUEST, validation.message)
    );
  }

  const data = validation.data;

  const genericResponse = {
    success: true,
    message: "If an account exists, an email has been sent",
  };

  const user = await User.findOne({
    email: data.email,
  }).select(
    "_id name email status passwordResetToken passwordResetExpiresAt"
  );

  if (!user) {
    return res.status(statusCodes.OK).json(genericResponse);
  }

  if (!process.env.APP_BASE_URL) {
    return next(
      httpError(
        statusCodes.INTERNAL_SERVER_ERROR,
        "APP_BASE_URL is not set"
      )
    );
  }

  if (!process.env.EMAIL_FROM || !process.env.RESEND_API_KEY) {
    return next(
      httpError(
        statusCodes.INTERNAL_SERVER_ERROR,
        "Email configuration is missing"
      )
    );
  }

  const tokenData = createPasswordResetToken();

  user.passwordResetToken = tokenData.hashedToken;
  user.passwordResetExpiresAt = tokenData.expiresAt;

  await user.save({ validateBeforeSave: false });

  const baseUrl = safeString(process.env.APP_BASE_URL)
    .replace(/\/+$/, "");

  const resetUrl = `${baseUrl}/reset-password/${tokenData.rawToken}`;

  const html = buildForgotPasswordEmailHtml({
    name: user.name,
    resetUrl,
  });

  try {
    const result = await resend.emails.send({
      from: process.env.EMAIL_FROM,
      to: user.email,
      subject: "Reset your LeadSyncFlow password",
      html,
    });

    if (result && result.error) {
      throw new Error("Email provider rejected reset email");
    }
  } catch (error) {
    user.passwordResetToken = null;
    user.passwordResetExpiresAt = null;

    await user.save({ validateBeforeSave: false });

    console.error("Forgot password email error:", error);

    return next(
      httpError(
        statusCodes.INTERNAL_SERVER_ERROR,
        "Failed to send reset email"
      )
    );
  }

  return res.status(statusCodes.OK).json(genericResponse);
});

// --------------------------------------------------
// RESET PASSWORD
// Existing functionality preserved
// --------------------------------------------------

const resetPassword = asyncHandler(async function (req, res, next) {
  const rawToken = safeString(req.params.token);

  if (!rawToken) {
    return next(
      httpError(statusCodes.BAD_REQUEST, "Reset token is required")
    );
  }

  const validation = validateResetPasswordInput(req.body);

  if (!validation.ok) {
    return next(
      httpError(statusCodes.BAD_REQUEST, validation.message)
    );
  }

  const data = validation.data;
  const hashedToken = hashToken(rawToken);

  const user = await User.findOne({
    passwordResetToken: hashedToken,
    passwordResetExpiresAt: { $gt: new Date() },
  }).select(
    "+passwordResetToken +passwordResetExpiresAt passwordHash"
  );

  if (!user) {
    return next(
      httpError(
        statusCodes.BAD_REQUEST,
        "Invalid or expired reset token"
      )
    );
  }

  const newPasswordHash = await bcrypt.hash(
    data.password,
    getSaltRounds()
  );

  user.passwordHash = newPasswordHash;
  user.passwordResetToken = null;
  user.passwordResetExpiresAt = null;

  await user.save({ validateBeforeSave: false });

  // Invalidate outstanding login challenges after password reset.
  await LoginChallenge.deleteMany({ user: user._id });

  return res.status(statusCodes.OK).json({
    success: true,
    message: "Password reset successful",
  });
});

// --------------------------------------------------
// LOGOUT
// --------------------------------------------------

const logout = asyncHandler(async function (req, res) {
  return res.status(statusCodes.OK).json({
    success: true,
    message: "Logged out",
  });
});

// --------------------------------------------------
// EXPORTS
// --------------------------------------------------

module.exports = {
  signup,
  login,
  verifyLoginOtp,
  resendLoginOtp,
  logout,
  forgotPassword,
  resetPassword,
};
