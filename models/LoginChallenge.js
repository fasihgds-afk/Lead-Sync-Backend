
const mongoose = require("mongoose");

const LoginChallengeSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },

    challengeTokenHash: {
      type: String,
      required: true,
      unique: true,
    },

    otpHash: {
      type: String,
      required: true,
    },

    otpSalt: {
      type: String,
      required: true,
    },

    expiresAt: {
      type: Date,
      required: true,
    },

    resendAvailableAt: {
      type: Date,
      required: true,
    },
  },
  { timestamps: true }
);

// MongoDB automatically removes expired challenges.
// API handlers also check expiresAt directly.
LoginChallengeSchema.index(
  { expiresAt: 1 },
  { expireAfterSeconds: 0 }
);

module.exports = mongoose.model(
  "LoginChallenge",
  LoginChallengeSchema
);
