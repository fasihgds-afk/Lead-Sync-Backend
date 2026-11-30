
function buildLoginOtpEmailHtml({ name, otp }) {
  return `
    <!DOCTYPE html>
    <html>
      <head>
        <meta charset="UTF-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      </head>
      <body style="
        margin: 0;
        padding: 30px;
        background: #f4f6f9;
        font-family: Arial, sans-serif;
      ">
        <div style="
          max-width: 500px;
          margin: auto;
          background: #ffffff;
          padding: 35px;
          border-radius: 10px;
        ">
          <h2 style="color: #172554;">
            LeadSyncFlow Login Verification
          </h2>

          <p>Hello ${escapeHtml(name)},</p>

          <p>
            Use the following verification code to complete
            your login.
          </p>

          <div style="
            background: #eff6ff;
            padding: 20px;
            text-align: center;
            border-radius: 8px;
            margin: 25px 0;
          ">
            <h1 style="
              letter-spacing: 10px;
              color: #1d4ed8;
              margin: 0;
              font-size: 32px;
            ">
              ${otp}
            </h1>
          </div>

          <p>
            This code expires in <strong>10 minutes</strong>.
          </p>

          <p>
            If you did not attempt to log in, you can ignore
            this email and consider changing your password.
          </p>

          <hr style="border: 0; border-top: 1px solid #eee;" />

          <p style="font-size: 12px; color: #777;">
            LeadSyncFlow Security Team
          </p>
        </div>
      </body>
    </html>
  `;
}

function escapeHtml(value) {
  return String(value || "").replace(/[&<>"']/g, function (char) {
    const entities = {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    };

    return entities[char];
  });
}

module.exports = {
  buildLoginOtpEmailHtml,
};
