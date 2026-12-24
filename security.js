import crypto from "node:crypto";
import { doubleCsrf } from "csrf-csrf";

export const { generateToken, doubleCsrfProtection } = doubleCsrf({
  getSecret: () => process.env.SESSION_SECRET,
  getSessionIdentifier: (req) => req.sessionID || "anonymous",
  cookieName: "__Host-csrf",
  cookieOptions: {
    httpOnly: false,
    sameSite: "none",
    secure: true,
    path: "/"
  },
  size: 64,
  ignoredMethods: ["GET", "HEAD", "OPTIONS"],
  getTokenFromRequest: (req) => req.headers["x-csrf-token"]
});

export function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

export function newOpaqueToken() {
  return crypto.randomBytes(32).toString("base64url");
}
