import "dotenv/config";
import express from "express";
import helmet from "helmet";
import cors from "cors";
import session from "express-session";
import connectPgSimple from "connect-pg-simple";
import cookieParser from "cookie-parser";
import rateLimit from "express-rate-limit";
import pg from "pg";
import argon2 from "argon2";
import nodemailer from "nodemailer";
import { z } from "zod";
import { doubleCsrfProtection, generateToken, newOpaqueToken, sha256 } from "./security.js";

const required = ["DATABASE_URL", "SESSION_SECRET", "FRONTEND_ORIGIN", "RESET_URL"];
for (const key of required) {
  if (!process.env[key]) throw new Error(`Missing required environment variable: ${key}`);
}
if (process.env.NODE_ENV === "production" && process.env.SESSION_SECRET.length < 40) {
  throw new Error("SESSION_SECRET must be at least 40 characters in production.");
}

const app = express();
const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes("localhost") ? false : { rejectUnauthorized: true },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});
const PgSession = connectPgSimple(session);
const isProduction = process.env.NODE_ENV === "production";
const frontendOrigin = process.env.FRONTEND_ORIGIN;

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'none'"],
      baseUri: ["'none'"],
      frameAncestors: ["'none'"],
      formAction: ["'self'"],
      upgradeInsecureRequests: isProduction ? [] : null
    }
  },
  referrerPolicy: { policy: "no-referrer" }
}));
app.use(cors({
  origin: frontendOrigin,
  credentials: true,
  methods: ["GET", "POST"],
  allowedHeaders: ["Content-Type", "X-CSRF-Token"]
}));
app.use(express.json({ limit: "12kb", type: "application/json" }));
app.use(cookieParser());
app.use(session({
  store: new PgSession({
    pool,
    tableName: "user_sessions",
    createTableIfMissing: true,
    pruneSessionInterval: 15 * 60
  }),
  name: "__Host-noor.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    secure: isProduction,
    sameSite: isProduction ? "none" : "lax",
    path: "/",
    maxAge: 1000 * 60 * 60 * 8
  }
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "محاولات كثيرة. حاول مرة أخرى بعد قليل." }
});
const resetLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 4,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "طلبات كثيرة. حاول لاحقاً." }
});

const credentialsSchema = z.object({
  email: z.string().trim().email().max(254).transform(v => v.toLowerCase()),
  password: z.string().min(12).max(128)
});
const emailSchema = z.object({
  email: z.string().trim().email().max(254).transform(v => v.toLowerCase())
});
const resetSchema = z.object({
  token: z.string().min(20).max(200),
  password: z.string().min(12).max(128)
});

function validate(schema) {
  return (req, res, next) => {
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "بيانات غير صالحة." });
    req.validated = parsed.data;
    next();
  };
}
function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: "يجب تسجيل الدخول." });
  next();
}
function mailer() {
  if (!process.env.SMTP_HOST || !process.env.SMTP_USER || !process.env.SMTP_PASS) return null;
  return nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    secure: String(process.env.SMTP_SECURE).toLowerCase() === "true",
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
  });
}

app.get("/health", (_req, res) => res.json({ status: "ok" }));

// Fetch a CSRF token before every state-changing request.
// The token is returned to the frontend and also bound to a CSRF cookie.
app.get("/auth/csrf-token", (req, res) => {
  const token = generateToken(req, res);
  res.set("Cache-Control", "no-store");
  res.json({ csrfToken: token });
});

app.post("/auth/register", authLimiter, doubleCsrfProtection, validate(credentialsSchema), async (req, res, next) => {
  try {
    const passwordHash = await argon2.hash(req.validated.password, {
      type: argon2.argon2id,
      memoryCost: 19456,
      timeCost: 2,
      parallelism: 1
    });
    const result = await pool.query(
      "INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email",
      [req.validated.email, passwordHash]
    );
    req.session.regenerate(err => {
      if (err) return next(err);
      req.session.userId = result.rows[0].id;
      res.status(201).json({ user: result.rows[0] });
    });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "تعذر إنشاء الحساب بهذه البيانات." });
    next(error);
  }
});

app.post("/auth/login", authLimiter, doubleCsrfProtection, validate(credentialsSchema), async (req, res, next) => {
  try {
    const result = await pool.query(
      "SELECT id, email, password_hash FROM users WHERE email = $1 LIMIT 1",
      [req.validated.email]
    );
    const user = result.rows[0];
    const valid = user && await argon2.verify(user.password_hash, req.validated.password);
    if (!valid) return res.status(401).json({ error: "البريد أو كلمة المرور غير صحيحة." });
    req.session.regenerate(err => {
      if (err) return next(err);
      req.session.userId = user.id;
      res.json({ user: { id: user.id, email: user.email } });
    });
  } catch (error) { next(error); }
});

app.get("/auth/me", requireAuth, async (req, res, next) => {
  try {
    const result = await pool.query("SELECT id, email FROM users WHERE id = $1", [req.session.userId]);
    if (!result.rowCount) return res.status(401).json({ error: "الجلسة غير صالحة." });
    res.set("Cache-Control", "no-store").json({ user: result.rows[0] });
  } catch (error) { next(error); }
});

app.post("/auth/logout", doubleCsrfProtection, (req, res, next) => {
  req.session.destroy(err => {
    if (err) return next(err);
    res.clearCookie("__Host-noor.sid", { path: "/", httpOnly: true, secure: isProduction, sameSite: isProduction ? "none" : "lax" });
    res.status(204).end();
  });
});

app.post("/auth/forgot-password", resetLimiter, doubleCsrfProtection, validate(emailSchema), async (req, res, next) => {
  try {
    const result = await pool.query("SELECT id, email FROM users WHERE email = $1", [req.validated.email]);
    if (result.rowCount) {
      const token = newOpaqueToken();
      await pool.query(
        "INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, NOW() + INTERVAL '15 minutes')",
        [result.rows[0].id, sha256(token)]
      );
      const transport = mailer();
      if (transport) {
        const link = `${process.env.RESET_URL}?token=${encodeURIComponent(token)}`;
        await transport.sendMail({
          from: process.env.MAIL_FROM,
          to: result.rows[0].email,
          subject: "إعادة تعيين كلمة مرور نور القرآن",
          text: `استخدم الرابط التالي خلال 15 دقيقة ولمرة واحدة فقط:\n${link}`
        });
      } else {
        console.error("SMTP is not configured; password reset email was not sent.");
      }
    }
    // Do not reveal whether an email address exists.
    res.json({ message: "إذا كان البريد مسجلاً فستصلك تعليمات الاستعادة." });
  } catch (error) { next(error); }
});

app.post("/auth/reset-password", resetLimiter, doubleCsrfProtection, validate(resetSchema), async (req, res, next) => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const tokenHash = sha256(req.validated.token);
    const found = await client.query(
      "SELECT id, user_id FROM password_reset_tokens WHERE token_hash = $1 AND used_at IS NULL AND expires_at > NOW() FOR UPDATE",
      [tokenHash]
    );
    if (!found.rowCount) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "الرابط غير صالح أو انتهت صلاحيته." });
    }
    const passwordHash = await argon2.hash(req.validated.password, { type: argon2.argon2id });
    await client.query("UPDATE users SET password_hash = $1 WHERE id = $2", [passwordHash, found.rows[0].user_id]);
    await client.query("UPDATE password_reset_tokens SET used_at = NOW() WHERE id = $1", [found.rows[0].id]);
    await client.query("DELETE FROM password_reset_tokens WHERE user_id = $1 AND id <> $2", [found.rows[0].user_id, found.rows[0].id]);
    await client.query("COMMIT");
    res.json({ message: "تم تغيير كلمة المرور. سجل الدخول من جديد." });
  } catch (error) {
    await client.query("ROLLBACK");
    next(error);
  } finally { client.release(); }
});

// Same-origin proxy: the browser never receives a configurable upstream API key.
// This Quran data API is public and currently requires no secret key.
app.use("/api/quran", async (req, res, next) => {
  try {
    if (req.method !== "GET") return res.sendStatus(405);
    const path = req.path.replace(/^\/+/, "");
    if (!/^(surah(?:\/[0-9]+(?:\/[a-z0-9-]+)?)?|ayah\/[0-9]+(?:\/[a-z0-9-]+)?|meta)$/.test(path)) {
      return res.status(400).json({ error: "مسار غير مسموح." });
    }
    const upstream = await fetch(`https://api.alquran.cloud/v1/${path}`, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(10000)
    });
    const body = await upstream.text();
    res.status(upstream.status).type("application/json").send(body);
  } catch (error) { next(error); }
});

app.use((err, _req, res, _next) => {
  // Never return stack traces or internal error messages to clients.
  console.error(err);
  if (res.headersSent) return;
  res.status(500).json({ error: "حدث خطأ داخلي. حاول لاحقاً." });
});

const port = Number(process.env.PORT || 3000);
app.listen(port, () => console.log(`Secure API listening on port ${port}`));
