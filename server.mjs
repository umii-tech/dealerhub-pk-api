// backend/src/index.ts
import express from "express";
import helmet from "helmet";
import cors from "cors";

// backend/src/config.ts
import "dotenv/config";
function env(name, fallback = "") {
  const v = process.env[name];
  return v === void 0 || v === "" ? fallback : v;
}
function intEnv(name, fallback) {
  const n = Number.parseInt(env(name, ""), 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}
function boolEnv(name, fallback) {
  const v = env(name).toLowerCase();
  if (v === "true" || v === "1") return true;
  if (v === "false" || v === "0") return false;
  return fallback;
}
var firebaseServiceAccountRaw = env("FIREBASE_SERVICE_ACCOUNT").trim();
var firebaseServiceAccount = null;
if (firebaseServiceAccountRaw) {
  try {
    firebaseServiceAccount = JSON.parse(firebaseServiceAccountRaw);
  } catch {
    firebaseServiceAccount = null;
  }
}
var config = {
  env: env("NODE_ENV", "development"),
  isProd: env("NODE_ENV", "development") === "production",
  port: intEnv("PORT", 4e3),
  databaseUrl: env("DATABASE_URL").trim(),
  firebaseServiceAccount,
  firebaseProjectId: env("FIREBASE_PROJECT_ID", "dealerhub-pk").trim(),
  // Stage 2: admin role is granted by the SERVER when the cryptographically
  // verified Firebase email matches one of these addresses. Never a client
  // claim, never stored in a client-readable token. (Owner: umiiitstudio@gmail.com)
  adminEmails: new Set(
    env("ADMIN_EMAILS").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean)
  ),
  corsOrigins: env("CORS_ORIGINS").split(",").map((s) => s.trim()).filter(Boolean),
  allowCapacitorOrigin: boolEnv("ALLOW_CAPACITOR_ORIGIN", true),
  rateLimit: {
    windowMin: intEnv("RATE_LIMIT_WINDOW_MIN", 15),
    max: intEnv("RATE_LIMIT_MAX", 300),
    authMax: intEnv("RATE_LIMIT_AUTH_MAX", 20),
    uploadMax: intEnv("RATE_LIMIT_UPLOAD_MAX", 6)
  }
};
var capabilities = {
  database: config.databaseUrl.length > 0,
  adminEmailsConfigured: config.adminEmails.size > 0,
  firebaseAdmin: firebaseServiceAccount !== null || // Project-id-only mode can still verify ID tokens against public certs.
  config.firebaseProjectId.length > 0,
  firebaseAdminFull: firebaseServiceAccount !== null
};

// backend/src/firebase.ts
import admin from "firebase-admin";
import { createRemoteJWKSet, jwtVerify } from "jose";

// backend/src/errors.ts
var ApiError = class extends Error {
  status;
  code;
  details;
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
};
var asyncHandler = (fn) => (req, res, next) => {
  fn(req, res, next).catch(next);
};
function errorMiddleware(err, _req, res, _next) {
  if (err instanceof ApiError) {
    res.status(err.status).json({ error: err.code, message: err.message, details: err.details });
    return;
  }
  console.error("[api] unhandled error:", err);
  res.status(500).json({
    error: "internal_error",
    message: "An unexpected error occurred. Please try again."
  });
}

// backend/src/firebase.ts
var initialized = false;
var initError = null;
var fullMode = false;
var JWKS_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
var jwks = null;
function initFirebase() {
  if (initialized) return;
  try {
    if (config.firebaseServiceAccount) {
      admin.initializeApp({
        credential: admin.credential.cert(config.firebaseServiceAccount)
      });
      fullMode = true;
      console.log("[firebase] initialized with service account (full admin)");
    } else if (config.firebaseProjectId) {
      jwks = createRemoteJWKSet(new URL(JWKS_URL));
      console.log(
        `[firebase] verification-only mode (${config.firebaseProjectId}) \u2014 ID tokens verified against Google's public keys; set FIREBASE_SERVICE_ACCOUNT for FCM + revocation checks`
      );
    } else {
      initError = "Firebase is not configured (no FIREBASE_SERVICE_ACCOUNT / FIREBASE_PROJECT_ID).";
      console.warn(`[firebase] ${initError}`);
    }
    initialized = true;
  } catch (e) {
    initError = e instanceof Error ? e.message : String(e);
    console.error("[firebase] initialization failed:", initError);
    initialized = true;
  }
}
async function verifyIdToken(token) {
  if (!capabilities.firebaseAdmin) {
    throw new ApiError(
      503,
      "auth_not_configured",
      "Server-side Firebase authentication is not configured yet (owner must set FIREBASE_SERVICE_ACCOUNT or FIREBASE_PROJECT_ID in the backend hosting env vars)."
    );
  }
  if (initError) {
    throw new ApiError(503, "auth_not_configured", `Firebase failed to initialize: ${initError}`);
  }
  const pid = config.firebaseProjectId;
  try {
    if (fullMode) {
      const d = await admin.auth().verifyIdToken(token, true);
      return {
        uid: d.uid,
        email: d.email ?? null,
        emailVerified: d.email_verified === true,
        signInProvider: d.firebase?.sign_in_provider ?? null,
        name: d.name ?? null,
        picture: d.picture ?? null
      };
    }
    const { payload } = await jwtVerify(token, jwks, {
      issuer: [`https://securetoken.google.com/${pid}`, "accounts.google.com"],
      audience: pid,
      clockTolerance: 60
    });
    const claims = payload;
    return {
      uid: String(claims.user_id ?? claims.sub ?? ""),
      email: typeof claims.email === "string" ? claims.email : null,
      emailVerified: claims.email_verified === true,
      signInProvider: claims.firebase?.sign_in_provider ?? null,
      name: typeof claims.name === "string" ? claims.name : null,
      picture: typeof claims.picture === "string" ? claims.picture : null
    };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    throw new ApiError(401, "invalid_token", `Authentication failed: ${msg}`);
  }
}

// backend/src/middleware/rateLimit.ts
import rateLimit from "express-rate-limit";
var windowMs = config.rateLimit.windowMin * 6e4;
var apiLimiter = rateLimit({
  windowMs,
  limit: config.rateLimit.max,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: {
    error: "rate_limited",
    message: "Too many requests. Please slow down and try again later."
  }
});
var authLimiter = rateLimit({
  windowMs,
  limit: config.rateLimit.authMax,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: {
    error: "rate_limited",
    message: "Too many authentication attempts. Try again later."
  }
});
var writeLimiter = rateLimit({
  windowMs,
  limit: 60,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: {
    error: "rate_limited",
    message: "Too many actions in a short time. Please wait a bit."
  }
});
var uploadLimiter = rateLimit({
  windowMs: 60 * 6e4,
  // 1 hour
  limit: config.rateLimit.uploadMax,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  // Applied ONLY on POST /verifications/submissions, after requireAuth, so
  // the key is the signed-in profile. GET status checks are never limited.
  keyGenerator: (req) => req.user?.profile?.id ?? `ip:${req.ip}`,
  validate: { keyGeneratorIpFallback: false },
  message: {
    error: "rate_limited",
    message: "Too many verification submissions. Please try again after one hour."
  }
});

// backend/src/routes/health.ts
import { Router } from "express";

// backend/src/db.ts
import { Pool } from "pg";
var pool = null;
function sslOptions(url) {
  return /localhost|127\.0\.0\.1|::1/.test(url) ? void 0 : { rejectUnauthorized: false };
}
function dbPool() {
  if (!config.databaseUrl) {
    throw new ApiError(
      503,
      "database_not_configured",
      "The database is not configured on this server yet (DATABASE_URL env var missing). No data can be served or stored until the owner sets it. This is never faked."
    );
  }
  if (!pool) {
    pool = new Pool({
      connectionString: config.databaseUrl,
      ssl: sslOptions(config.databaseUrl),
      max: 3,
      idleTimeoutMillis: 1e4,
      connectionTimeoutMillis: 5e3,
      keepAlive: true
    });
    pool.on("error", (e) => console.error("[db] idle client error:", e.message));
  }
  return pool;
}
async function query(sql, params = []) {
  const r = await dbPool().query(sql, params);
  return r.rows;
}
async function withTransaction(fn) {
  const client = await dbPool().connect();
  try {
    await client.query("BEGIN");
    const wrapped = async (sql, params = []) => {
      const r = await client.query(sql, params);
      return r.rows;
    };
    const out = await fn(wrapped);
    await client.query("COMMIT");
    return out;
  } catch (e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}

// backend/src/routes/health.ts
var VERSION = "0.2.0";
var healthCache = { at: 0, database: "not_configured", detail: void 0 };
async function report() {
  // Cache the DB probe for 30s: health checks must stay fast and must not
  // wake/queue on the database on every ping.
  if (Date.now() - healthCache.at > 3e4) {
    let database = "not_configured";
    let detail;
    if (capabilities.database) {
      try {
        await query("SELECT 1");
        database = "ok";
      } catch (e) {
        database = "error";
        detail = e instanceof Error ? e.message : String(e);
      }
    }
    healthCache = { at: Date.now(), database, detail };
  }
  const { database, detail } = healthCache;
  return {
    status: database === "ok" && capabilities.firebaseAdmin ? "ok" : "degraded",
    version: VERSION,
    uptimeSec: Math.floor(process.uptime()),
    capabilities: {
      database: capabilities.database,
      adminEmailsConfigured: capabilities.adminEmailsConfigured,
      firebaseAdmin: capabilities.firebaseAdmin,
      firebaseAdminFull: capabilities.firebaseAdminFull
    },
    checks: { database, detail }
  };
}
var healthRouter = Router();
healthRouter.get("/healthz", async (_req, res) => {
  res.status(200).json(await report());
});

// backend/src/routes/v1/auth.ts
import { Router as Router2 } from "express";
import { z } from "zod";

// backend/src/middleware/auth.ts
async function requireAuth(req, _res, next) {
  try {
    const header = req.headers.authorization ?? "";
    const m = /^Bearer\s+(.+)$/.exec(header);
    if (!m) {
      throw new ApiError(401, "missing_token", "Missing Bearer token. Sign in first (Firebase ID token).");
    }
    const user = await verifyIdToken(m[1]);
    const rows = await query(
      "SELECT * FROM profiles WHERE firebase_uid = $1 LIMIT 1",
      [user.uid]
    );
    let profile = rows[0];
    if (!profile) {
      const created = await query(
        `INSERT INTO profiles (firebase_uid, display_name, email, avatar_url)
         VALUES ($1, $2, $3, $4)
         RETURNING *`,
        [user.uid, user.name, user.email, user.picture]
      );
      profile = created[0];
    }
    if (profile.status === "suspended") {
      const until = profile.suspended_until ? new Date(profile.suspended_until) : null;
      if (until && until.getTime() <= Date.now()) {
        // Temporary block expired: auto-reactivate.
        await query(
          "UPDATE profiles SET status='active', suspended_reason=NULL, suspended_until=NULL, updated_at=now() WHERE id=$1",
          [profile.id]
        );
        profile = { ...profile, status: "active", suspended_reason: null, suspended_until: null };
      } else {
        throw new ApiError(
          403,
          "account_suspended",
          until
            ? `Your account is temporarily blocked until ${until.toISOString().slice(0, 10)}. Reason: ${profile.suspended_reason ?? "policy violation"}.`
            : `Your account is blocked. Reason: ${profile.suspended_reason ?? "policy violation"}. Contact the admin to appeal.`
        );
      }
    }
    if (envAdmin(user.email ?? profile.email, user.emailVerified)) {
      profile = { ...profile, role: "admin" };
    }
    req.user = { ...user, profile };
    next();
  } catch (e) {
    next(e);
  }
}
// Guest read-only: no Bearer -> req.user=null; Bearer present -> full requireAuth.
async function optionalAuth(req, res, next) {
  if (!/^Bearer\s+.+$/.test(req.headers.authorization ?? "")) { req.user = null; return next(); }
  return requireAuth(req, res, next);
}
function envAdmin(email, emailVerified) {
  if (!email || !emailVerified) return false;
  return config.adminEmails.has(email.trim().toLowerCase());
}
// Email/password accounts must click the Firebase verification link before
// CNIC submission or community writes. Google accounts arrive verified;
// admins/founding owner are never blocked by this gate. Station
// registration/profile save stays allowed so onboarding can continue.
function requireEmailVerified(req, _res, next) {
  if (!req.user) return next(new ApiError(401, "missing_token", "Authentication required."));
  if (req.user.emailVerified || req.user.signInProvider === "google.com" || req.user.profile?.role === "admin") return next();
  return next(new ApiError(403, "email_verification_required", "Verify your email first. Open the verification link sent to your inbox (check spam too), then tap I have verified, refresh."));
}
function requireRole(...allowed) {
  return (req, _res, next) => {
    if (!req.user) return next(new ApiError(401, "missing_token", "Authentication required."));
    if (!allowed.includes(req.user.profile.role)) {
      throw new ApiError(403, "forbidden", "You do not have permission to do this.");
    }
    next();
  };
}

// backend/src/middleware/validate.ts
function validateBody(schema) {
  return (req, _res, next) => {
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      throw new ApiError(400, "validation_error", "Invalid request body.", parsed.error.flatten());
    }
    req.body = parsed.data;
    next();
  };
}
function validateQuery(schema) {
  return (req, _res, next) => {
    const parsed = schema.safeParse(req.query);
    if (!parsed.success) {
      throw new ApiError(400, "validation_error", "Invalid query parameters.", parsed.error.flatten());
    }
    Object.assign(req.query, parsed.data);
    next();
  };
}

// backend/src/routes/v1/auth.ts
var registrationSchema = z.object({
  displayName: z.string().trim().min(2).max(80).optional(),
  phone: z.string().trim().transform((v) => {
    let d = v.replace(/\D+/g, "");
    if (d.startsWith("0092")) d = d.slice(4);
    else if (d.startsWith("92") && d.length === 12) d = d.slice(2);
    if (d.length === 10 && d.startsWith("3")) d = "0" + d;
    return d;
  }).refine((d) => /^03\d{9}$/.test(d), "Enter a valid Pakistani mobile number, for example 0300-1234567").optional(),
  accountType: z.enum(["dealer", "manager", "cng", "lubricant", "supplier"]).optional(),
  province: z.string().trim().min(2).max(40).optional(),
  district: z.string().trim().min(2).max(40).optional(),
  businessName: z.string().trim().min(2).max(120).optional(),
  companyName: z.string().trim().max(120).optional(),
  stationAddress: z.string().trim().max(200).optional()
}).strict();
var authRouter = Router2();
authRouter.post(
  "/me",
  requireAuth,
  validateBody(registrationSchema),
  asyncHandler(async (req, res) => {
    const user = req.user;
    const body = req.body;
    if (body.displayName || body.phone || body.province || body.district || body.accountType) {
      await query(
        `UPDATE profiles SET
           display_name = COALESCE(NULLIF($1, ''), display_name),
           phone = COALESCE(NULLIF($2, ''), phone),
           province = COALESCE(NULLIF($3, ''), province),
           district = COALESCE(NULLIF($4, ''), district),
           account_type = COALESCE($5, account_type),
           updated_at = now()
         WHERE id = $6`,
        [
          body.displayName ?? null,
          body.phone ?? null,
          body.province ?? null,
          body.district ?? null,
          body.accountType ?? null,
          user.profile.id
        ]
      );
    }
    if (body.businessName || body.companyName || body.stationAddress) {
      await withTransaction(async (q) => {
        const existing = await q(
          "SELECT id FROM businesses WHERE owner_id = $1 ORDER BY created_at LIMIT 1",
          [user.profile.id]
        );
        if (existing.length > 0) {
          // Update the dealer's own station details. verification_level,
          // verified_at, status and role are server-controlled and are
          // never touched here.
          await q(
            `UPDATE businesses SET
               name = COALESCE(NULLIF($2, ''), name),
               company = COALESCE(NULLIF($3, ''), company),
               category = COALESCE($4, category),
               province = COALESCE(NULLIF($5, ''), province),
               district = COALESCE(NULLIF($6, ''), district),
               address = COALESCE(NULLIF($7, ''), address),
               contact_phone = COALESCE(NULLIF($8, ''), contact_phone),
               updated_at = now()
             WHERE id = $1 AND owner_id = $9`,
            [
              existing[0].id,
              body.businessName ?? null,
              body.companyName ?? null,
              body.accountType ?? null,
              body.province ?? null,
              body.district ?? null,
              body.stationAddress ?? null,
              body.phone ?? null,
              user.profile.id
            ]
          );
        } else if (body.businessName) {
          const biz = await q(
            `INSERT INTO businesses
               (owner_id, name, company, category, province, district, address, contact_phone)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
             RETURNING id`,
            [
              user.profile.id,
              body.businessName,
              body.companyName ?? null,
              body.accountType ?? "dealer",
              body.province ?? "",
              body.district ?? "",
              body.stationAddress ?? null,
              body.phone ?? null
            ]
          );
          await q(
            `INSERT INTO business_members (business_id, profile_id, role_in_business)
             VALUES ($1,$2,'owner') ON CONFLICT DO NOTHING`,
            [biz[0].id, user.profile.id]
          );
        }
      });
    }
    const [profileRows, businessRows, membershipRows] = await Promise.all([
      query("SELECT * FROM profiles WHERE id = $1", [user.profile.id]),
      query(
        `SELECT id, name, company, category, province, district, address, verification_level,
                  featured_until, status, created_at
           FROM businesses WHERE owner_id = $1 ORDER BY created_at LIMIT 1`,
        [user.profile.id]
      ),
      query(
        `SELECT m.id, p.code AS plan_code, p.name AS plan_name, m.status, m.expires_at, m.grace_until
           FROM memberships m JOIN membership_plans p ON p.id = m.plan_id
           WHERE m.profile_id = $1 AND m.status IN ('active','grace')
           ORDER BY m.expires_at DESC NULLS LAST LIMIT 1`,
        [user.profile.id]
      )
    ]);
    const profile = profileRows[0];
    const business = businessRows[0];
    const membership = membershipRows[0];
    res.json({
      user: {
        uid: user.uid,
        email: user.email,
        emailVerified: user.emailVerified
      },
      profile: {
        id: profile.id,
        displayName: profile.display_name,
        email: profile.email,
        phone: profile.phone,
        accountType: profile.account_type,
        role: user.profile.role,
        // effective, server-controlled (ADMIN_EMAILS grants apply here)
        status: profile.status,
        // server-controlled
        suspendedReason: profile.suspended_reason ?? null,
        lang: profile.lang,
        avatarUrl: profile.avatar_url,
        province: profile.province,
        district: profile.district,
        createdAt: profile.created_at
      },
      business: business ?? null,
      membership: membership ?? { status: "none" }
    });
  })
);

// backend/src/routes/v1/profiles.ts
import { Router as Router3 } from "express";
import { z as z2 } from "zod";
var updateSchema = z2.object({
  displayName: z2.string().trim().min(2).max(80).optional(),
  phone: z2.string().trim().max(20).optional(),
  lang: z2.enum(["en", "roman", "ur"]).optional(),
  province: z2.string().trim().max(40).optional(),
  district: z2.string().trim().max(40).optional(),
  avatarUrl: z2.string().url().max(500).optional()
}).strict();
var profilesRouter = Router3();
profilesRouter.get(
  "/me",
  requireAuth,
  asyncHandler(async (req, res) => {
    const p = (await query("SELECT * FROM profiles WHERE id = $1", [req.user.profile.id]))[0];
    res.json({
      id: p.id,
      displayName: p.display_name,
      email: p.email,
      phone: p.phone,
      accountType: p.account_type,
      role: req.user.profile.role,
      // effective (ADMIN_EMAILS grants apply)
      status: p.status,
      suspendedReason: p.suspended_reason ?? null,
      lang: p.lang,
      avatarUrl: p.avatar_url,
      province: p.province,
      district: p.district,
      createdAt: p.created_at
    });
  })
);
profilesRouter.patch(
  "/me",
  requireAuth,
  validateBody(updateSchema),
  asyncHandler(async (req, res) => {
    const b = req.body;
    const p = (await query(
      `UPDATE profiles SET
           display_name = COALESCE($1, display_name),
           phone = COALESCE($2, phone),
           lang = COALESCE($3, lang),
           province = COALESCE($4, province),
           district = COALESCE($5, district),
           avatar_url = COALESCE($6, avatar_url),
           updated_at = now()
         WHERE id = $7 RETURNING *`,
      [
        b.displayName ?? null,
        b.phone ?? null,
        b.lang ?? null,
        b.province ?? null,
        b.district ?? null,
        b.avatarUrl ?? null,
        req.user.profile.id
      ]
    ))[0];
    res.json({
      id: p.id,
      displayName: p.display_name,
      phone: p.phone,
      lang: p.lang,
      province: p.province,
      district: p.district,
      avatarUrl: p.avatar_url,
      role: p.role,
      status: p.status
    });
  })
);
profilesRouter.get(
  "/:id",
  requireAuth,
  asyncHandler(async (req, res) => {
    const id = z2.string().uuid().safeParse(req.params.id);
    if (!id.success) throw new ApiError(400, "validation_error", "Invalid profile id.");
    const p = (await query(
      `SELECT p.id, p.display_name, p.account_type, p.province, p.district,
                b.name AS business_name, b.verification_level
         FROM profiles p
         LEFT JOIN businesses b ON b.owner_id = p.id
         WHERE p.id = $1 AND p.status = 'active'`,
      [id.data]
    ))[0];
    if (!p) throw new ApiError(404, "not_found", "Profile not found.");
    res.json(p);
  })
);

// backend/src/routes/v1/posts.ts
import { Router as Router4 } from "express";
import { z as z3 } from "zod";
var listQuerySchema = z3.object({
  sort: z3.enum(["latest", "popular"]).default("latest"),
  category: z3.string().trim().max(40).optional(),
  author: z3.string().trim().max(60).optional(),
  page: z3.coerce.number().int().min(1).default(1),
  limit: z3.coerce.number().int().min(1).max(50).default(20)
}).strict();
var createSchema = z3.object({
  text: z3.string().trim().min(1, "Post text is required").max(800),
  category: z3.enum(["general", "rate", "problem", "marketplace", "jobs", "cng"]).default("general")
}).strict();
var commentSchema = z3.object({ text: z3.string().trim().min(1).max(500) }).strict();
var postsRouter = Router4();
async function authorVerificationLevel(profileId) {
  const r = await query(
    `SELECT MAX(b.verification_level) AS lvl
     FROM businesses b
     JOIN business_members bm ON bm.business_id = b.id
     WHERE bm.profile_id = $1 AND b.status = 'active'`,
    [profileId]
  );
  return r[0]?.lvl ?? 0;
}
function mapPost(row) {
  return {
    id: row.id,
    text: row.text,
    category: row.category,
    isAnnouncement: row.is_announcement,
    pinned: row.pinned,
    createdAt: row.created_at,
    editedAt: row.edited_at ?? null,
    likeCount: Number(row.like_count ?? 0),
    commentCount: Number(row.comment_count ?? 0),
    likedByMe: row.liked_by_me === true,
    bookmarkedByMe: row.bookmarked_by_me === true,
    author: {
      id: row.author_id,
      displayName: row.display_name,
      accountType: row.account_type,
      role: row.author_role,
      businessName: row.business_name,
      verificationLevel: Number(row.verification_level ?? 0)
    }
  };
}
var POST_SELECT = `
  SELECT p.id, p.text, p.category, p.is_announcement, p.pinned, p.created_at, p.edited_at,
         a.id AS author_id, a.display_name, a.account_type, a.role AS author_role,
         b.name AS business_name, b.verification_level,
         (SELECT COUNT(*) FROM post_reactions r WHERE r.post_id = p.id) AS like_count,
         (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id AND c.hidden = false) AS comment_count,
         EXISTS (SELECT 1 FROM post_reactions r WHERE r.post_id = p.id AND r.profile_id = $1) AS liked_by_me,
         EXISTS (SELECT 1 FROM bookmarks bk WHERE bk.post_id = p.id AND bk.profile_id = $1) AS bookmarked_by_me
  FROM posts p
  JOIN profiles a ON a.id = p.author_id AND a.status = 'active'
  LEFT JOIN businesses b ON b.id = p.business_id
  WHERE p.hidden = false`;
postsRouter.get(
  "/",
  optionalAuth,
  validateQuery(listQuerySchema),
  asyncHandler(async (req, res) => {
    const q = req.query;
    const me = req.user?.profile.id ?? null;
    const offset = (q.page - 1) * q.limit;
    const order = q.sort === "popular" ? "pinned DESC, like_count DESC, p.created_at DESC" : "pinned DESC, p.created_at DESC";
    const params = [me];
    let i = 1;
    let where = "";
    if (q.category) {
      params.push(q.category);
      where += ` AND p.category = $${++i}`;
    }
    if (q.author) {
      params.push(q.author);
      where += ` AND (p.author_id::text = $${++i} OR lower(a.username) = lower($${i}))`;
    }
    params.push(q.limit, offset);
    const rows = await query(
      `${POST_SELECT}${where} ORDER BY ${order} LIMIT $${++i} OFFSET $${++i}`,
      params
    );
    res.json({ posts: rows.map(mapPost), page: q.page, limit: q.limit, sort: q.sort });
  })
);
postsRouter.post(
  "/",
  requireAuth,
  requireEmailVerified,
  validateBody(createSchema),
  asyncHandler(async (req, res) => {
    const me = req.user.profile;
    if (me.account_type === "supplier") {
      throw new ApiError(
        403,
        "suppliers_cannot_post",
        "Suppliers cannot post in the dealer feed. Sponsored posts are available through the admin-approved advertising flow (P2)."
      );
    }
    const lvl = await authorVerificationLevel(me.id);
    if (lvl < 1) {
      throw new ApiError(
        403,
        "verification_required",
        "Only verified members can post. Complete Level 1 station verification first (P1 workflow)."
      );
    }
    const body = req.body;
    const biz = (await query(
      `SELECT b.id FROM businesses b JOIN business_members bm ON bm.business_id = b.id
         WHERE bm.profile_id = $1 AND b.status = 'active' ORDER BY b.verification_level DESC LIMIT 1`,
      [me.id]
    ))[0];
    const row = (await query(
      `INSERT INTO posts (author_id, business_id, text, category)
         VALUES ($1,$2,$3,$4) RETURNING id, created_at`,
      [me.id, biz?.id ?? null, body.text, body.category]
    ))[0];
    res.status(201).json({
      id: row.id,
      text: body.text,
      category: body.category,
      createdAt: row.created_at,
      likeCount: 0,
      commentCount: 0,
      likedByMe: false,
      bookmarkedByMe: false,
      author: {
        id: me.id,
        displayName: me.display_name,
        accountType: me.account_type,
        role: me.role,
        businessName: null,
        verificationLevel: lvl
      }
    });
  })
);
postsRouter.post(
  "/:id/like",
  requireAuth,
  asyncHandler(async (req, res) => {
    const id = z3.string().uuid().safeParse(req.params.id);
    if (!id.success) throw new ApiError(400, "validation_error", "Invalid post id.");
    const me = req.user.profile.id;
    const rows = await query(
      `WITH post AS (SELECT id FROM posts WHERE id = $1 AND hidden = false),
       deleted AS (
         DELETE FROM post_reactions
          WHERE post_id = $1 AND profile_id = $2 AND EXISTS (SELECT 1 FROM post)
         RETURNING 1
       ),
       inserted AS (
         INSERT INTO post_reactions (post_id, profile_id)
         SELECT $1, $2 FROM post WHERE NOT EXISTS (SELECT 1 FROM deleted)
         ON CONFLICT DO NOTHING RETURNING 1
       )
       SELECT EXISTS (SELECT 1 FROM post) AS post_exists,
              EXISTS (SELECT 1 FROM inserted) AS liked,
              EXISTS (SELECT 1 FROM deleted) AS unliked,
              (SELECT COUNT(*) FROM post_reactions r WHERE r.post_id = $1) AS like_count`,
      [id.data, me]
    );
    if (!rows[0]?.post_exists) throw new ApiError(404, "not_found", "Post not found.");
    // like_count is read from the pre-toggle snapshot: adjust by the toggle delta.
    const liked = rows[0].liked === true;
    const likeCount = Math.max(0, Number(rows[0].like_count ?? 0) + (liked ? 1 : rows[0].unliked ? -1 : 0));
    res.json({ liked, likeCount });
  })
);
postsRouter.get(
  "/saved",
  requireAuth,
  asyncHandler(async (req, res) => {
    const me = req.user.profile.id;
    const rows = await query(
      `${POST_SELECT} AND EXISTS (SELECT 1 FROM bookmarks bk WHERE bk.post_id = p.id AND bk.profile_id = $1)
       ORDER BY p.created_at DESC LIMIT 50`,
      [me]
    );
    res.json({ posts: rows.map(mapPost) });
  })
);
postsRouter.post(
  "/:id/bookmark",
  requireAuth,
  asyncHandler(async (req, res) => {
    const id = z3.string().uuid().safeParse(req.params.id);
    if (!id.success) throw new ApiError(400, "validation_error", "Invalid post id.");
    const me = req.user.profile.id;
    const rows = await query(
      `WITH post AS (SELECT id FROM posts WHERE id = $1 AND hidden = false),
       deleted AS (
         DELETE FROM bookmarks
          WHERE post_id = $1 AND profile_id = $2 AND EXISTS (SELECT 1 FROM post)
         RETURNING 1
       ),
       inserted AS (
         INSERT INTO bookmarks (post_id, profile_id)
         SELECT $1, $2 FROM post WHERE NOT EXISTS (SELECT 1 FROM deleted)
         ON CONFLICT DO NOTHING RETURNING 1
       )
       SELECT EXISTS (SELECT 1 FROM post) AS post_exists,
              EXISTS (SELECT 1 FROM inserted) AS bookmarked`,
      [id.data, me]
    );
    if (!rows[0]?.post_exists) throw new ApiError(404, "not_found", "Post not found.");
    res.json({ bookmarked: rows[0].bookmarked === true });
  })
);
postsRouter.get(
  "/:id/comments",
  optionalAuth,
  asyncHandler(async (req, res) => {
    const id = z3.string().uuid().safeParse(req.params.id);
    if (!id.success) throw new ApiError(400, "validation_error", "Invalid post id.");
    const rows = await query(
      `SELECT c.id, c.text, c.created_at, c.edited_at, a.id AS author_id, a.id AS "userId", a.display_name, b.name AS business_name,
              b.verification_level
       FROM comments c
       JOIN profiles a ON a.id = c.author_id AND a.status = 'active'
       LEFT JOIN LATERAL (
         SELECT name, verification_level FROM businesses
          WHERE owner_id = a.id AND status = 'active'
          ORDER BY verification_level DESC, created_at LIMIT 1
       ) b ON true
       WHERE c.post_id = $1 AND c.hidden = false
       ORDER BY c.created_at ASC LIMIT 100`,
      [id.data]
    );
    res.json({ comments: rows.map((r) => ({ ...r, verification_level: Number(r.verification_level ?? 0) })) });
  })
);
postsRouter.post(
  "/:id/comments",
  requireAuth,
  requireEmailVerified,
  validateBody(commentSchema),
  asyncHandler(async (req, res) => {
    const id = z3.string().uuid().safeParse(req.params.id);
    if (!id.success) throw new ApiError(400, "validation_error", "Invalid post id.");
    const me = req.user.profile;
    const [lvl, bizRow, exists] = await Promise.all([
      authorVerificationLevel(me.id),
      query(`SELECT name FROM businesses WHERE owner_id = $1 AND status = 'active'
              ORDER BY verification_level DESC, created_at LIMIT 1`, [me.id]),
      query("SELECT id FROM posts WHERE id = $1 AND hidden = false", [id.data])
    ]);
    if (lvl < 1) {
      throw new ApiError(403, "verification_required", "Only verified members can comment.");
    }
    if (exists.length === 0) throw new ApiError(404, "not_found", "Post not found.");
    const row = (await query(
      `INSERT INTO comments (post_id, author_id, text) VALUES ($1,$2,$3) RETURNING id, created_at`,
      [id.data, me.id, req.body.text]
    ))[0];
    res.status(201).json({
      id: row.id,
      text: req.body.text,
      createdAt: row.created_at,
      comment: {
        id: row.id,
        text: req.body.text,
        created_at: row.created_at,
        author_id: me.id,
        display_name: me.display_name,
        business_name: bizRow[0]?.name ?? null,
        verification_level: Number(lvl ?? 0)
      }
    });
  })
);


// --- Social features (profiles, visits, inbox, edit/delete) ---
import { Router as Router9 } from "express";
import { z as z9 } from "zod";
var profileRouter = Router9();
var inboxRouter = Router9();
async function publicProfile(idOrUsername) {
  const rows = await query(
    `SELECT p.id, p.display_name, p.username, p.bio, p.account_type, p.role, p.created_at,
            p.avatar_url, (p.avatar_data IS NOT NULL) AS has_avatar, p.avatar_version,
            (p.cover_data IS NOT NULL) AS has_cover, p.cover_version,
            COALESCE((SELECT MAX(b.verification_level) FROM businesses b
               JOIN business_members bm ON bm.business_id=b.id
              WHERE bm.profile_id=p.id AND b.status='active'),0) AS verification_level,
            (SELECT MAX(b.verified_at) FROM businesses b
               JOIN business_members bm ON bm.business_id=b.id
              WHERE bm.profile_id=p.id AND b.status='active') AS verified_at,
            (SELECT COUNT(*) FROM posts po WHERE po.author_id=p.id AND po.hidden=false) AS post_count,
            (SELECT COUNT(*) FROM profile_visits pv WHERE pv.profile_id=p.id) AS visitor_count,
            biz.id AS biz_id, biz.name AS biz_name, biz.company AS biz_company,
            biz.address AS biz_address, biz.province AS biz_province, biz.district AS biz_district
       FROM profiles p
       LEFT JOIN LATERAL (SELECT * FROM businesses WHERE owner_id=p.id AND status='active'
                           ORDER BY verification_level DESC, created_at LIMIT 1) biz ON true
      WHERE p.status='active' AND (p.id::text=$1 OR lower(p.username)=lower($1)) LIMIT 1`,
    [idOrUsername]
  );
  const r = rows[0];
  if (!r) return null;
  return {
    id: r.id, displayName: r.display_name, username: r.username, bio: r.bio,
    accountType: r.account_type, role: r.role, joinedAt: r.created_at,
    verificationLevel: Number(r.verification_level ?? 0), verifiedAt: r.verified_at,
    postCount: Number(r.post_count ?? 0), visitorCount: Number(r.visitor_count ?? 0),
    hasAvatar: r.has_avatar === true, hasCover: r.has_cover === true,
    avatarVersion: Number(r.avatar_version ?? 0), coverVersion: Number(r.cover_version ?? 0),
    externalAvatarUrl: r.avatar_url ?? null,
    business: r.biz_id ? { id: r.biz_id, name: r.biz_name, company: r.biz_company, address: r.biz_address, province: r.biz_province, district: r.biz_district } : null
  };
}
profileRouter.get("/me", requireAuth, asyncHandler(async (req, res) => {
  const profile = await publicProfile(req.user.profile.id);
  if (!profile) throw new ApiError(404, "not_found", "Profile not found.");
  res.json({ profile });
}));
profileRouter.patch("/me", requireAuth, asyncHandler(async (req, res) => {
  const body = z9.object({
    username: z9.string().trim().toLowerCase().regex(/^[a-z0-9_]{3,20}$/).optional(),
    bio: z9.string().trim().max(280).optional()
  }).strict().safeParse(req.body);
  if (!body.success) throw new ApiError(400, "validation_error", "Use 3-20 letters, numbers or underscores for username, and a bio of 280 characters or fewer.");
  try {
    await query(
      `UPDATE profiles SET username=COALESCE($1,username), bio=COALESCE($2,bio), updated_at=now() WHERE id=$3`,
      [body.data.username ?? null, body.data.bio ?? null, req.user.profile.id]
    );
  } catch (e) {
    if (e && e.code === "23505") throw new ApiError(409, "username_taken", "That username is already taken. Choose another.");
    throw e;
  }
  res.json({ profile: await publicProfile(req.user.profile.id) });
}));
profileRouter.put("/me/picture/:kind", requireAuth, asyncHandler(async (req, res) => {
  const kind = req.params.kind;
  if (kind !== "avatar" && kind !== "cover") throw new ApiError(400, "validation_error", "Invalid picture kind.");
  const body = z9.object({ data: z9.string().min(100), mime: z9.enum(["image/jpeg", "image/png", "image/webp"]) }).strict().safeParse(req.body);
  if (!body.success) throw new ApiError(400, "validation_error", "Choose a JPG, PNG or WebP image.");
  const bytes = Buffer.from(body.data.data, "base64");
  if (bytes.length < 100 || bytes.length > 1024 * 1024) throw new ApiError(400, "validation_error", "Image must be under 1 MB after resizing.");
  const col = kind === "avatar" ? "avatar" : "cover";
  const row = (await query(
    `UPDATE profiles SET ${col}_data=$1, ${col}_mime=$2, ${col}_version=${col}_version+1, updated_at=now()
      WHERE id=$3 RETURNING ${col}_version AS version`,
    [body.data.data, body.data.mime, req.user.profile.id]
  ))[0];
  res.json({ version: Number(row.version) });
}));
profileRouter.get("/me/visitors", requireAuth, asyncHandler(async (req, res) => {
  const rows = await query(
    `SELECT v.id, v.display_name, v.username, v.account_type, v.created_at AS joined_at,
            (v.avatar_data IS NOT NULL) AS has_avatar, v.avatar_version, pv.visited_at,
            COALESCE((SELECT MAX(b.verification_level) FROM businesses b
               JOIN business_members bm ON bm.business_id=b.id
              WHERE bm.profile_id=v.id AND b.status='active'),0) AS verification_level
       FROM profile_visits pv JOIN profiles v ON v.id=pv.visitor_id AND v.status='active'
      WHERE pv.profile_id=$1 ORDER BY pv.visited_at DESC LIMIT 50`,
    [req.user.profile.id]
  );
  res.json({
    count: rows.length,
    visitors: rows.map((r) => ({
      id: r.id, displayName: r.display_name, username: r.username, accountType: r.account_type,
      verificationLevel: Number(r.verification_level ?? 0), hasAvatar: r.has_avatar === true,
      avatarVersion: Number(r.avatar_version ?? 0), visitedAt: r.visited_at, joinedAt: r.joined_at
    }))
  });
}));
profileRouter.get("/:id/picture/:kind", asyncHandler(async (req, res) => {
  const kind = req.params.kind;
  if (kind !== "avatar" && kind !== "cover") throw new ApiError(404, "not_found", "Picture not found.");
  const col = kind === "avatar" ? "avatar" : "cover";
  const row = (await query(
    `SELECT ${col}_data AS data, ${col}_mime AS mime FROM profiles
      WHERE status='active' AND (id::text=$1 OR lower(username)=lower($1)) LIMIT 1`,
    [req.params.id]
  ))[0];
  if (!row?.data) throw new ApiError(404, "not_found", "Picture not found.");
  res.setHeader("Content-Type", row.mime || "image/jpeg");
  res.setHeader("Cache-Control", "public, max-age=86400");
  res.send(Buffer.from(row.data, "base64"));
}));
profileRouter.get("/:id", requireAuth, asyncHandler(async (req, res) => {
  const profile = await publicProfile(req.params.id);
  if (!profile) throw new ApiError(404, "not_found", "Dealer not found.");
  res.json({ profile, isSelf: profile.id === req.user.profile.id });
}));
profileRouter.post("/:id/visit", requireAuth, asyncHandler(async (req, res) => {
  const profile = await publicProfile(req.params.id);
  if (!profile) throw new ApiError(404, "not_found", "Dealer not found.");
  if (profile.id !== req.user.profile.id) {
    await query(
      `INSERT INTO profile_visits (profile_id, visitor_id) VALUES ($1,$2)
       ON CONFLICT (profile_id, visitor_id) DO UPDATE SET visited_at=now()`,
      [profile.id, req.user.profile.id]
    );
  }
  res.json({ ok: true });
}));
function mapMessage(r, me) {
  return { id: Number(r.id), senderId: r.sender_id, receiverId: r.receiver_id, body: r.body, createdAt: r.created_at, readAt: r.read_at, mine: r.sender_id === me };
}
inboxRouter.get("/unread-count", requireAuth, asyncHandler(async (req, res) => {
  const r = await query("SELECT COUNT(*) AS c FROM messages WHERE receiver_id=$1 AND read_at IS NULL", [req.user.profile.id]);
  res.json({ count: Number(r[0]?.c ?? 0) });
}));
inboxRouter.get("/conversations", requireAuth, asyncHandler(async (req, res) => {
  const me = req.user.profile.id;
  const rows = await query(
    `SELECT peer_id, MAX(created_at) AS last_at,
            COUNT(*) FILTER (WHERE receiver_id=$1 AND read_at IS NULL) AS unread
       FROM (SELECT CASE WHEN sender_id=$1 THEN receiver_id ELSE sender_id END AS peer_id, * FROM messages
              WHERE sender_id=$1 OR receiver_id=$1) m
      GROUP BY peer_id ORDER BY last_at DESC LIMIT 50`,
    [me]
  );
  const conversations = [];
  for (const r of rows) {
    const peer = await publicProfile(r.peer_id);
    if (!peer) continue;
    const last = (await query(
      `SELECT * FROM messages WHERE (sender_id=$1 AND receiver_id=$2) OR (sender_id=$2 AND receiver_id=$1)
        ORDER BY created_at DESC LIMIT 1`, [me, r.peer_id]))[0];
    conversations.push({ peer, lastMessage: last ? mapMessage(last, me) : null, unread: Number(r.unread ?? 0), lastAt: r.last_at });
  }
  res.json({ conversations });
}));
async function peerOr404(peerId) {
  const peer = await publicProfile(peerId);
  if (!peer) throw new ApiError(404, "not_found", "Dealer not found.");
  return peer;
}
inboxRouter.get("/conversations/:peerId/messages", requireAuth, asyncHandler(async (req, res) => {
  const peer = await peerOr404(req.params.peerId);
  const me = req.user.profile.id;
  const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 50));
  const rows = await query(
    `SELECT * FROM (SELECT * FROM messages
       WHERE (sender_id=$1 AND receiver_id=$2) OR (sender_id=$2 AND receiver_id=$1)
       ORDER BY created_at DESC LIMIT $3) t ORDER BY created_at ASC`,
    [me, peer.id, limit]
  );
  res.json({ messages: rows.map((r) => mapMessage(r, me)), peer });
}));
inboxRouter.post("/conversations/:peerId/read", requireAuth, asyncHandler(async (req, res) => {
  const peer = await peerOr404(req.params.peerId);
  await query("UPDATE messages SET read_at=now() WHERE receiver_id=$1 AND sender_id=$2 AND read_at IS NULL", [req.user.profile.id, peer.id]);
  res.json({ ok: true });
}));
inboxRouter.post("/conversations/:peerId/messages", requireAuth, requireEmailVerified, asyncHandler(async (req, res) => {
  const peer = await peerOr404(req.params.peerId);
  const me = req.user.profile.id;
  if (peer.id === me) throw new ApiError(400, "validation_error", "You cannot message yourself.");
  const body = z9.object({ text: z9.string().trim().min(1).max(2000) }).strict().safeParse(req.body);
  if (!body.success) throw new ApiError(400, "validation_error", "Message must be 1-2000 characters.");
  const [myLvl, peerLvl] = await Promise.all([authorVerificationLevel(me), authorVerificationLevel(peer.id)]);
  if (myLvl < 1 || peerLvl < 1) {
    throw new ApiError(403, "verification_required", "Only verified dealers can message each other. Complete station verification first.");
  }
  const row = (await query(
    "INSERT INTO messages (sender_id, receiver_id, body) VALUES ($1,$2,$3) RETURNING *",
    [me, peer.id, body.data.text]
  ))[0];
  res.status(201).json({ message: mapMessage(row, me) });
}));
// Post/comment edit + delete (own only)
postsRouter.patch("/:id", requireAuth, asyncHandler(async (req, res) => {
  const id = z9.string().uuid().safeParse(req.params.id);
  const body = z9.object({ text: z9.string().trim().min(1).max(800), category: z9.enum(["general","rate","problem","marketplace","jobs","cng"]).optional() }).strict().safeParse(req.body);
  if (!id.success || !body.success) throw new ApiError(400, "validation_error", "Invalid post edit.");
  const row = (await query(
    `UPDATE posts SET text=$1, category=COALESCE($2,category), edited_at=now(), updated_at=now()
      WHERE id=$3 AND author_id=$4 AND hidden=false RETURNING id, text, category, edited_at`,
    [body.data.text, body.data.category ?? null, id.data, req.user.profile.id]
  ))[0];
  if (!row) throw new ApiError(404, "not_found", "Post not found or not yours.");
  res.json({ post: { id: row.id, text: row.text, category: row.category, editedAt: row.edited_at } });
}));
postsRouter.delete("/:id", requireAuth, asyncHandler(async (req, res) => {
  const id = z9.string().uuid().safeParse(req.params.id);
  if (!id.success) throw new ApiError(400, "validation_error", "Invalid post id.");
  const row = (await query(
    "DELETE FROM posts WHERE id=$1 AND author_id=$2 RETURNING id",
    [id.data, req.user.profile.id]
  ))[0];
  if (!row) throw new ApiError(404, "not_found", "Post not found or not yours.");
  res.json({ ok: true });
}));
postsRouter.patch("/:id/comments/:commentId", requireAuth, asyncHandler(async (req, res) => {
  const body = z9.object({ text: z9.string().trim().min(1).max(500) }).strict().safeParse(req.body);
  if (!body.success) throw new ApiError(400, "validation_error", "Invalid comment edit.");
  const row = (await query(
    `UPDATE comments SET text=$1, edited_at=now(), updated_at=now()
      WHERE id=$2 AND post_id=$3 AND author_id=$4 AND hidden=false RETURNING id, text, edited_at`,
    [body.data.text, req.params.commentId, req.params.id, req.user.profile.id]
  ))[0];
  if (!row) throw new ApiError(404, "not_found", "Comment not found or not yours.");
  res.json({ comment: { id: row.id, text: row.text, editedAt: row.edited_at } });
}));
postsRouter.delete("/:id/comments/:commentId", requireAuth, asyncHandler(async (req, res) => {
  const row = (await query(
    "DELETE FROM comments WHERE id=$1 AND post_id=$2 AND author_id=$3 RETURNING id",
    [req.params.commentId, req.params.id, req.user.profile.id]
  ))[0];
  if (!row) throw new ApiError(404, "not_found", "Comment not found or not yours.");
  res.json({ ok: true });
}));


// backend/src/routes/v1/businesses.ts
import { Router as Router5 } from "express";
import { z as z4 } from "zod";
var listQuerySchema2 = z4.object({
  q: z4.string().trim().max(80).optional(),
  district: z4.string().trim().max(40).optional(),
  company: z4.string().trim().max(120).optional(),
  cat: z4.enum(["dealer", "manager", "cng", "lubricant", "supplier"]).optional(),
  level: z4.enum(["verified", "l1", "l2"]).optional(),
  page: z4.coerce.number().int().min(1).default(1),
  limit: z4.coerce.number().int().min(1).max(50).default(20)
}).strict();
var businessesRouter = Router5();
businessesRouter.use(requireAuth);
async function requesterLevel(profileId) {
  const r = await query(
    `SELECT MAX(verification_level) AS lvl FROM businesses WHERE owner_id = $1`,
    [profileId]
  );
  return Number(r[0]?.lvl ?? 0);
}
function mapStation(row, contactUnlocked) {
  const phone = row.contact_phone ? String(row.contact_phone) : null;
  const whatsapp = row.whatsapp ? String(row.whatsapp) : null;
  return {
    id: row.id,
    name: row.name,
    company: row.company,
    category: row.category,
    province: row.province,
    district: row.district,
    services: row.services ?? [],
    verificationLevel: Number(row.verification_level ?? 0),
    verifiedAt: row.verified_at,
    owner: {
      id: row.owner_id,
      displayName: row.display_name,
      accountType: row.account_type
    },
    // contact visible only to verified members (PRD directory rule)
    contactUnlocked,
    contactPhone: contactUnlocked ? phone : null,
    whatsapp: contactUnlocked ? whatsapp : null,
    mapPin: row.map_pin ? String(row.map_pin) : null
  };
}
var STATION_SELECT = `
  SELECT b.id, b.name, b.company, b.category, b.province, b.district, b.services,
         b.verification_level, b.verified_at, b.contact_phone, b.whatsapp, b.map_pin,
         p.id AS owner_id, p.display_name, p.account_type
  FROM businesses b
  JOIN profiles p ON p.id = b.owner_id`;
businessesRouter.get(
  "/",
  validateQuery(listQuerySchema2),
  asyncHandler(async (req, res) => {
    const q = req.query.q?.trim() ?? "";
    const { district, company, cat, level } = req.query;
    const page = Number(req.query.page);
    const limit = Number(req.query.limit);
    const params = [];
    let where = `b.status = 'active' AND p.status = 'active'`;
    if (q) {
      params.push(`%${q}%`);
      const n = params.length;
      where += ` AND (b.name ILIKE $${n} OR b.company ILIKE $${n} OR b.district ILIKE $${n})`;
    }
    if (district) {
      params.push(district);
      where += ` AND b.district = $${params.length}`;
    }
    if (company) {
      params.push(`%${company}%`);
      where += ` AND b.company ILIKE $${params.length}`;
    }
    if (cat) {
      params.push(cat);
      where += ` AND b.category = $${params.length}`;
    }
    if (level === "verified") {
      where += ` AND b.verification_level > 0`;
    } else if (level === "l1") {
      where += ` AND b.verification_level = 1`;
    } else if (level === "l2") {
      where += ` AND b.verification_level = 2`;
    }
    const contactUnlocked = await requesterLevel(req.user.profile.id) > 0;
    const rows = await query(
      `${STATION_SELECT} WHERE ${where}
       ORDER BY b.verification_level DESC, b.name ASC
       LIMIT ${limit} OFFSET ${limit * (page - 1)}`,
      params
    );
    res.json({
      stations: rows.map((r) => mapStation(r, contactUnlocked)),
      page,
      limit
    });
  })
);
businessesRouter.get(
  "/:id",
  asyncHandler(async (req, res) => {
    const id = z4.string().uuid().safeParse(req.params.id);
    if (!id.success) throw new ApiError(400, "validation_error", "Invalid station id.");
    const contactUnlocked = await requesterLevel(req.user.profile.id) > 0;
    const row = (await query(`${STATION_SELECT} WHERE b.id = $1 AND b.status = 'active' LIMIT 1`, [id.data]))[0];
    if (!row) throw new ApiError(404, "not_found", "Station not found.");
    res.json({ station: mapStation(row, contactUnlocked) });
  })
);

// backend/src/routes/v1/verifications.ts
import { Router as Router6 } from "express";
import { z as z5 } from "zod";
import { createHash, randomBytes } from "node:crypto";
var CNIC_RE = /^\d{5}-?\d{7}-?\d$/;
var CNIC_SALT = "DH-PK-CNIC-SALT-2026";
var MAX_DOC_BYTES = 2 * 1024 * 1024;
function normalizeCnic(input) {
  const d = input.replace(/[\s-]/g, "");
  return `${d.slice(0, 5)}-${d.slice(5, 12)}-${d.slice(12, 13)}`;
}
function maskCnic(cnic) {
  return cnic.replace(/^(\d{5})-(\d{7})-(\d)$/, "$1-XXXXXXX-$3");
}
function cnicHash(cnic) {
  return createHash("sha256").update(CNIC_SALT + "|" + cnic).digest("hex");
}
function docSha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}
var imageDocSchema = z5.object({
  // base64 (≤ 2 MB after decoding ⇒ ≤ ~2.74M chars; 3M cap catches bigger
  // payloads at parse time, the exact 2 MB byte check runs after decode)
  data: z5.string().min(16).max(3e6, "Image too large (max 2 MB after base64 encoding)"),
  mime: z5.enum(["image/jpeg", "image/png", "image/webp"])
}).strict();
var submitSchema = z5.union([
  z5.object({
    method: z5.literal("pump_photo"),
    code: z5.string().trim().regex(/^DH-[A-Z2-9]{6}$/, "Enter the DH code shown on your Verify screen."),
    pumpPhoto: imageDocSchema
  }).strict(),
  z5.object({
    method: z5.literal("cnic").optional(),
    cnicNumber: z5.string().trim().regex(CNIC_RE, "CNIC format ghalat hai \u2014 00000-0000000-0 (13 digits)"),
    cnicFront: imageDocSchema,
    cnicBack: imageDocSchema,
    stationProof: imageDocSchema.optional()
  }).strict()
]);
var PUMP_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
function generatePumpCode() {
  const bytes = randomBytes(6);
  return "DH-" + [...bytes].map((b) => PUMP_CODE_ALPHABET[b % PUMP_CODE_ALPHABET.length]).join("");
}
async function ownerBusiness(profileId) {
  return (await query(
    `SELECT id, name, company, province, district FROM businesses
     WHERE owner_id = $1 AND status = 'active' ORDER BY created_at LIMIT 1`, [profileId]))[0];
}
var queueQuerySchema = z5.object({
  scope: z5.enum(["open", "decided"]).default("open")
}).strict();
var approveSchema = z5.object({ note: z5.string().trim().max(500).optional() }).strict();
var rejectSchema = z5.object({ reason: z5.string().trim().min(5, "Rejection reason zaroori hai (min 5 characters)").max(500) }).strict();
function decodeDoc(label, doc) {
  const buf = Buffer.from(doc.data, "base64");
  if (buf.byteLength === 0 || buf.byteLength > MAX_DOC_BYTES) {
    throw new ApiError(
      400,
      "validation_error",
      `${label}: image ${MAX_DOC_BYTES / 1024 / 1024} MB se chhoti honi chahiye (received ${buf.byteLength} bytes).`
    );
  }
  const magicOk = doc.mime === "image/webp" ? buf.length > 12 && buf.subarray(0, 4).toString("latin1") === "RIFF" && buf.subarray(8, 12).toString("latin1") === "WEBP" : doc.mime === "image/png" ? buf.length > 8 && buf[0] === 137 && buf[1] === 80 && buf[2] === 78 && buf[3] === 71 : buf.length > 3 && buf[0] === 255 && buf[1] === 216 && buf[2] === 255;
  if (!magicOk) {
    throw new ApiError(400, "validation_error", `${label}: file content asli ${doc.mime} nahi hai.`);
  }
  return { buf, mime: doc.mime, sha: docSha256(buf), size: buf.byteLength };
}
var verificationsRouter = Router6();
verificationsRouter.get(
  "/pump-code",
  requireAuth,
  // Code viewing is harmless for the signed-in station owner even before
  // email verification; submitting the photo stays email-gated below.
  asyncHandler(async (req, res) => {
    const biz = await ownerBusiness(req.user.profile.id);
    if (!biz) throw new ApiError(400, "no_station", "Complete your station registration first, then get your pump code.");
    const existing = (await query(
      `SELECT code, expires_at FROM pump_verification_codes
       WHERE profile_id=$1 AND business_id=$2 AND used_at IS NULL AND expires_at > now()
       ORDER BY created_at DESC LIMIT 1`, [req.user.profile.id, biz.id]))[0];
    if (existing) return res.json({ code: existing.code, expiresAt: existing.expires_at, stationName: biz.name });
    await query(`UPDATE pump_verification_codes SET used_at=now()
      WHERE profile_id=$1 AND business_id=$2 AND used_at IS NULL`, [req.user.profile.id, biz.id]);
    for (let attempt = 0; attempt < 8; attempt++) {
      const code = generatePumpCode();
      try {
        const row = (await query(
          `INSERT INTO pump_verification_codes (profile_id, business_id, code, expires_at)
           VALUES ($1,$2,$3, now() + interval '7 days') RETURNING code, expires_at`,
          [req.user.profile.id, biz.id, code]))[0];
        await query(`INSERT INTO audit_logs (actor_id, action, entity_type, entity_id, details)
          VALUES ($1,'verification.pump_code_issued','businesses',$2,$3)`,
          [req.user.profile.id, biz.id, { code, expiresAt: row.expires_at }]);
        return res.json({ code: row.code, expiresAt: row.expires_at, stationName: biz.name });
      } catch (e) {
        if (e?.code !== "23505") throw e; // unique collision: regenerate
      }
    }
    throw new ApiError(503, "code_unavailable", "Could not generate a unique code. Please try again.");
  })
);
verificationsRouter.get(
  "/submissions/me",
  requireAuth,
  asyncHandler(async (req, res) => {
    const me = req.user.profile.id;
    const sub = (await query(
      `SELECT s.id, s.level, s.status, s.reject_reason, s.submitted_at, s.reviewed_at,
                s.station_name, s.station_district, s.cnic_number, s.method, s.code
         FROM verification_submissions s
         WHERE s.profile_id = $1 ORDER BY s.submitted_at DESC LIMIT 1`,
      [me]
    ))[0];
    const docs = sub ? await query(
      `SELECT id, doc_type, mime_type, size_bytes, uploaded_at
           FROM verification_documents WHERE submission_id = $1 ORDER BY uploaded_at`,
      [sub.id]
    ) : [];
    const biz = (await query(
      `SELECT verification_level FROM businesses WHERE owner_id = $1
         ORDER BY (verification_level > 0) DESC, created_at LIMIT 1`,
      [me]
    ))[0];
    res.json({
      submission: sub ? {
        id: sub.id,
        level: sub.level,
        status: sub.status,
        method: sub.method ?? "cnic",
        code: sub.code ?? null,
        cnicMasked: sub.cnic_number ? maskCnic(String(sub.cnic_number)) : null,
        rejectReason: sub.reject_reason,
        submittedAt: sub.submitted_at,
        reviewedAt: sub.reviewed_at,
        stationName: sub.station_name,
        stationDistrict: sub.station_district,
        docs: docs.map((d) => ({
          id: d.id,
          docType: d.doc_type,
          mimeType: d.mime_type,
          sizeBytes: d.size_bytes,
          uploadedAt: d.uploaded_at
        }))
      } : null,
      verifiedLevel: Number(biz?.verification_level ?? 0)
    });
  })
);
verificationsRouter.post(
  "/submissions",
  requireAuth,
  requireEmailVerified,
  uploadLimiter,
  validateBody(submitSchema),
  asyncHandler(async (req, res) => {
    const me = req.user.profile;
    if (req.body.method === "pump_photo") {
      const activePump = await query(
        `SELECT id FROM verification_submissions
         WHERE profile_id = $1 AND status IN ('draft','submitted','in_review') LIMIT 1`, [me.id]);
      if (activePump.length) throw new ApiError(409, "already_pending", "Your verification is already pending. Please wait for the admin decision.");
      const biz = await ownerBusiness(me.id);
      if (!biz) throw new ApiError(400, "no_station", "Complete your station registration first, then submit verification.");
      const codeRow = (await query(
        `SELECT id, code, expires_at FROM pump_verification_codes
         WHERE profile_id=$1 AND business_id=$2 AND code=$3 AND used_at IS NULL AND expires_at > now() LIMIT 1`,
        [me.id, biz.id, req.body.code]))[0];
      if (!codeRow) throw new ApiError(400, "pump_code_invalid", "This pump code is wrong or expired. Open Verify to get your current code and take a new photo.");
      const photo = decodeDoc("Pump photo", req.body.pumpPhoto);
      const subId = await withTransaction(async (q) => {
        const rows = await q(
          `INSERT INTO verification_submissions
             (profile_id, business_id, level, status, station_name, station_company,
              station_province, station_district, method, code, code_expires_at, submitted_at, updated_at)
           VALUES ($1,$2,1,'submitted',$3,$4,$5,$6,'pump_photo',$7,$8,now(),now()) RETURNING id`,
          [me.id, biz.id, biz.name, biz.company, biz.province, biz.district, codeRow.code, codeRow.expires_at]);
        const sid = rows[0].id;
        await q(`INSERT INTO verification_documents
            (submission_id, doc_type, storage_ref, data, mime_type, size_bytes, content_sha256)
           VALUES ($1,'station_photo',$2,$3,$4,$5,$6)`,
          [sid, `inline:${sid}:station_photo`, photo.buf, photo.mime, photo.size, photo.sha]);
        await q(`UPDATE pump_verification_codes SET used_at=now() WHERE id=$1`, [codeRow.id]);
        await q(`INSERT INTO audit_logs (actor_id, action, entity_type, entity_id, details)
           VALUES ($1,'verification.submit','verification_submissions',$2,$3)`,
          [me.id, sid, { level: 1, method: "pump_photo", code: codeRow.code, docs: [photo.mime] }]);
        return sid;
      });
      return res.status(201).json({
        submission: { id: subId, status: "submitted", method: "pump_photo", code: codeRow.code },
        message: "Pump photo submitted. The admin will review it and your status will update here."
      });
    }
    const cnic = normalizeCnic(req.body.cnicNumber);
    const hash = cnicHash(cnic);
    const active = await query(
      `SELECT id FROM verification_submissions
       WHERE profile_id = $1 AND status IN ('draft','submitted','in_review') LIMIT 1`,
      [me.id]
    );
    if (active.length) {
      throw new ApiError(409, "already_pending", "Aapki verification pehle se pending hai \u2014 decision ka intezaar karein.");
    }
    const biz = (await query(
      `SELECT id, name, company, province, district FROM businesses
         WHERE owner_id = $1 AND status = 'active' ORDER BY created_at LIMIT 1`,
      [me.id]
    ))[0];
    if (!biz) {
      throw new ApiError(400, "no_station", "Station record nahi mila \u2014 pehle registration complete karein.");
    }
    const front = decodeDoc("CNIC front", req.body.cnicFront);
    const back = decodeDoc("CNIC back", req.body.cnicBack);
    const proof = req.body.stationProof ? decodeDoc("Station proof", req.body.stationProof) : null;
    const dup = await query(
      `SELECT 1 FROM verification_submissions
       WHERE cnic_sha256 = $1 AND profile_id <> $2 AND status IN ('submitted','in_review','approved')
       LIMIT 1`,
      [hash, me.id]
    );
    const subId = await withTransaction(async (q) => {
      const rows = await q(
        `INSERT INTO verification_submissions
           (profile_id, business_id, level, status, station_name, station_company,
            station_province, station_district, cnic_number, cnic_sha256, method, submitted_at, updated_at)
         VALUES ($1,$2,1,'submitted',$3,$4,$5,$6,$7,$8,'cnic',now(),now())
         RETURNING id`,
        [me.id, biz.id, biz.name, biz.company, biz.province, biz.district, cnic, hash]
      );
      const sid = rows[0].id;
      const insertDoc = (docType, d) => q(
        `INSERT INTO verification_documents
             (submission_id, doc_type, storage_ref, data, mime_type, size_bytes, content_sha256, cnic_sha256)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [sid, docType, `inline:${sid}:${docType}`, d.buf, d.mime, d.size, d.sha, hash]
      );
      await insertDoc("cnic_front", front);
      await insertDoc("cnic_back", back);
      if (proof) await insertDoc("station_photo", proof);
      return sid;
    });
    await query(
      `INSERT INTO audit_logs (actor_id, action, entity_type, entity_id, details)
       VALUES ($1,'verification.submit','verification_submissions',$2,$3)`,
      [me.id, subId, { level: 1, method: "cnic", docs: [front.mime, back.mime, ...proof ? [proof.mime] : []], cnicDuplicate: dup.length > 0 }]
    );
    res.status(201).json({
      submission: { id: subId, status: "submitted", cnicMasked: maskCnic(cnic) },
      message: "Verification submit ho gayi \u2014 admin review ke baad status update hoga."
    });
  })
);
var QUEUE_SELECT = `
  SELECT s.id, s.level, s.status, s.submitted_at, s.station_name, s.station_company,
         s.station_province, s.station_district, s.cnic_number, s.reject_reason, s.method, s.code,
         p.id AS profile_id, p.display_name, p.email, p.phone, p.account_type,
         b.verification_level AS current_level,
         (s.cnic_number IS NOT NULL AND EXISTS (
            SELECT 1 FROM verification_submissions s2
            WHERE s2.cnic_sha256 = s.cnic_sha256 AND s2.profile_id <> s.profile_id
              AND s2.status IN ('submitted','in_review','approved')
         )) AS cnic_duplicate,
         (SELECT json_agg(json_build_object(
                   'id', d.id, 'docType', d.doc_type, 'mimeType', d.mime_type,
                   'sizeBytes', d.size_bytes, 'uploadedAt', d.uploaded_at,
                   'viewCount', d.access_count)
                 ORDER BY d.uploaded_at)
          FROM verification_documents d WHERE d.submission_id = s.id) AS docs
  FROM verification_submissions s
  JOIN profiles p ON p.id = s.profile_id
  LEFT JOIN businesses b ON b.id = s.business_id`;
function mapQueueRow(r) {
  return {
    id: r.id,
    level: r.level,
    status: r.status,
    submittedAt: r.submitted_at,
    station: {
      name: r.station_name,
      company: r.station_company,
      province: r.station_province,
      district: r.station_district
    },
    method: r.method ?? "cnic",
    code: r.code ?? null,
    cnicNumber: r.cnic_number,
    // full CNIC — admin-only endpoint
    rejectReason: r.reject_reason,
    member: {
      id: r.profile_id,
      displayName: r.display_name,
      email: r.email,
      phone: r.phone,
      accountType: r.account_type,
      currentLevel: Number(r.current_level ?? 0)
    },
    cnicDuplicate: r.cnic_duplicate === true,
    docs: r.docs ?? []
  };
}
verificationsRouter.get(
  "/admin/queue",
  requireAuth,
  requireRole("admin"),
  validateQuery(queueQuerySchema),
  asyncHandler(async (req, res) => {
    const open = await query(`${QUEUE_SELECT} WHERE s.status IN ('submitted','in_review') ORDER BY s.submitted_at ASC LIMIT 100`);
    const decided = await query(
      `${QUEUE_SELECT} WHERE s.status IN ('approved','rejected') ORDER BY s.updated_at DESC LIMIT 20`
    );
    res.json({
      queue: open.map(mapQueueRow),
      decided: decided.map(mapQueueRow)
    });
  })
);
verificationsRouter.get(
  "/admin/documents/:id",
  requireAuth,
  requireRole("admin"),
  asyncHandler(async (req, res) => {
    const id = z5.string().uuid().safeParse(req.params.id);
    if (!id.success) throw new ApiError(400, "validation_error", "Invalid document id.");
    const doc = (await query(
      `SELECT d.id, d.doc_type, d.mime_type, d.data, d.size_bytes, s.profile_id AS owner_profile_id
         FROM verification_documents d
         JOIN verification_submissions s ON s.id = d.submission_id
         WHERE d.id = $1 LIMIT 1`,
      [id.data]
    ))[0];
    if (!doc) throw new ApiError(404, "not_found", "Document not found.");
    await withTransaction(async (q) => {
      await q(
        `INSERT INTO verification_document_views (document_id, viewer_profile_id, ip)
         VALUES ($1,$2,NULLIF($3,'')::inet)`,
        [doc.id, req.user.profile.id, req.ip ?? ""]
      );
      await q(
        `UPDATE verification_documents
         SET last_accessed_by = $2, last_accessed_at = now(), access_count = access_count + 1
         WHERE id = $1`,
        [doc.id, req.user.profile.id]
      );
      await q(
        `INSERT INTO audit_logs (actor_id, action, entity_type, entity_id, details)
         VALUES ($1,'verification.document_view','verification_documents',$2,$3)`,
        [req.user.profile.id, doc.id, { docType: doc.doc_type, ownerProfileId: doc.owner_profile_id }]
      );
    });
    res.setHeader("Content-Type", String(doc.mime_type));
    res.setHeader("Cache-Control", "no-store, private");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Content-Length", String(doc.size_bytes));
    res.status(200).send(doc.data);
  })
);
async function loadSubmissionForReview(id) {
  const sub = (await query(
    `SELECT s.id, s.status, s.profile_id, s.business_id, s.level, s.cnic_number, s.method, s.code
       FROM verification_submissions s WHERE s.id = $1 LIMIT 1`,
    [id]
  ))[0];
  if (!sub) throw new ApiError(404, "not_found", "Submission not found.");
  return sub;
}
function assertReviewable(sub, adminProfileId) {
  if (sub.profile_id === adminProfileId) {
    throw new ApiError(403, "self_review_blocked", "Admin apni hi submission approve/reject nahi kar sakta.");
  }
  if (!["submitted", "in_review"].includes(String(sub.status))) {
    throw new ApiError(409, "already_decided", "Is submission par decision ho chuka hai.");
  }
}
verificationsRouter.post(
  "/admin/submissions/:id/approve",
  requireAuth,
  requireRole("admin"),
  validateBody(approveSchema),
  asyncHandler(async (req, res) => {
    const id = z5.string().uuid().safeParse(req.params.id);
    if (!id.success) throw new ApiError(400, "validation_error", "Invalid submission id.");
    const sub = await loadSubmissionForReview(id.data);
    assertReviewable(sub, req.user.profile.id);
    await withTransaction(async (q) => {
      await q(
        `UPDATE verification_submissions
         SET status='approved', reviewed_by=$2, reviewed_at=now(), updated_at=now()
         WHERE id=$1`,
        [sub.id, req.user.profile.id]
      );
      await q(
        `UPDATE businesses SET verification_level = 1, verified_at = now(), updated_at = now()
         WHERE id = $1`,
        [sub.business_id]
      );
      await q(
        `INSERT INTO audit_logs (actor_id, action, entity_type, entity_id, details)
         VALUES ($1,'verification.approve','verification_submissions',$2,$3)`,
        [req.user.profile.id, sub.id, { level: 1, method: sub.method ?? "cnic", code: sub.code ?? null, note: req.body.note ?? null, memberProfileId: sub.profile_id }]
      );
    });
    res.json({
      submission: { id: sub.id, status: "approved" },
      message: "Approved \u2014 member ab Level 1 Verified Station hai (badge + posting unlocked)."
    });
  })
);
verificationsRouter.post(
  "/admin/submissions/:id/reject",
  requireAuth,
  requireRole("admin"),
  validateBody(rejectSchema),
  asyncHandler(async (req, res) => {
    const id = z5.string().uuid().safeParse(req.params.id);
    if (!id.success) throw new ApiError(400, "validation_error", "Invalid submission id.");
    const sub = await loadSubmissionForReview(id.data);
    assertReviewable(sub, req.user.profile.id);
    await withTransaction(async (q) => {
      await q(
        `UPDATE verification_submissions
         SET status='rejected', reject_reason=$3, reviewed_by=$2, reviewed_at=now(), updated_at=now()
         WHERE id=$1`,
        [sub.id, req.user.profile.id, req.body.reason]
      );
      await q(
        `INSERT INTO audit_logs (actor_id, action, entity_type, entity_id, details)
         VALUES ($1,'verification.reject','verification_submissions',$2,$3)`,
        [req.user.profile.id, sub.id, { reason: req.body.reason, method: sub.method ?? "cnic", code: sub.code ?? null, memberProfileId: sub.profile_id }]
      );
      // Rotate pump code after reject: old paper code can never be reused.
      await q(`UPDATE pump_verification_codes SET used_at=now(), expires_at=now()
        WHERE profile_id=$1 AND business_id=$2 AND used_at IS NULL`, [sub.profile_id, sub.business_id]);
      await q(
        `INSERT INTO user_violations (user_id, type, reason, actor_id) VALUES ($1,'verification_rejected',$2,$3)`,
        [sub.profile_id, req.body.reason, req.user.profile.id]
      );
    });
    res.json({ submission: { id: sub.id, status: "rejected", rejectReason: req.body.reason } });
  })
);

// backend/src/routes/v1/admin.ts
import { Router as Router7 } from "express";
import { z as z6 } from "zod";
var listQuerySchema3 = z6.object({
  q: z6.string().trim().max(80).optional(),
  status: z6.enum(["active", "suspended", "all"]).default("all"),
  page: z6.coerce.number().int().min(1).default(1),
  limit: z6.coerce.number().int().min(1).max(50).default(50)
}).strict();
var suspendSchema = z6.object({ reason: z6.string().trim().min(5, "Reason zaroori hai (min 5 characters)").max(500) }).strict();
var reactivateSchema = z6.object({ note: z6.string().trim().max(500).optional() }).strict();
var adminRouter = Router7();
adminRouter.use(requireAuth, requireRole("admin"));
function effectiveRole(dbRole, email) {
  return email && config.adminEmails.has(email.trim().toLowerCase()) ? "admin" : dbRole;
}
adminRouter.get(
  "/members",
  validateQuery(listQuerySchema3),
  asyncHandler(async (req, res) => {
    const q = req.query.q?.trim() ?? "";
    const status = req.query.status;
    const page = Number(req.query.page);
    const limit = Number(req.query.limit);
    const params = [limit, (page - 1) * limit];
    let where = `p.status <> 'deletion_requested'`;
    if (status !== "all") {
      params.push(status);
      where += ` AND p.status = $${params.length}`;
    }
    if (q) {
      params.push(`%${q}%`);
      const n = params.length;
      where += ` AND (p.display_name ILIKE $${n} OR p.email ILIKE $${n} OR p.phone ILIKE $${n} OR b.name ILIKE $${n})`;
    }
    const rows = await query(
      `SELECT p.id, p.display_name, p.email, p.phone, p.account_type, p.role AS db_role,
              p.status, p.province, p.district, p.suspended_reason, p.suspended_until, p.created_at,
              b.name AS business_name, b.verification_level
       FROM profiles p
       LEFT JOIN businesses b ON b.owner_id = p.id
       WHERE ${where}
       ORDER BY (b.verification_level > 0) DESC, p.created_at DESC
       LIMIT $1 OFFSET $2`,
      params
    );
    res.json({
      members: rows.map((r) => ({
        id: r.id,
        displayName: r.display_name,
        email: r.email,
        phone: r.phone,
        accountType: r.account_type,
        role: effectiveRole(String(r.db_role), r.email),
        status: r.status,
        province: r.province,
        district: r.district,
        suspendedReason: r.suspended_reason,
        suspendedUntil: r.suspended_until,
        createdAt: r.created_at,
        business: r.business_name ? { name: r.business_name, verificationLevel: Number(r.verification_level ?? 0) } : null
      })),
      page,
      limit
    });
  })
);
async function loadMember(id) {
  const m = (await query(`SELECT id, email, status FROM profiles WHERE id = $1 LIMIT 1`, [id]))[0];
  if (!m) throw new ApiError(404, "not_found", "Member not found.");
  return m;
}
adminRouter.post(
  "/members/:id/suspend",
  validateBody(suspendSchema),
  asyncHandler(async (req, res) => {
    const id = z6.string().uuid().safeParse(req.params.id);
    if (!id.success) throw new ApiError(400, "validation_error", "Invalid member id.");
    const m = await loadMember(id.data);
    if (m.id === req.user.profile.id) {
      throw new ApiError(403, "self_action_blocked", "Admin apna khud ka account is endpoint se suspend nahi kar sakta.");
    }
    if (m.email && config.adminEmails.has(String(m.email).trim().toLowerCase())) {
      throw new ApiError(403, "admin_protected", "ADMIN_EMAILS wale account ko is endpoint se suspend nahi kiya ja sakta.");
    }
    if (m.status === "suspended") {
      throw new ApiError(409, "already_suspended", "Yeh account pehle se suspended hai.");
    }
    await query(
      `UPDATE profiles SET status='suspended', suspended_reason=$2, suspended_until=NULL, updated_at=now() WHERE id=$1`,
      [m.id, req.body.reason]
    );
    await query(
      `INSERT INTO audit_logs (actor_id, action, entity_type, entity_id, details)
       VALUES ($1,'member.suspend','profiles',$2,$3)`,
      [req.user.profile.id, m.id, { reason: req.body.reason }]
    );
    res.json({ member: { id: m.id, status: "suspended" }, message: "Account suspended \u2014 user ko sign-in par friendly message milegi." });
  })
);
adminRouter.post(
  "/members/:id/reactivate",
  validateBody(reactivateSchema),
  asyncHandler(async (req, res) => {
    const id = z6.string().uuid().safeParse(req.params.id);
    if (!id.success) throw new ApiError(400, "validation_error", "Invalid member id.");
    const m = await loadMember(id.data);
    if (m.status !== "suspended") {
      throw new ApiError(409, "not_suspended", "Yeh account suspended nahi hai.");
    }
    await query(
      `UPDATE profiles SET status='active', suspended_reason=NULL, suspended_until=NULL, updated_at=now() WHERE id=$1`,
      [m.id]
    );
    await query(
      `INSERT INTO audit_logs (actor_id, action, entity_type, entity_id, details)
       VALUES ($1,'member.reactivate','profiles',$2,$3)`,
      [req.user.profile.id, m.id, { note: req.body.note ?? null }]
    );
    res.json({ member: { id: m.id, status: "active" }, message: "Account dobara active \u2014 user ab sign-in kar sakta hai." });
  })
);

// backend/src/routes/v1/stubs.ts
import { Router as Router8 } from "express";
function notImplemented(feature, stage) {
  return asyncHandler(async (_req, res) => {
    res.status(501).json({
      error: "not_implemented",
      message: `${feature} is not implemented yet \u2014 it is planned for stage ${stage}. This endpoint never returns fake or simulated data.`,
      details: { feature, stage }
    });
  });
}

// ---- Admin dashboard: rates, users, block, violations, stats ----
// Every admin action writes audit_logs + (for user actions) user_violations.
async function recordViolation(q, userId, type, reason, actorId) {
  await q(
    `INSERT INTO user_violations (user_id, type, reason, actor_id) VALUES ($1,$2,$3,$4)`,
    [userId, type, reason ?? null, actorId]
  );
}
async function audit(q, actorId, action, entityType, entityId, details) {
  await q(
    `INSERT INTO audit_logs (actor_id, action, entity_type, entity_id, details) VALUES ($1,$2,$3,$4,$5)`,
    [actorId, action, entityType, entityId, details ?? {}]
  );
}
function mapRate(r) {
  return r ? {
    id: r.id,
    petrol: Number(r.petrol),
    diesel: Number(r.diesel),
    effectiveDate: r.effective_date,
    source: r.source,
    publishedBy: r.published_by_name ?? null,
    createdAt: r.created_at
  } : null;
}
var rateSchema = z6.object({
  petrol: z6.number().positive().max(2000),
  diesel: z6.number().positive().max(2000),
  effectiveDate: z6.string().regex(/^\d{4}-\d{2}-\d{2}$/, "Effective date required (YYYY-MM-DD)"),
  source: z6.string().trim().min(2).max(200)
}).strict();
adminRouter.get("/stats", asyncHandler(async (_req, res) => {
  const rows = await query(
    `SELECT
       (SELECT COUNT(*) FROM profiles WHERE status <> 'deletion_requested') AS total_users,
       (SELECT COUNT(*) FROM profiles WHERE status <> 'deletion_requested' AND (
          email ~* '^(qa|test)[-_.]' OR email ILIKE '%@dealerhub.pk'
          OR display_name ~* '\\m(qa|test)\\M')) AS test_users,
       (SELECT COUNT(DISTINCT owner_id) FROM businesses WHERE verification_level > 0 AND status='active') AS verified,
       (SELECT COUNT(*) FROM verification_submissions WHERE status IN ('submitted','in_review')) AS pending,
       (SELECT COUNT(*) FROM posts WHERE hidden = false) AS posts,
       (SELECT COUNT(*) FROM profiles WHERE status = 'suspended' AND (suspended_until IS NULL OR suspended_until > now())) AS blocked`
  );
  const r = rows[0];
  res.json({ stats: {
    users: Number(r.total_users) - Number(r.test_users),
    totalUsers: Number(r.total_users), testUsers: Number(r.test_users),
    verified: Number(r.verified), pending: Number(r.pending),
    posts: Number(r.posts), blocked: Number(r.blocked)
  }});
}));
adminRouter.get("/rates", asyncHandler(async (_req, res) => {
  const rows = await query(
    `SELECT fr.*, p.display_name AS published_by_name FROM fuel_rates fr
     LEFT JOIN profiles p ON p.id = fr.published_by
     ORDER BY fr.effective_date DESC, fr.created_at DESC LIMIT 30`
  );
  res.json({ rates: rows.map(mapRate), latest: mapRate(rows[0]) });
}));
adminRouter.post("/rates", validateBody(rateSchema), asyncHandler(async (req, res) => {
  const row = await withTransaction(async (q) => {
    const inserted = await q(
      `INSERT INTO fuel_rates (petrol, diesel, effective_date, source, published_by)
       VALUES ($1,$2,$3,$4,$5) RETURNING *`,
      [req.body.petrol, req.body.diesel, req.body.effectiveDate, req.body.source, req.user.profile.id]
    );
    await audit(q, req.user.profile.id, "rates.publish", "fuel_rates", inserted[0].id, req.body);
    return inserted[0];
  });
  res.status(201).json({ rate: mapRate(row) });
}));
var usersQuerySchema = z6.object({
  q: z6.string().trim().max(80).optional(),
  status: z6.enum(["active", "suspended", "all"]).default("all"),
  verified: z6.enum(["yes", "no", "all"]).default("all"),
  page: z6.coerce.number().int().min(1).default(1),
  limit: z6.coerce.number().int().min(1).max(50).default(50)
}).strict();
adminRouter.get("/users", validateQuery(usersQuerySchema), asyncHandler(async (req, res) => {
  const { q, status, verified, page, limit } = req.query;
  const params = [limit, (page - 1) * limit];
  let where = `p.status <> 'deletion_requested'`;
  if (status !== "all") { params.push(status); where += ` AND p.status = $${params.length}`; }
  if (q) {
    params.push(`%${q}%`);
    const n = params.length;
    where += ` AND (p.display_name ILIKE $${n} OR p.email ILIKE $${n} OR p.phone ILIKE $${n} OR b.name ILIKE $${n})`;
  }
  if (verified === "yes") where += ` AND COALESCE(b.verification_level,0) > 0`;
  if (verified === "no") where += ` AND COALESCE(b.verification_level,0) = 0`;
  const rows = await query(
    `SELECT p.id, p.display_name, p.email, p.phone, p.account_type, p.role AS db_role,
            p.status, p.province, p.district, p.suspended_reason, p.suspended_until, p.created_at,
            b.name AS business_name, b.company, b.verification_level,
            (SELECT COUNT(*) FROM user_violations v WHERE v.user_id = p.id) AS violation_count,
            (SELECT s.id FROM verification_submissions s WHERE s.profile_id = p.id
              AND s.status IN ('submitted','in_review') ORDER BY s.submitted_at DESC LIMIT 1) AS pending_submission_id,
            (SELECT mp.name FROM memberships m JOIN membership_plans mp ON mp.id = m.plan_id
              WHERE m.profile_id = p.id AND m.status IN ('active','grace')
              ORDER BY m.expires_at DESC NULLS LAST LIMIT 1) AS membership_name
     FROM profiles p
     LEFT JOIN LATERAL (
       SELECT name, company, verification_level FROM businesses
        WHERE owner_id = p.id ORDER BY verification_level DESC, created_at LIMIT 1
     ) b ON true
     WHERE ${where}
     ORDER BY p.created_at DESC LIMIT $1 OFFSET $2`,
    params
  );
  res.json({ users: rows.map((r) => ({
    id: r.id, displayName: r.display_name, email: r.email, phone: r.phone,
    accountType: r.account_type, role: effectiveRole(String(r.db_role), r.email),
    status: r.status, province: r.province, district: r.district,
    suspendedReason: r.suspended_reason, suspendedUntil: r.suspended_until,
    createdAt: r.created_at,
    business: r.business_name ? { name: r.business_name, company: r.company, verificationLevel: Number(r.verification_level ?? 0) } : null,
    membership: r.membership_name ?? null,
    violationCount: Number(r.violation_count ?? 0),
    pendingSubmissionId: r.pending_submission_id ?? null
  })), page, limit });
}));
var blockSchema = z6.object({
  type: z6.enum(["temporary", "permanent"]),
  days: z6.number().int().min(1).max(365).optional(),
  reason: z6.string().trim().min(5).max(500)
}).strict().refine((v) => v.type !== "temporary" || (v.days ?? 0) >= 1, {
  message: "Temporary block needs days (1-365)"
});
async function guardBlockTarget(req, id) {
  const m = await loadMember(id);
  if (m.id === req.user.profile.id) {
    throw new ApiError(403, "self_action_blocked", "You cannot block your own account.");
  }
  if (m.email && config.adminEmails.has(String(m.email).trim().toLowerCase())) {
    throw new ApiError(403, "admin_protected", "Admin accounts cannot be blocked.");
  }
  return m;
}
adminRouter.post("/users/:id/block", validateBody(blockSchema), asyncHandler(async (req, res) => {
  const id = z6.string().uuid().safeParse(req.params.id);
  if (!id.success) throw new ApiError(400, "validation_error", "Invalid user id.");
  const m = await guardBlockTarget(req, id.data);
  const until = req.body.type === "temporary"
    ? new Date(Date.now() + req.body.days * 864e5).toISOString() : null;
  await withTransaction(async (q) => {
    await q(
      `UPDATE profiles SET status='suspended', suspended_reason=$2, suspended_until=$3, updated_at=now() WHERE id=$1`,
      [m.id, req.body.reason, until]
    );
    await recordViolation(q, m.id, req.body.type === "temporary" ? "block_temp" : "block_permanent",
      req.body.reason, req.user.profile.id);
    await audit(q, req.user.profile.id, "user.block", "profiles", m.id,
      { type: req.body.type, days: req.body.days ?? null, until, reason: req.body.reason });
  });
  res.json({ user: { id: m.id, status: "suspended", suspendedUntil: until } });
}));
adminRouter.post("/users/:id/unblock", validateBody(reactivateSchema), asyncHandler(async (req, res) => {
  const id = z6.string().uuid().safeParse(req.params.id);
  if (!id.success) throw new ApiError(400, "validation_error", "Invalid user id.");
  const m = await loadMember(id.data);
  if (m.status !== "suspended") throw new ApiError(409, "not_suspended", "This account is not blocked.");
  await withTransaction(async (q) => {
    await q(
      `UPDATE profiles SET status='active', suspended_reason=NULL, suspended_until=NULL, updated_at=now() WHERE id=$1`,
      [m.id]
    );
    await recordViolation(q, m.id, "unblock", req.body.note ?? null, req.user.profile.id);
    await audit(q, req.user.profile.id, "user.unblock", "profiles", m.id, { note: req.body.note ?? null });
  });
  res.json({ user: { id: m.id, status: "active" } });
}));
adminRouter.get("/users/:id/violations", asyncHandler(async (req, res) => {
  const id = z6.string().uuid().safeParse(req.params.id);
  if (!id.success) throw new ApiError(400, "validation_error", "Invalid user id.");
  await loadMember(id.data);
  const rows = await query(
    `SELECT v.id, v.type, v.reason, v.created_at, a.display_name AS actor_name
     FROM user_violations v LEFT JOIN profiles a ON a.id = v.actor_id
     WHERE v.user_id = $1 ORDER BY v.created_at DESC LIMIT 100`,
    [id.data]
  );
  res.json({ violations: rows.map((r) => ({
    id: r.id, type: r.type, reason: r.reason, createdAt: r.created_at, actorName: r.actor_name
  }))});
}));
var warningSchema = z6.object({
  type: z6.enum(["warning", "manual_note"]).default("warning"),
  reason: z6.string().trim().min(3).max(500)
}).strict();
adminRouter.post("/users/:id/violations", validateBody(warningSchema), asyncHandler(async (req, res) => {
  const id = z6.string().uuid().safeParse(req.params.id);
  if (!id.success) throw new ApiError(400, "validation_error", "Invalid user id.");
  const m = await loadMember(id.data);
  await withTransaction(async (q) => {
    await recordViolation(q, m.id, req.body.type, req.body.reason, req.user.profile.id);
    await audit(q, req.user.profile.id, "user.violation_add", "profiles", m.id, req.body);
  });
  res.status(201).json({ ok: true });
}));
var hideSchema = z6.object({ reason: z6.string().trim().min(3).max(500) }).strict();
adminRouter.post("/posts/:id/hide", validateBody(hideSchema), asyncHandler(async (req, res) => {
  const id = z6.string().uuid().safeParse(req.params.id);
  if (!id.success) throw new ApiError(400, "validation_error", "Invalid post id.");
  const post = (await query("SELECT id, author_id FROM posts WHERE id = $1", [id.data]))[0];
  if (!post) throw new ApiError(404, "not_found", "Post not found.");
  await withTransaction(async (q) => {
    await q("UPDATE posts SET hidden=true, hidden_reason=$2, hidden_by=$3, updated_at=now() WHERE id=$1",
      [post.id, req.body.reason, req.user.profile.id]);
    await recordViolation(q, post.author_id, "post_hidden", req.body.reason, req.user.profile.id);
    await audit(q, req.user.profile.id, "post.hide", "posts", post.id, { reason: req.body.reason });
  });
  res.json({ ok: true });
}));
adminRouter.post("/comments/:id/hide", validateBody(hideSchema), asyncHandler(async (req, res) => {
  const id = z6.string().uuid().safeParse(req.params.id);
  if (!id.success) throw new ApiError(400, "validation_error", "Invalid comment id.");
  const comment = (await query("SELECT id, author_id FROM comments WHERE id = $1", [id.data]))[0];
  if (!comment) throw new ApiError(404, "not_found", "Comment not found.");
  await withTransaction(async (q) => {
    await q("UPDATE comments SET hidden=true, updated_at=now() WHERE id=$1", [comment.id]);
    await recordViolation(q, comment.author_id, "comment_hidden", req.body.reason, req.user.profile.id);
    await audit(q, req.user.profile.id, "comment.hide", "comments", comment.id, { reason: req.body.reason });
  });
  res.json({ ok: true });
}));
// Signed-in latest published fuel rate (feed board + alerts).
var ratesRouter = Router7();
ratesRouter.get("/latest", optionalAuth, asyncHandler(async (_req, res) => {
  const rows = await query(
    `SELECT fr.*, p.display_name AS published_by_name FROM fuel_rates fr
     LEFT JOIN profiles p ON p.id = fr.published_by
     ORDER BY fr.effective_date DESC, fr.created_at DESC LIMIT 1`
  );
  res.json({ rate: mapRate(rows[0]) });
}));


var membershipsRouter = Router8();
membershipsRouter.get("/me", notImplemented("My membership + plan details", "P2"));
membershipsRouter.post("/", notImplemented("Start a membership purchase", "P2"));
var paymentsRouter = Router8();
paymentsRouter.post("/intents", notImplemented("Create a payment intent (reference + instructions)", "P2"));
paymentsRouter.post("/:id/proof", notImplemented("Submit payment proof (transaction id + document)", "P2"));
paymentsRouter.get("/me", notImplemented("My payment history", "P2"));
paymentsRouter.post("/admin/:id/review", notImplemented("Admin confirm/reject payment (server-side only)", "P2"));
var alertsRouter = Router8();
alertsRouter.get("/", notImplemented("Industry alerts", "P2"));
alertsRouter.post("/admin", notImplemented("Publish an official alert (admin)", "P2"));
var notificationsRouter = Router8();
notificationsRouter.get("/", notImplemented("In-app notifications", "P2"));
notificationsRouter.post("/:id/read", notImplemented("Mark notification read", "P2"));
notificationsRouter.post("/device-token", notImplemented("Register FCM device token", "P2"));
var accountDeletionRouter = Router8();
accountDeletionRouter.post(
  "/request",
  notImplemented("Account deletion request (Play Store requirement)", "P2")
);

// backend/src/index.ts
function createApp() {
  initFirebase();
  const app2 = express();
  app2.disable("x-powered-by");
  app2.use(helmet());
  app2.set("trust proxy", 1);
  const allowedOrigins = new Set(config.corsOrigins);
  if (config.allowCapacitorOrigin) {
    allowedOrigins.add("https://localhost");
    allowedOrigins.add("capacitor://localhost");
  }
  app2.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin && !allowedOrigins.has(origin)) {
      res.status(403).json({
        error: "origin_forbidden",
        message: "This origin is not allowed to call the DealerHub PK API."
      });
      return;
    }
    next();
  });
  app2.use(
    cors({
      origin: true,
      // already gated by the 403 guard above
      methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
      maxAge: 86400
    })
  );
  app2.use("/api/v1/verifications", express.json({ limit: "12mb" }));
  app2.use("/api/v1/profile", express.json({ limit: "2mb" }));
  app2.use(express.json({ limit: "1mb" }));
  app2.use("/", healthRouter);
  app2.use("/api/v1", apiLimiter);
  const v1 = express.Router();
  v1.use(healthRouter);
  v1.use("/auth", authLimiter, authRouter);
  v1.use("/profiles", profilesRouter);
  v1.use("/businesses", businessesRouter);
  v1.use("/verifications", verificationsRouter); // uploadLimiter is POST-only inside the router
  v1.use("/admin", adminRouter);
  v1.use("/rates", ratesRouter);
  v1.use("/posts", postsRouter);
  v1.use("/profile", profileRouter);
  v1.use("/inbox", inboxRouter);
  v1.use("/memberships", membershipsRouter);
  v1.use("/payments", paymentsRouter);
  v1.use("/alerts", alertsRouter);
  v1.use("/notifications", notificationsRouter);
  v1.use("/account-deletion", accountDeletionRouter);
  app2.use("/api/v1", v1);
  app2.use("/api/v1/posts", writeLimiter);
  app2.use((_req, res) => {
    res.status(404).json({ error: "not_found", message: "Unknown endpoint. API base is /api/v1." });
  });
  app2.use(errorMiddleware);
  return app2;
}
var app = createApp();
if (!process.env.VERCEL) {
  app.listen(config.port, () => {
    const caps = [
      `db=${config.databaseUrl ? "configured" : "NOT configured"}`,
      "firebase=" + (config.firebaseServiceAccount ? "service-account" : "project-id-only (verify-only)"),
      `adminEmails=${config.adminEmails.size > 0 ? "configured" : "NOT configured"}`
    ].join(" ");
    console.log(`[api] DealerHub PK backend v0.2.0 listening on :${config.port} (${caps})`);
    if (!config.databaseUrl) {
      console.log("[api] NOTE: DATABASE_URL is not set \u2014 endpoints that need the database will answer 503 (never fake data).");
    }
    if (config.adminEmails.size === 0) {
      console.log("[api] NOTE: ADMIN_EMAILS is not set \u2014 no account will get the admin role.");
    }
  });
}
export {
  app,
  createApp
};
