// src/index.ts
import express from "express";
import helmet from "helmet";
import cors from "cors";

// src/config.ts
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
  corsOrigins: env("CORS_ORIGINS").split(",").map((s) => s.trim()).filter(Boolean),
  allowCapacitorOrigin: boolEnv("ALLOW_CAPACITOR_ORIGIN", true),
  rateLimit: {
    windowMin: intEnv("RATE_LIMIT_WINDOW_MIN", 15),
    max: intEnv("RATE_LIMIT_MAX", 300),
    authMax: intEnv("RATE_LIMIT_AUTH_MAX", 20)
  }
};
var capabilities = {
  database: config.databaseUrl.length > 0,
  firebaseAdmin: firebaseServiceAccount !== null || // Project-id-only mode can still verify ID tokens against public certs.
  config.firebaseProjectId.length > 0,
  firebaseAdminFull: firebaseServiceAccount !== null
};

// src/firebase.ts
import admin from "firebase-admin";
import { createRemoteJWKSet, jwtVerify } from "jose";

// src/errors.ts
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

// src/firebase.ts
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
      name: typeof claims.name === "string" ? claims.name : null,
      picture: typeof claims.picture === "string" ? claims.picture : null
    };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    throw new ApiError(401, "invalid_token", `Authentication failed: ${msg}`);
  }
}

// src/middleware/rateLimit.ts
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

// src/routes/health.ts
import { Router } from "express";

// src/db.ts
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
      max: 10,
      idleTimeoutMillis: 3e4,
      connectionTimeoutMillis: 1e4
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

// src/routes/health.ts
var VERSION = "0.1.0";
async function report() {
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
  return {
    status: database === "ok" && capabilities.firebaseAdmin ? "ok" : "degraded",
    version: VERSION,
    uptimeSec: Math.floor(process.uptime()),
    capabilities: {
      database: capabilities.database,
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

// src/routes/v1/auth.ts
import { Router as Router2 } from "express";
import { z } from "zod";

// src/middleware/auth.ts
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
      throw new ApiError(
        403,
        "account_suspended",
        "This account is suspended. Contact support (support@dealerhub.pk) to appeal."
      );
    }
    req.user = { ...user, profile };
    next();
  } catch (e) {
    next(e);
  }
}

// src/middleware/validate.ts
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

// src/routes/v1/auth.ts
var registrationSchema = z.object({
  displayName: z.string().trim().min(2).max(80).optional(),
  phone: z.string().trim().regex(/^0?3\d{2}[- ]?\d{7}$/, "Pakistani mobile number expected (03xx-xxxxxxx)").optional(),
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
           updated_at = now()
         WHERE id = $5 AND (display_name IS NULL OR phone IS NULL OR province IS NULL OR district IS NULL)`,
        [
          body.displayName ?? null,
          body.phone ?? null,
          body.province ?? null,
          body.district ?? null,
          user.profile.id
        ]
      );
    }
    if (body.businessName) {
      await withTransaction(async (q) => {
        const existing = await q(
          "SELECT id FROM businesses WHERE owner_id = $1 LIMIT 1",
          [user.profile.id]
        );
        if (existing.length === 0) {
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
    const profile = (await query("SELECT * FROM profiles WHERE id = $1", [user.profile.id]))[0];
    const business = (await query(
      `SELECT id, name, company, category, province, district, address, verification_level,
                featured_until, status, created_at
         FROM businesses WHERE owner_id = $1 ORDER BY created_at LIMIT 1`,
      [user.profile.id]
    ))[0];
    const membership = (await query(
      `SELECT m.id, p.code AS plan_code, p.name AS plan_name, m.status, m.expires_at, m.grace_until
         FROM memberships m JOIN membership_plans p ON p.id = m.plan_id
         WHERE m.profile_id = $1 AND m.status IN ('active','grace')
         ORDER BY m.expires_at DESC NULLS LAST LIMIT 1`,
      [user.profile.id]
    ))[0];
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
        role: profile.role,
        // server-controlled
        status: profile.status,
        // server-controlled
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

// src/routes/v1/profiles.ts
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
      role: p.role,
      status: p.status,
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

// src/routes/v1/posts.ts
import { Router as Router4 } from "express";
import { z as z3 } from "zod";
var listQuerySchema = z3.object({
  sort: z3.enum(["latest", "popular"]).default("latest"),
  category: z3.string().trim().max(40).optional(),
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
    likeCount: Number(row.like_count ?? 0),
    commentCount: Number(row.comment_count ?? 0),
    likedByMe: row.liked_by_me === true,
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
  SELECT p.id, p.text, p.category, p.is_announcement, p.pinned, p.created_at,
         a.id AS author_id, a.display_name, a.account_type, a.role AS author_role,
         b.name AS business_name, b.verification_level,
         (SELECT COUNT(*) FROM post_reactions r WHERE r.post_id = p.id) AS like_count,
         (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id AND c.hidden = false) AS comment_count,
         EXISTS (SELECT 1 FROM post_reactions r WHERE r.post_id = p.id AND r.profile_id = $1) AS liked_by_me
  FROM posts p
  JOIN profiles a ON a.id = p.author_id AND a.status = 'active'
  LEFT JOIN businesses b ON b.id = p.business_id
  WHERE p.hidden = false`;
postsRouter.get(
  "/",
  requireAuth,
  validateQuery(listQuerySchema),
  asyncHandler(async (req, res) => {
    const q = req.query;
    const me = req.user.profile.id;
    const offset = (q.page - 1) * q.limit;
    const order = q.sort === "popular" ? "pinned DESC, like_count DESC, p.created_at DESC" : "pinned DESC, p.created_at DESC";
    const params = [me];
    let i = 1;
    let where = "";
    if (q.category) {
      params.push(q.category);
      where = ` AND p.category = $${++i}`;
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
    const exists = await query(
      "SELECT id FROM posts WHERE id = $1 AND hidden = false",
      [id.data]
    );
    if (exists.length === 0) throw new ApiError(404, "not_found", "Post not found.");
    const already = await query("SELECT 1 FROM post_reactions WHERE post_id = $1 AND profile_id = $2", [id.data, me]);
    if (already.length > 0) {
      await query("DELETE FROM post_reactions WHERE post_id = $1 AND profile_id = $2", [id.data, me]);
      res.json({ liked: false });
    } else {
      await query("INSERT INTO post_reactions (post_id, profile_id) VALUES ($1,$2)", [id.data, me]);
      res.json({ liked: true });
    }
  })
);
postsRouter.get(
  "/:id/comments",
  requireAuth,
  asyncHandler(async (req, res) => {
    const id = z3.string().uuid().safeParse(req.params.id);
    if (!id.success) throw new ApiError(400, "validation_error", "Invalid post id.");
    const rows = await query(
      `SELECT c.id, c.text, c.created_at, a.id AS author_id, a.display_name, b.name AS business_name,
              b.verification_level
       FROM comments c
       JOIN profiles a ON a.id = c.author_id AND a.status = 'active'
       LEFT JOIN businesses b ON b.owner_id = a.id
       WHERE c.post_id = $1 AND c.hidden = false
       ORDER BY c.created_at ASC LIMIT 100`,
      [id.data]
    );
    res.json({ comments: rows });
  })
);
postsRouter.post(
  "/:id/comments",
  requireAuth,
  validateBody(commentSchema),
  asyncHandler(async (req, res) => {
    const id = z3.string().uuid().safeParse(req.params.id);
    if (!id.success) throw new ApiError(400, "validation_error", "Invalid post id.");
    const me = req.user.profile;
    const lvl = await authorVerificationLevel(me.id);
    if (lvl < 1) {
      throw new ApiError(403, "verification_required", "Only verified members can comment.");
    }
    const exists = await query(
      "SELECT id FROM posts WHERE id = $1 AND hidden = false",
      [id.data]
    );
    if (exists.length === 0) throw new ApiError(404, "not_found", "Post not found.");
    const row = (await query(
      `INSERT INTO comments (post_id, author_id, text) VALUES ($1,$2,$3) RETURNING id, created_at`,
      [id.data, me.id, req.body.text]
    ))[0];
    res.status(201).json({ id: row.id, text: req.body.text, createdAt: row.created_at });
  })
);

// src/routes/v1/stubs.ts
import { Router as Router5 } from "express";
function notImplemented(feature, stage) {
  return asyncHandler(async (_req, res) => {
    res.status(501).json({
      error: "not_implemented",
      message: `${feature} is not implemented yet \u2014 it is planned for stage ${stage}. This endpoint never returns fake or simulated data.`,
      details: { feature, stage }
    });
  });
}
var businessesRouter = Router5();
businessesRouter.get("/", notImplemented("Business directory (stations)", "P1"));
businessesRouter.get("/:id", notImplemented("Station profile", "P1"));
businessesRouter.patch("/:id", notImplemented("Station profile update", "P1"));
var verificationsRouter = Router5();
verificationsRouter.post("/submissions", notImplemented("Submit Level 1/2 verification", "P1"));
verificationsRouter.get("/submissions/me", notImplemented("My verification status", "P1"));
verificationsRouter.post("/submissions/:id/documents", notImplemented("Upload verification document", "P1"));
verificationsRouter.get("/admin/submissions", notImplemented("Admin verification queue", "P1"));
var membershipsRouter = Router5();
membershipsRouter.get("/me", notImplemented("My membership + plan details", "P2"));
membershipsRouter.post("/", notImplemented("Start a membership purchase", "P2"));
var paymentsRouter = Router5();
paymentsRouter.post("/intents", notImplemented("Create a payment intent (reference + instructions)", "P2"));
paymentsRouter.post("/:id/proof", notImplemented("Submit payment proof (transaction id + document)", "P2"));
paymentsRouter.get("/me", notImplemented("My payment history", "P2"));
paymentsRouter.post("/admin/:id/review", notImplemented("Admin confirm/reject payment (server-side only)", "P2"));
var alertsRouter = Router5();
alertsRouter.get("/", notImplemented("Industry alerts", "P2"));
alertsRouter.post("/admin", notImplemented("Publish an official alert (admin)", "P2"));
var notificationsRouter = Router5();
notificationsRouter.get("/", notImplemented("In-app notifications", "P2"));
notificationsRouter.post("/:id/read", notImplemented("Mark notification read", "P2"));
notificationsRouter.post("/device-token", notImplemented("Register FCM device token", "P2"));
var accountDeletionRouter = Router5();
accountDeletionRouter.post(
  "/request",
  notImplemented("Account deletion request (Play Store requirement)", "P2")
);

// src/index.ts
initFirebase();
var app = express();
app.disable("x-powered-by");
app.use(helmet());
app.set("trust proxy", 1);
var allowedOrigins = new Set(config.corsOrigins);
if (config.allowCapacitorOrigin) {
  allowedOrigins.add("https://localhost");
  allowedOrigins.add("capacitor://localhost");
}
app.use((req, res, next) => {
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
app.use(
  cors({
    origin: true,
    // already gated by the 403 guard above
    methods: ["GET", "POST", "PATCH", "DELETE"],
    maxAge: 86400
  })
);
app.use(express.json({ limit: "1mb" }));
app.use("/", healthRouter);
app.use("/api/v1", apiLimiter);
var v1 = express.Router();
v1.use(healthRouter);
v1.use("/auth", authLimiter, authRouter);
v1.use("/profiles", profilesRouter);
v1.use("/businesses", businessesRouter);
v1.use("/verifications", verificationsRouter);
v1.use("/posts", postsRouter);
v1.use("/memberships", membershipsRouter);
v1.use("/payments", paymentsRouter);
v1.use("/alerts", alertsRouter);
v1.use("/notifications", notificationsRouter);
v1.use("/account-deletion", accountDeletionRouter);
app.use("/api/v1", v1);
app.use("/api/v1/posts", writeLimiter);
app.use((_req, res) => {
  res.status(404).json({ error: "not_found", message: "Unknown endpoint. API base is /api/v1." });
});
app.use(errorMiddleware);
var index_default = app;
if (!process.env.VERCEL) app.listen(config.port, () => {
  const caps = [
    `db=${config.databaseUrl ? "configured" : "NOT configured"}`,
    "firebase=" + (config.firebaseServiceAccount ? "service-account" : "project-id-only (verify-only)")
  ].join(" ");
  console.log(`[api] DealerHub PK backend v0.1.0 listening on :${config.port} (${caps})`);
  if (!config.databaseUrl) {
    console.log("[api] NOTE: DATABASE_URL is not set \u2014 endpoints that need the database will answer 503 (never fake data).");
  }
});
export {
  index_default as default
};
