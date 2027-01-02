// DealerHub PK — Vercel serverless entry.
// Runs pending DB migrations once per cold start (memoized) before the
// first request is handled, so schema fixes (e.g. migration 0008
// verification columns) actually reach the live Neon database. Migration
// failure is logged but never kills the app: health and already-migrated
// endpoints keep working, and the next cold start retries.
import { app } from "../server.mjs";
import { runMigrations } from "../migrate-lib.mjs";

let migrationsPromise = null;

function ensureMigrations() {
  if (!migrationsPromise) {
    migrationsPromise = (async () => {
      if (!process.env.DATABASE_URL) {
        console.error("[api] DATABASE_URL not set — skipping migrations.");
        return;
      }
      try {
        const result = await runMigrations(process.env.DATABASE_URL, () => {});
        if (result.applied.length > 0) {
          console.log("[api] Migrations applied:", result.applied.join(", "));
        }
      } catch (err) {
        console.error("[api] Migration failed (app continues):", err?.message ?? err);
      }
    })();
  }
  return migrationsPromise;
}

export default async function handler(req, res) {
  // Health checks never wait on migrations (they were blocking first
  // request for seconds on cold start); kick migrations off in background.
  const path = (req.url || "").split("?")[0];
  if (path.endsWith("/healthz")) {
    void ensureMigrations();
    return app(req, res);
  }
  await ensureMigrations();
  return app(req, res);
}
