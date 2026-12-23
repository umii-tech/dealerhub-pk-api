import app from "../server.mjs";
import { runMigrations } from "../migrate-lib.mjs";
try { await runMigrations(); } catch (e) { console.error("migration error", e.message); }
export default app;




