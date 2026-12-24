// DealerHub PK — Vercel serverless entry.
// Imports the Express app from the bundled server.mjs (which does NOT listen
// when running on Vercel) and exports it as the function handler.
import { app } from "../server.mjs";
export default app;
