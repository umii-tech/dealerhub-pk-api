# DealerHub PK API
Node/Express backend: Firebase Auth token verification + Neon PostgreSQL.
Deploy: Render free web service (render.yaml). Env: DATABASE_URL (secret, host only), FIREBASE_PROJECT_ID=dealerhub-pk, CORS_ORIGINS, ALLOW_CAPACITOR_ORIGIN=true.
Health: /healthz and /api/v1/healthz. Migrations run on start (idempotent).
