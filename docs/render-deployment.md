# KRYPTRION — Render Deployment Configuration & Runbook

This runbook defines the deployment configuration for hosting the standalone **KRYPTRION LangGraph AI Engine** as a Docker Web Service on **Render**, while retaining the existing website and Express backend on **Google Cloud Run** and the database on **Supabase** (via **Supabase Session Pooler**).

> **Scope:** The existing website/Express Google Cloud Run service and existing `public` / `rag` database schemas remain untouched. Never commit `.env` or real secret values to Git.

---

## 1. Render Service & Container Configuration

- **Blueprint manifest:** [render.yaml](../render.yaml)
- **Service type / runtime:** Render Web Service (`runtime: docker`) using [Dockerfile](../Dockerfile) and [.dockerignore](../.dockerignore).
- **Port & binding:** Render automatically injects `PORT` and routes HTTP traffic to `0.0.0.0:$PORT`. [Dockerfile](../Dockerfile) runs `exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8080}"` as non-root `appuser` (`UID/GID 10001`).
- **Health check (`healthCheckPath`):**
  - Configure Render's `healthCheckPath` to **`/health/live`**.
  - `/health/live` returns `200 OK` whenever the FastAPI process is running without contacting Supabase or Groq, preventing transient Supabase blips from failing Render deploys or restarting healthy processes.
  - **`/health/ready`** remains the dependency-readiness endpoint (verifying compiled LangGraph workflow + `SELECT 1` Supabase connectivity, returning `503` when unavailable) for post-deploy verification and monitoring.

---

## 2. Environment Variables (Names Only)

Configure these in the Render Dashboard (or via [render.yaml](../render.yaml) with `sync: false` for secrets). Never bake secrets into Docker image layers or commit them to Git.

### Secret Environment Variables
- `API_SECRET`: Cryptographically random, `>= 32` UTF-8 bytes; shared exclusively with the Express backend.
- `DATABASE_URL`: Supabase **Session Pooler** connection string for the least-privilege `kryptrion_engine_runtime` role (`NOBYPASSRLS`, `SELECT, INSERT` on `soc_engine` only).
- `GROQ_API_KEY`: Server-side Groq API key.

### Non-Secret Environment Variables
- `APP_ENV=production` (disables `/docs`, `/redoc`, and `/openapi.json`; enforces `API_SECRET`, `DATABASE_URL`, `DATABASE_SSL_MODE`, and active LLM key)
- `LLM_PROVIDER=groq`
- `GROQ_MODEL=openai/gpt-oss-20b`
- `DATABASE_SSL_MODE=require` (must be `require`, `verify-ca`, or `verify-full` in `production`)
- `DATABASE_POOL_MIN_SIZE=1`
- `DATABASE_POOL_MAX_SIZE=5`
- `DATABASE_CONNECT_TIMEOUT_SECONDS=10`
- `JWT_ISSUER=kryptrion-backend`
- `JWT_AUDIENCE=kryptrion-langgraph`
- `JWT_MAX_TTL_SECONDS=300`
- `JWT_CLOCK_SKEW_SECONDS=30`
- `LOG_LEVEL=INFO`

*(Do not hardcode `API_HOST` or `API_PORT`; Render injects `PORT` automatically.)*

---

## 3. Supabase Session Pooler & Local `.env` Update Procedure

- **Compatibility:** [app/main.py](../app/main.py) initializes `psycopg_pool.AsyncConnectionPool` with `prepare_threshold=None`, which disables automatic server-side prepared statements and works cleanly with **Supabase Session Pooler** (port `5432`).
- **RLS & tenant isolation:** [app/persistence/conversation_store.py](../app/persistence/conversation_store.py) sets transaction-local `app.current_tenant_id` (`SELECT set_config('app.current_tenant_id', %s, true)`) inside every transaction, so pooled connections never leak tenant context across requests.
- **Connection sizing:** Session Pooler holds one backend Postgres connection per active pool client (`DATABASE_POOL_MIN_SIZE=1` to `DATABASE_POOL_MAX_SIZE=5` per Render instance). Keep Render instance scaling bounded so `instances × DATABASE_POOL_MAX_SIZE` stays within your Supabase Session Pooler connection limit.

### Updating Local `.env` for Supabase Session Pooler
When updating your local `.env` to use Supabase Session Pooler:
1. Keep `API_SECRET`, `GROQ_API_KEY`, and the `kryptrion_engine_runtime` password unchanged.
2. Replace only `DATABASE_URL` with the Supabase Session Pooler URI using placeholders:
   ```dotenv
   DATABASE_URL=postgresql://kryptrion_engine_runtime:<RUNTIME_ROLE_PASSWORD>@<SUPABASE_SESSION_POOLER_HOST>:5432/postgres?sslmode=require
   ```
3. Ensure `DATABASE_SSL_MODE=require` (or `verify-ca` / `verify-full`) remains set.
4. Never print, commit, or share `.env`.

---

## 4. Express-to-Render Authentication & Network Security

- **No Cloud Run IAM / OIDC:** Because FastAPI runs on Render rather than Google Cloud Run, Express on Google Cloud Run does **not** send `X-Serverless-Authorization` or Google OIDC ID tokens.
- **HS256 Service JWT:** Express authenticates the end user, verifies tenant membership, mints a short-lived (`<= 300s`) HS256 JWT signed with `API_SECRET` containing `sub`, `role`, `tenant_id`, `permissions`, `iss`, `aud`, `iat`, `exp`, `jti`, and calls Render over **HTTPS** with:
  ```text
  Authorization: Bearer <HS256_JWT>
  ```
- **Public-edge hardening on Render:** Because a Render Web Service URL is reachable over HTTPS, protect the boundary by keeping `API_SECRET` (`>= 32` bytes) strictly between Express and Render, keeping `JWT_MAX_TTL_SECONDS=300`, keeping `APP_ENV=production` (`/docs` disabled), and optionally restricting Render inbound IP allowlists if Express on Cloud Run routes through a static Cloud NAT egress IP.

---

## 5. Deployment & Validation Checklist

1. **Pre-deploy (local):** Confirm `.\.venv\Scripts\pytest.exe -q` and `git diff --check` pass cleanly, and Supabase `soc_engine` migrations (`003` → `\password` → `001` → `002`) are applied.
2. **Provision Render Web Service:** Create a Docker Web Service from the repository (or apply [render.yaml](../render.yaml)), set `API_SECRET`, `DATABASE_URL`, and `GROQ_API_KEY` as secret environment variables, and set `healthCheckPath` to `/health/live`.
3. **Post-deploy verification:**
   - `GET https://<RENDER_SERVICE_URL>/health/live` → `200 OK` (`{"status":"ok",...}`).
   - `GET https://<RENDER_SERVICE_URL>/health/ready` → `200 OK` (confirms compiled workflow + Supabase `SELECT 1` connectivity).
   - `GET https://<RENDER_SERVICE_URL>/docs` → `404 Not Found` (`APP_ENV=production`).
   - `POST https://<RENDER_SERVICE_URL>/api/v1/workflows/execute` without `Authorization` → `401 Unauthorized`.
   - Authenticated `POST` from Express with a valid HS256 JWT → `200 OK` and persisted in `soc_engine`.
4. **Rollback:** In the Render Dashboard, roll back to the previous healthy deploy; the Express Google Cloud Run service and `public`/`rag` schemas remain untouched.
