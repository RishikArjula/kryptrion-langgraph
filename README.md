# KRYPTRION - LangGraph AI Engine

Standalone Python LangGraph multi-agent AI engine for the KRYPTRION Security Operations Center (SOC) platform.

## Current Implementation Status

**Implemented and offline-tested (`252 passed, 3 skipped` with mocked LLM/persistence and test secrets; the 3 skipped tests are opt-in live Groq tests gated behind `RUN_LIVE_GROQ_TESTS=1`):**
- **Configuration & Logging:** `pydantic-settings` configuration (`app/config.py`) with Groq (`openai/gpt-oss-20b` default) and backward-compatible Google Gemini (`gemini-2.5-flash`) support, UTC logging with best-effort secret/DSN redaction (`app/logging_config.py`), and production guards requiring `API_SECRET` (>= 32 bytes), `DATABASE_URL`, enforcing DB TLS (`require`/`verify-ca`/`verify-full`), and the active LLM provider key.
- **Shared Schemas & State:** Strict Pydantic v2 schemas (`app/schemas/`) and shared LangGraph `SOCGraphState` (`app/graph/state.py`).
- **LangGraph Workflow & Agents:** Internal `Supervisor` (`app/agents/supervisor.py`) and all five specialist agents (`soc_investigation`, internal-only `threat_intelligence`, `incident_response`, `detection_engineering`, `security_governance`) compiled in one shared `StateGraph` (`app/graph/workflow.py`).
- **FastAPI & Security Boundary:** Lifespan graph and DB pool initialization (`app/main.py`, with `/docs`, `/redoc`, and `/openapi.json` disabled in `production`), `GET /health/live` (process liveness), `GET /health/ready` (workflow + `SELECT 1` DB readiness returning `503` on unavailability), backward-compatible `GET /health`, and `POST /api/v1/workflows/execute` (`app/api/routes.py`), HS256 JWT authentication (`app/security/authentication.py`), deterministic role/action authorization (`app/security/authorization.py`), and standardized non-leaking `ErrorResponse` + `X-Request-ID` correlation (`app/api/errors.py`), including pre-execution + DB-unique HTTP `409` for duplicate `(tenant_id, request_id)` and HTTP `503` for persistence failures.
- **PostgreSQL Persistence & RLS (Offline-Tested):** Async `psycopg` `AsyncConnectionPool` (`prepare_threshold=None`) and `PostgresWorkflowRepository` (`app/persistence/conversation_store.py`) with atomic multi-table persistence in the dedicated `soc_engine` schema, transaction-local `app.current_tenant_id` context (`set_config(..., true)`), and versioned SQL migrations (`migrations/001_initial_schema.sql`, `migrations/002_rls_and_roles.sql`) defining composite `(tenant_id, workflow_run_id)` foreign keys, database-enforced human-approval/recommendation-only `CHECK` constraints, explicit `anon`/`authenticated` denial, and a least-privilege non-owner runtime role (`kryptrion_engine_runtime`).

**Not yet implemented or validated live (outstanding):**
- Live Supabase migration execution and real PostgreSQL RLS validation (requires separate database authorization)
- Express backend implementation and live Express-to-FastAPI end-to-end testing (see illustrative guide in [docs/api-contract.md](docs/api-contract.md))
- Optional workflow retrieval endpoint (`GET`) and JWT `jti` replay protection
- LangGraph checkpointing
- External threat-intelligence integrations (VirusTotal, AbuseIPDB)

## Documentation

- [API Contract & Express Integration Guide](docs/api-contract.md) — Endpoints, schemas, JWT claims, Express integration pattern, and PowerShell examples
- [Architecture Specification](docs/architecture.md) — Multi-agent workflow design and boundaries
- [Agent Responsibilities](docs/agent-responsibilities.md) — Specialist agent scopes
- [AI Context](docs/AI_CONTEXT.md) — Core engineering and security rules

## Quick Start (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
.\.venv\Scripts\pytest.exe -v
.\.venv\Scripts\python.exe -m app.main
```

*(On Linux / Render, use standard `uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8080}"` or see [docs/render-deployment.md](docs/render-deployment.md).)*

See [docs/api-contract.md](docs/api-contract.md) for `.env` secret generation, Express JWT integration, and example API requests.
