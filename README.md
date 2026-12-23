# KRYPTRION - LangGraph AI Engine

Standalone Python LangGraph multi-agent AI engine for the KRYPTRION Security Operations Center (SOC) platform.

## Current Implementation Status

**Implemented and offline-tested (`237 passed, 3 skipped` with mocked LLM/persistence and test secrets; the 3 skipped tests are opt-in live Groq tests gated behind `RUN_LIVE_GROQ_TESTS=1`):**
- **Configuration & Logging:** `pydantic-settings` configuration (`app/config.py`) with Groq (`openai/gpt-oss-20b` default) and backward-compatible Google Gemini (`gemini-2.5-flash`) support, UTC logging with best-effort secret/DSN redaction (`app/logging_config.py`), and mandatory `API_SECRET` + `DATABASE_URL` in `production`.
- **Shared Schemas & State:** Strict Pydantic v2 schemas (`app/schemas/`) and shared LangGraph `SOCGraphState` (`app/graph/state.py`).
- **LangGraph Workflow & Agents:** Internal `Supervisor` (`app/agents/supervisor.py`) and all five specialist agents (`soc_investigation`, internal-only `threat_intelligence`, `incident_response`, `detection_engineering`, `security_governance`) compiled in one shared `StateGraph` (`app/graph/workflow.py`).
- **FastAPI & Security Boundary:** Lifespan graph and DB pool initialization (`app/main.py`), `GET /health` and `POST /api/v1/workflows/execute` (`app/api/routes.py`), HS256 JWT authentication (`app/security/authentication.py`), deterministic role/action authorization (`app/security/authorization.py`), and standardized non-leaking `ErrorResponse` + `X-Request-ID` correlation (`app/api/errors.py`), including HTTP `409` for duplicate `(tenant_id, request_id)` and HTTP `503` for persistence failures.
- **PostgreSQL Persistence & RLS (Offline-Tested):** Async `psycopg` `AsyncConnectionPool` (`prepare_threshold=None`) and `PostgresWorkflowRepository` (`app/persistence/conversation_store.py`) with atomic multi-table persistence, transaction-local `app.current_tenant_id` context (`set_config(..., true)`), and versioned SQL migrations (`migrations/001_initial_schema.sql`, `migrations/002_rls_and_roles.sql`) defining composite `(tenant_id, workflow_run_id)` foreign keys, database-enforced human-approval/recommendation-only `CHECK` constraints, and a least-privilege non-owner runtime role (`kryptrion_engine_runtime`).

**Not yet implemented or validated live (deferred):**
- Live Supabase migration execution and real PostgreSQL RLS validation (requires separate database authorization)
- Express backend integration (see illustrative guide in [docs/api-contract.md](docs/api-contract.md))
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
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```

See [docs/api-contract.md](docs/api-contract.md) for `.env` secret generation, Express JWT integration, and example API requests.
