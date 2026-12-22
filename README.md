# KRYPTRION - LangGraph AI Engine

Standalone Python LangGraph multi-agent AI engine for the KRYPTRION Security Operations Center (SOC) platform.

## Current Implementation Status

**Implemented and unit/integration tested (`197` passing tests with mocked LLM/test secrets):**
- **Configuration & Logging:** `pydantic-settings` configuration (`app/config.py`) with Google Gemini (`gemini-2.5-flash` default) and UTC logging with best-effort secret redaction (`app/logging_config.py`).
- **Shared Schemas & State:** Strict Pydantic v2 schemas (`app/schemas/`) and shared LangGraph `SOCGraphState` (`app/graph/state.py`).
- **LangGraph Workflow & Agents:** Internal `Supervisor` (`app/agents/supervisor.py`) and all five specialist agents (`soc_investigation`, internal-only `threat_intelligence`, `incident_response`, `detection_engineering`, `security_governance`) compiled in one shared `StateGraph` (`app/graph/workflow.py`).
- **FastAPI & Security Boundary:** Lifespan graph initialization (`app/main.py`), `GET /health` and `POST /api/v1/workflows/execute` (`app/api/routes.py`), HS256 JWT authentication (`app/security/authentication.py`), deterministic role/action authorization (`app/security/authorization.py`), and standardized non-leaking `ErrorResponse` + `X-Request-ID` correlation (`app/api/errors.py`).

**Not yet implemented (deferred):**
- Express backend integration (see illustrative guide in [docs/api-contract.md](docs/api-contract.md))
- Supabase or SQLite persistence/checkpointing
- External threat-intelligence integrations (VirusTotal, AbuseIPDB)
- Groq provider migration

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
