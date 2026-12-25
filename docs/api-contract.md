# KRYPTRION — AI Engine API Contract & Express Integration Guide

This document defines the HTTP API contract and security integration boundary between the KRYPTRION Express backend and the standalone Python FastAPI / LangGraph AI Engine.

> **Scope & Status:** The FastAPI AI Engine endpoints, HS256 JWT authentication, role/action authorization, tenant isolation, centralized error handling, and unit/integration tests are implemented in this repository. **Express backend integration is not implemented or tested in this repository**; the Express examples below are illustrative only.

---

## 1. Architecture & Limitations

```text
React Frontend
      |
      | User Session / App Auth
      v
Express Backend  (verifies user, tenant membership, role & permissions)
      |
      | HTTPS + Short-Lived HS256 Service JWT (Authorization: Bearer)
      v
FastAPI AI Engine (app/main.py -> app/api/routes.py)
      |
      v
One Shared LangGraph StateGraph (app/graph/workflow.py)
      |
      v
Internal Supervisor (app/agents/supervisor.py)
  ├── Parallel: SOC Investigation + Threat Intelligence (internal-only)
  └── Conditional: Incident Response -> Detection Engineering -> Security Governance
```

Current implementation boundaries:
- **LLM provider:** Groq (`langchain-groq`, default `openai/gpt-oss-20b` via `GROQ_API_KEY` and `GROQ_MODEL`) with backward-compatible Google Gemini support (`langchain-google-genai`, `GEMINI_API_KEY` and `GEMINI_MODEL`, default `gemini-2.5-flash`).
- **Threat Intelligence:** Internal-only analysis of validated alert data (`LookupStatus.INTERNAL_ONLY`, `ReputationVerdict.UNAVAILABLE`). No VirusTotal, AbuseIPDB, or outbound threat-intelligence HTTP requests exist.
- **Human-in-the-loop:** Sensitive recommendations (Incident Response, Detection Engineering, Security Governance) always set `requires_human_approval=True` and `execution_status="recommended"` at both the Pydantic schema layer and the PostgreSQL `CHECK` constraint layer (`migrations/001_initial_schema.sql`). No automatic containment or rule deployment is executed.
- **Persistence:** Async PostgreSQL persistence (`app/persistence/conversation_store.py`) using `psycopg` `AsyncConnectionPool` (`prepare_threshold=None`) persists `workflow_runs`, `alerts`, specialist outputs, and append-only `audit_events` in the dedicated `soc_engine` schema (isolated from `public` and `rag`) in one atomic transaction scoped by transaction-local `app.current_tenant_id` (`SELECT set_config('app.current_tenant_id', %s, true)`). SQL migrations (`migrations/001_initial_schema.sql`, `migrations/002_rls_and_roles.sql`) define `ENABLE` + `FORCE ROW LEVEL SECURITY`, composite `(tenant_id, workflow_run_id)` foreign keys, explicit `PUBLIC`/`anon`/`authenticated` denial on `soc_engine`, and the least-privilege non-owner `kryptrion_engine_runtime` role (`SELECT, INSERT` only; `NOBYPASSRLS`). Live Supabase migration execution, real DB RLS validation, and LangGraph checkpointing remain deferred.

---

## 2. Endpoints Reference

### 2.1 Health & Readiness Endpoints (`GET /health/live`, `GET /health/ready`, `GET /health`)

Health and readiness endpoints do not require JWT authentication and never expose secrets, configuration values, connection strings, or internal exceptions. All return `X-Request-ID`.

- **`GET /health/live` (Liveness):** Returns `200 OK` (`HealthResponse` with `status: "ok"`) whenever the FastAPI process is running. Never contacts Supabase, Groq, or any external service, making it safe for Render `healthCheckPath` and container liveness probes.
- **`GET /health/ready` (Readiness / Startup):** Verifies that the LangGraph workflow is initialized and, when persistence is configured (`DATABASE_URL`, `db_pool`, or `repository` present), runs a lightweight read-only `SELECT 1` connectivity check. Returns `200 OK` (`HealthResponse`) when ready, or **HTTP `503 Service Unavailable`** (`ErrorResponse`) if the workflow is uninitialized or database connectivity fails.
- **`GET /health` (Backward-Compatible Combined Check):** Preserved for existing callers; returns `status: "degraded"` (`200 OK`) if the workflow is uninitialized, runs the `SELECT 1` DB readiness check (`503` on failure) when persistence is configured, and returns `status: "ok"` (`200 OK`) when healthy.

**Response (`200 OK` — `HealthResponse`):**

```json
{
  "status": "ok",
  "service": "KRYPTRION LangGraph AI Engine",
  "version": "0.1.0"
}
```

- **Production docs:** When `APP_ENV=production`, interactive API docs (`/docs`, `/redoc`, and `/openapi.json`) are disabled (`404 Not Found`).

---

### 2.2 `POST /api/v1/workflows/execute`

Executes the compiled LangGraph SOC workflow for an authenticated, authorized request.

#### Request Headers

| Header | Required | Purpose |
|---|---|---|
| `Authorization` | Yes | `Bearer <short-lived-HS256-JWT>` signed with `API_SECRET` |
| `Content-Type` | Yes | `application/json` |
| `X-Request-ID` | No | Optional correlation ID (`^[A-Za-z0-9._:-]{1,128}$`). Used if `request_id` is omitted in body; otherwise a `req-<uuid>` ID is generated. Never used for identity or authorization. |

#### Request Body (`WorkflowExecutionRequest`)

`extra="forbid"` is enforced. Client-supplied identity or authorization fields (`user_id`, `role`, `tenant_id`, `permissions`, `user_context`) are **rejected (`422`)** both at the top level and inside `alert`.

| Field | Type | Required | Constraints |
|---|---|---|---|
| `request_id` | `string \| null` | No | `^[A-Za-z0-9._:-]{1,128}$` after trim |
| `alert` | `AlertPayload \| null` | Conditional | Required for `investigate`, `threat_intelligence`, `response_recommendations` |
| `requested_actions` | `list[WorkflowAction]` | Yes | 1–5 unique items; authoritative execution scope |
| `detection_input` | `dict \| null` | Conditional | Required (or `alert`) for `detect`; shares 500-node aggregate budget with `governance_input` (max depth 5, 100 items/container, 4096-char strings, 256-char keys) |
| `governance_input` | `dict \| null` | Conditional | Non-empty dict required for `governance`; shares 500-node aggregate budget |

#### Supported `WorkflowAction` Values & Required Inputs

| `WorkflowAction` | Specialist Agent | Required Input |
|---|---|---|
| `investigate` | `soc_investigation` | `alert` |
| `threat_intelligence` | `threat_intelligence` | `alert` |
| `response_recommendations` | `incident_response` | `alert` |
| `detect` | `detection_engineering` | `detection_input` or `alert` |
| `governance` | `security_governance` | Non-empty `governance_input` |

#### Supported `UserRole` Authorization Matrix (`ROLE_ALLOWED_ACTIONS`)

| `UserRole` | Permitted `WorkflowAction` Values |
|---|---|
| `soc_analyst` | `investigate`, `threat_intelligence`, `response_recommendations` |
| `it_operations` | `investigate`, `response_recommendations` |
| `security_engineer` | `investigate`, `threat_intelligence`, `detect` |
| `super_admin` | `investigate`, `threat_intelligence`, `response_recommendations`, `detect`, `governance` |

If `permissions` in the JWT contains explicit `WorkflowAction` names, those restrict the user's allowed actions via set intersection; `permissions` can never expand access beyond `ROLE_ALLOWED_ACTIONS`. **Important:** An empty `permissions` array (`[]`) or unknown permission names **do not deny all actions** — they leave the role's full `ROLE_ALLOWED_ACTIONS` set available. Express should issue explicit least-privilege `WorkflowAction` names in `permissions` whenever narrower scoping is desired.

#### Example Request

```json
{
  "request_id": "req-20261222-001",
  "alert": {
    "alert_id": "ALT-001",
    "title": "Suspicious PowerShell Execution",
    "description": "Encoded PowerShell observed contacting 203.0.113.45",
    "severity": "high",
    "source": "endpoint",
    "destination_ip": "203.0.113.45",
    "evidence": [
      {
        "evidence_id": "ev-001",
        "summary": "powershell.exe -nop -w hidden -enc ZQBjAGgAbwA="
      }
    ]
  },
  "requested_actions": [
    "investigate",
    "threat_intelligence"
  ]
}
```

#### Successful Response (`200 OK` — `WorkflowExecutionResponse`)

```json
{
  "request_id": "req-20261222-001",
  "status": "completed",
  "selected_agents": [
    "soc_investigation",
    "threat_intelligence"
  ],
  "executed_agents": [
    "soc_investigation",
    "threat_intelligence"
  ],
  "investigation": {
    "alert_id": "ALT-001",
    "summary": "Encoded PowerShell execution observed.",
    "original_severity": "high",
    "recommended_severity": "high",
    "recommended_priority": "P2",
    "findings": [],
    "evidence_references": ["ev-001"],
    "mitre_attack": [],
    "confidence": "medium",
    "uncertainty_and_limitations": ["Decoded script payload not verified."],
    "recommended_next_steps": ["Inspect PowerShell ScriptBlock logs."]
  },
  "threat_intelligence": {
    "indicators": [],
    "sources": ["internal_alert_analysis"],
    "unavailable_sources": ["external_threat_intel_feeds"],
    "limitations": ["External reputation lookups are not configured."]
  },
  "incident_response": null,
  "detection_engineering": null,
  "security_governance": null,
  "warnings": [],
  "errors": [],
  "requires_human_approval": false
}
```

- Whenever `incident_response`, `detection_engineering`, or `security_governance` is non-null, `WorkflowExecutionResponse` enforces `requires_human_approval = true`.
- `X-Request-ID` is returned in the response headers matching `request_id`.

---

## 3. Standardized Error Responses & Status Codes

All HTTP errors return `ErrorResponse` (`extra="forbid"`) and the `X-Request-ID` header without exposing stack traces, raw exception messages, tokens, secrets, or submitted input values:

```json
{
  "error": "forbidden",
  "message": "Insufficient permissions for requested workflow actions.",
  "request_id": "req-20261222-001"
}
```

| Status | `error` Code | Meaning | Special Headers |
|---|---|---|---|
| `400` | `bad_request` | Invalid workflow state initialization | `X-Request-ID` |
| `401` | `authentication_required` | Missing, malformed, expired, or invalid JWT | `WWW-Authenticate: Bearer`, `X-Request-ID` |
| `403` | `forbidden` | Authenticated role/permissions do not allow requested actions | `X-Request-ID` |
| `404` | `not_found` | Unknown endpoint | `X-Request-ID` |
| `405` | `method_not_allowed` | Unsupported HTTP method | `X-Request-ID` |
| `409` | `conflict` | Duplicate `(tenant_id, request_id)` conflict in `workflow_runs` | `X-Request-ID` |
| `422` | `validation_error` | Pydantic request validation failure | `X-Request-ID` |
| `500` | `internal_server_error` | Unexpected engine failure or invalid workflow output | `X-Request-ID` |
| `503` | `service_unavailable` | Workflow graph unavailable, missing LLM configuration, or persistence/health DB failure | `X-Request-ID` |

### Request IDs, Duplicate Protection, and Safe Retry Behavior

- **Tenant-scoped uniqueness:** `request_id` (`^[A-Za-z0-9._:-]{1,128}$`) is unique per `tenant_id` (`uq_workflow_runs_tenant_request`).
- **Pre-execution check & concurrency safeguard:** Before invoking the LangGraph workflow, FastAPI performs a tenant-scoped `workflow_run_exists` check (`SELECT 1` with transaction-local `app.current_tenant_id`) and rejects known duplicates with **HTTP `409 Conflict`**. The database unique constraint remains the authoritative concurrency safeguard: a concurrent duplicate request that passes the precheck simultaneously can still execute workflow work before the database constraint rejects one request with `409` (exactly-once workflow execution is **not** guaranteed).
- **Safe retry rules for Express:**
  - `400` / `403` / `422`: Do **not** retry (client/policy/validation error).
  - `401`: Do **not** blindly retry; verify `API_SECRET`, `iss`/`aud`, and clock skew.
  - `409 Conflict`: Do **not** retry with the same `request_id` (the `(tenant_id, request_id)` run already exists or committed concurrently). Mint a new `request_id` only for a genuinely new workflow request.
  - `503 Service Unavailable` / network timeout: Safe to retry with exponential backoff using the **same `request_id`** (protected by `409` if the prior attempt actually committed) and a **freshly minted JWT** if the original token is near expiration.

---

## 4. Express-to-FastAPI Security Integration Guide

### Trusted Backend Flow

1. **Frontend** sends an authenticated user request to the **Express backend**.
2. **Express** authenticates the user session.
3. **Express** verifies that the user belongs to the requested tenant and is authorized for the operation.
4. **Express** derives the user's `role` and `permissions` from trusted server-side records (never from client-supplied headers or request body).
5. **Express** mints a short-lived **HS256 JWT** signed with the shared `API_SECRET`.
6. **Express** forwards the request to FastAPI with `Authorization: Bearer <jwt>` and an optional `X-Request-ID`.
7. **FastAPI** validates the HS256 signature, `iss`, `aud`, `iat`, `exp`, maximum TTL, and all required claims.
8. **FastAPI** enforces `ROLE_ALLOWED_ACTIONS` (and optional restrictive `permissions`).
9. **FastAPI** executes the LangGraph workflow with `TrustedUserContext` (preserving `tenant_id` from the JWT) and returns `WorkflowExecutionResponse`.
10. **Express** returns the authorized result to the frontend.

### Required JWT Claims

| Claim | Type | Requirement |
|---|---|---|
| `sub` | `string` | Authenticated user ID (1–256 chars, non-blank) |
| `role` | `string` | Valid `UserRole`: `soc_analyst`, `it_operations`, `security_engineer`, `super_admin` |
| `tenant_id` | `string` | Verified tenant ID (1–256 chars, non-blank) |
| `permissions` | `list[string]` | Bounded list (max 100 unique non-blank strings) |
| `iss` | `string` | Must match `JWT_ISSUER` (default `kryptrion-backend`) |
| `aud` | `string` | Must match `JWT_AUDIENCE` (default `kryptrion-langgraph`) |
| `iat` | `number` | Issued-at Unix timestamp (cannot exceed `now + JWT_CLOCK_SKEW_SECONDS`) |
| `exp` | `number` | Expiration Unix timestamp (`exp > iat` and `exp - iat <= JWT_MAX_TTL_SECONDS`) |
| `jti` | `string` | Unique token identifier (1–256 chars, non-blank) |

### JWT Configuration (`app/config.py`)

| Env Var | Default | Constraints |
|---|---|---|
| `API_SECRET` | `None` (required in `production`) | Minimum 32 UTF-8 bytes when set; fails closed if unset |
| `JWT_ISSUER` | `kryptrion-backend` | Non-empty string |
| `JWT_AUDIENCE` | `kryptrion-langgraph` | Non-empty string |
| `JWT_MAX_TTL_SECONDS` | `300` | Integer `30..3600` |
| `JWT_CLOCK_SKEW_SECONDS` | `30` | Integer `0..120` |

### Critical Security Rules

- `API_SECRET` must **never** reach the browser or frontend bundle.
- Express **must** verify tenant membership before issuing a token; FastAPI trusts the Express boundary for user/tenant claims.
- The frontend must **never** call privileged FastAPI endpoints directly.
- Production deployments require **HTTPS** and network/firewall restrictions so only Express can reach FastAPI.
- `jti` is required and validated, but **no replay-detection storage is currently implemented** in FastAPI; keep `exp` short (`<= 300s`).

---

## 5. Illustrative Express Integration Example (Node.js)

> **Illustrative only:** This snippet is a reference pattern for the separate Express repository and is not implemented or tested here.

Server-side environment variables in Express:
- `AI_ENGINE_URL=http://127.0.0.1:8000` (HTTPS in production)
- `API_SECRET=<same 32+ byte secret as FastAPI>`
- `JWT_ISSUER=kryptrion-backend`
- `JWT_AUDIENCE=kryptrion-langgraph`

```javascript
import crypto from "node:crypto";
import jwt from "jsonwebtoken";

export async function forwardWorkflowToAiEngine({
  verifiedUser,   // Derived from Express auth + tenant-membership check
  workflowBody,   // { request_id?, alert?, requested_actions, detection_input?, governance_input? }
  correlationId,  // Optional request ID
}) {
  const secret = process.env.API_SECRET;
  if (!secret || Buffer.byteLength(secret, "utf8") < 32) {
    throw new Error("Server configuration error: missing or weak API_SECRET.");
  }

  const requestId = correlationId || `req-${crypto.randomUUID()}`;
  const serviceToken = jwt.sign(
    {
      sub: verifiedUser.id,
      role: verifiedUser.role,
      tenant_id: verifiedUser.tenantId,
      permissions: verifiedUser.permissions ?? [],
      jti: crypto.randomUUID(),
    },
    secret,
    {
      algorithm: "HS256",
      issuer: process.env.JWT_ISSUER || "kryptrion-backend",
      audience: process.env.JWT_AUDIENCE || "kryptrion-langgraph",
      expiresIn: 120, // Short-lived (<= JWT_MAX_TTL_SECONDS)
    }
  );

  const response = await fetch(`${process.env.AI_ENGINE_URL}/api/v1/workflows/execute`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${serviceToken}`,
      "X-Request-ID": requestId,
    },
    body: JSON.stringify({ ...workflowBody, request_id: requestId }),
  });

  const data = await response.json();

  if (!response.ok) {
    // Handle standardized ErrorResponse ({ error, message, request_id })
    // 401 -> service auth failure; 403 -> role/action forbidden;
    // 422 -> invalid payload; 500/503 -> AI engine unavailable/error
    const err = new Error(data.message || "AI engine request failed.");
    err.statusCode = response.status;
    err.code = data.error;
    err.requestId = data.request_id || requestId;
    throw err;
  }

  return data;
}
```

---

## 6. Local Development & Deployment Guide (Windows PowerShell)

1. **Create and activate the virtual environment:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
2. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```
3. **Configure environment variables:**
   ```powershell
   Copy-Item .env.example .env
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
   Set `API_SECRET` (at least 32 UTF-8 bytes) and `GROQ_API_KEY` (or `GEMINI_API_KEY` when `LLM_PROVIDER=gemini`) in `.env`. In `development`, `test`, or `staging`, `DATABASE_URL` is optional; in `production`, `DATABASE_URL` is required and must use the least-privilege non-owner `kryptrion_engine_runtime` role. Never commit `.env`.
4. **Run the test suite:**
   ```powershell
   .\.venv\Scripts\pytest.exe -v
   ```
5. **Start FastAPI with Uvicorn (Windows):**
   ```powershell
   .\.venv\Scripts\python.exe -m app.main
   ```
   *(Uses `SelectorEventLoop` on Windows for `psycopg` async compatibility. On Linux / Render, use standard `uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8080}"`.)*
6. **Verify health check:**
   ```powershell
   Invoke-RestMethod -Uri "http://127.0.0.1:8000/health" -Method Get
   ```
7. **Example workflow request (PowerShell):**
   ```powershell
   $token = "<short-lived-HS256-JWT>"
   $body = @{
       request_id = "req-ps-001"
       alert = @{
           alert_id = "ALT-PS-1"
           title = "Suspicious PowerShell Execution"
           severity = "high"
           source = "endpoint"
       }
       requested_actions = @("investigate", "threat_intelligence")
   } | ConvertTo-Json -Depth 5

   Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/workflows/execute" `
       -Method Post `
       -Headers @{ Authorization = "Bearer $token"; "X-Request-ID" = "req-ps-001" } `
       -ContentType "application/json" `
       -Body $body
   ```
8. **Production requirements:** Set `APP_ENV=production`, configure a strong `API_SECRET` (>= 32 bytes), `DATABASE_URL` (using the non-owner `kryptrion_engine_runtime` role with `SELECT, INSERT` only and `NOBYPASSRLS`; apply `migrations/001_initial_schema.sql` and `migrations/002_rls_and_roles.sql` out-of-band with a privileged owner role), `DATABASE_SSL_MODE` set to `require`, `verify-ca`, or `verify-full` (`disable`/`allow`/`prefer` are rejected), and the active LLM provider API key (`GROQ_API_KEY` or `GEMINI_API_KEY`). In `production`, `/docs`, `/redoc`, and `/openapi.json` are disabled. Terminate TLS with HTTPS, restrict FastAPI network access to the Express backend only, and keep `GROQ_API_KEY`, `GEMINI_API_KEY`, `DATABASE_URL`, and `API_SECRET` out of client bundles and logs.

---

## 7. Deployment & Integration Checklist

**Implemented & offline-tested in this repository:**
- Five-agent LangGraph workflow + Supervisor + internal-only Threat Intelligence (`app/graph/`, `app/agents/`).
- HS256 JWT authentication, deterministic `ROLE_ALLOWED_ACTIONS` authorization, centralized `ErrorResponse`, and `X-Request-ID` correlation.
- Async `psycopg` PostgreSQL persistence + RLS SQL migrations (`app/persistence/`, `migrations/`), pre-execution + DB-unique `409` duplicate protection, `/health` `SELECT 1` readiness, and production startup hardening.

**Outstanding before production launch:**
- [ ] **Supabase provisioning & live RLS validation:** Provision `kryptrion_engine_runtime` (`NOSUPERUSER NOBYPASSRLS`), execute `001_initial_schema.sql` and `002_rls_and_roles.sql` as the owner role, and run live RLS/constraint verification against Supabase PostgreSQL (not yet executed).
- [ ] **Express backend implementation:** Implement user auth, tenant-membership verification, HS256 service JWT minting, and `409`/`503` handling in the separate Express repository.
- [ ] **Live Express-to-FastAPI E2E testing:** Validate end-to-end requests over HTTPS/private network with real JWTs, Groq inference, and Supabase persistence.
- [ ] **Optional hardening considerations:** Add a tenant-scoped `GET` workflow retrieval endpoint for `409`/timeout recovery if needed by Express, and add JWT `jti` replay protection if single-use tokens are required.
