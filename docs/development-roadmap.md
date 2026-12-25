# KRYPTRION — LangGraph AI Engine Development Roadmap

**Document status:** Initial Development Plan  
**Project:** KRYPTRION  
**Development approach:** Incremental implementation and testing

---

# 1. Development Objective

Build a standalone, modular, secure, and testable LangGraph AI Engine for KRYPTRION.

The engine will coordinate five specialist agents through one shared LangGraph workflow.

Development will happen in phases so that every component can be tested before moving to the next stage.

The initial priority is to complete the first three specialist agents and establish reliable website integration.

Detection Engineering will follow, and Security Governance will be implemented last.

# 2. Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python |
| Agent orchestration | LangGraph |
| LLM integration | LangChain |
| LLM provider | Groq (`openai/gpt-oss-20b` default) / Google Gemini |
| API framework | FastAPI |
| API server | Uvicorn |
| Data validation | Pydantic |
| Configuration | Pydantic Settings / dotenv |
| HTTP requests | HTTPX |
| Testing | Pytest |
| Persistence | Supabase PostgreSQL (`psycopg` `AsyncConnectionPool` + RLS); LangGraph Checkpointing deferred |
| Version control | Git and GitHub |

# 3. Development Phases

## Phase 1 — Project Foundation

**Priority:** Critical
**Current status:** Phases 1–5 (offline engine, API boundary, PostgreSQL persistence, and production hardening) are implemented and offline-tested (`252 passed, 3 skipped` with mocked LLM/persistence and test secrets; the 3 skipped tests are opt-in live Groq tests gated behind `RUN_LIVE_GROQ_TESTS=1`). This includes the Supervisor, all five specialist agents (with internal-only Threat Intelligence), FastAPI contracts/lifecycle/routes, HS256 JWT authentication/authorization/tenant isolation, centralized error handling, Groq migration (`openai/gpt-oss-20b` default with Gemini compatibility), PostgreSQL persistence in the dedicated `soc_engine` schema + SQL RLS migrations (`app/persistence/conversation_store.py`, `migrations/001_initial_schema.sql`, `migrations/002_rls_and_roles.sql`), pre-execution duplicate-request protection, `/health` DB readiness checks, and production TLS/docs/LLM-key guards. Live Supabase migration execution and real DB RLS validation, Express backend implementation and live E2E testing, optional `GET` workflow retrieval / JWT `jti` replay protection, LangGraph checkpointing, and external TI integrations remain outstanding.

Objectives:

- Confirm project directory structure.
- Configure Python virtual environment.
- Install dependencies.
- Configure environment variables.
- Establish logging.
- Define project documentation.
- Initialize Git repository.

Files:

- `requirements.txt`
- `.env.example`
- `.gitignore`
- `app/config.py`
- `app/logging_config.py`
- `README.md`

Completion criteria:

- Virtual environment activates successfully.
- Dependencies install successfully.
- Configuration loads correctly.
- Secrets are excluded from Git.
- Application can start without errors.

## Phase 2 — Shared Schemas and Graph State

**Priority:** Critical
**Current status:** Implemented and tested (see Phase 1 summary above).

Objectives:

- Define common request and response schemas.
- Define alert schemas.
- Define investigation schemas.
- Define threat intelligence schemas.
- Define incident response schemas.
- Define shared graph state.
- Establish consistent data contracts.

Files:

- `app/schemas/common.py`
- `app/schemas/alert.py`
- `app/schemas/investigation.py`
- `app/schemas/threat_intel.py`
- `app/schemas/incident_response.py`
- `app/graph/state.py`

Completion criteria:

- Schemas validate expected inputs.
- Invalid data is rejected safely.
- Shared state supports all initial workflow stages.
- Original alert data remains distinguishable from AI-generated findings.

## Phase 3 — Supervisor and Core Graph

**Priority:** Critical

Objectives:

- Implement Supervisor.
- Define workflow nodes.
- Implement routing logic.
- Configure shared graph state.
- Compile the LangGraph workflow.
- Implement result aggregation.
- Handle node failures.

Files:

- `app/agents/supervisor.py`
- `app/prompts/supervisor_prompt.py`
- `app/graph/nodes.py`
- `app/graph/routing.py`
- `app/graph/workflow.py`

Completion criteria:

- Supervisor receives requests.
- Correct workflow is selected.
- State passes between nodes.
- Conditional routing works.
- Errors are handled safely.
- Graph can be executed independently.

## Phase 4 — SOC Investigation Agent

**Priority:** Critical

Objectives:

- Implement alert analysis.
- Analyze available evidence.
- Identify suspicious behavior.
- Add MITRE ATT&CK mapping.
- Recommend severity and priority.
- Generate structured investigation reports.

Files:

- `app/agents/soc_investigation.py`
- `app/prompts/investigation_prompt.py`
- `app/tools/alert_tools.py`
- `app/tools/mitre_tools.py`
- `app/schemas/investigation.py`

Tests:

- Normal security alert.
- Suspicious PowerShell activity.
- Brute-force activity.
- Missing evidence.
- Invalid alert data.
- LLM or tool failure.

Completion criteria:

- Investigation findings are structured.
- Evidence is not fabricated.
- Original severity is preserved.
- Recommendations explain uncertainty.
- Unit tests pass.

## Phase 5 — Threat Intelligence Agent

**Priority:** Critical

Objectives:

- Extract indicators.
- Validate IP addresses, domains, URLs, and hashes.
- Integrate available intelligence providers.
- Normalize provider responses.
- Preserve source attribution.
- Handle failed lookups.

Files:

- `app/agents/threat_intelligence.py`
- `app/prompts/threat_intel_prompt.py`
- `app/tools/threat_intel_tools.py`
- `app/schemas/threat_intel.py`
- `app/services/enrichment_service.py`

Initial integrations:

- VirusTotal.
- AbuseIPDB.

Tests:

- Valid IP lookup.
- Domain lookup.
- Hash lookup.
- Invalid indicator.
- Provider timeout.
- Missing API credentials.
- Inconclusive intelligence result.

Completion criteria:

- Available intelligence is correctly normalized.
- Source information is preserved.
- Failed lookups are not treated as clean results.
- Agent handles missing credentials safely.

## Phase 6 — Incident Response Agent

**Priority:** Critical

Objectives:

- Analyze investigation findings.
- Recommend containment actions.
- Generate remediation tasks.
- Prioritize response tasks.
- Suggest task ownership.
- Identify approval requirements.
- Generate structured response plans.

Files:

- `app/agents/incident_response.py`
- `app/prompts/response_prompt.py`
- `app/tools/response_tools.py`
- `app/schemas/incident_response.py`
- `app/security/approval.py`

Tests:

- High-severity incident.
- Low-severity incident.
- Multiple remediation tasks.
- Missing investigation findings.
- Sensitive action requiring approval.
- Invalid response recommendation.

Completion criteria:

- Tasks are structured and actionable.
- Sensitive actions require human approval.
- No destructive action is automatically executed.
- Priority and ownership recommendations are included.

## Phase 7 — End-to-End Workflow

**Priority:** Critical

Objectives:

- Connect the first three specialist agents.
- Configure Supervisor routing.
- Enable parallel investigation and intelligence enrichment where appropriate.
- Combine agent findings.
- Pass combined findings to Incident Response.
- Generate a consolidated result.

Example workflow:

```text
Incoming Alert
      |
  Supervisor
      |
  +---+----------------+
  |                    |
  v                    v
Investigation      Threat Intel
  Agent               Agent
  |                    |
  +---------+----------+
            |
       Combine Results
            |
            v
    Incident Response
          Agent
            |
            v
    Consolidated Result
```

Completion criteria:

- All three agents execute in the intended order.
- Shared state contains the required results.
- Partial failures are handled.
- Final output is validated.
- Synthetic security scenarios pass end-to-end tests.

## Phase 8 — FastAPI Service

**Priority:** Critical

Objectives:

- Create FastAPI application.
- Add health endpoint.
- Add workflow execution endpoint.
- Add request validation.
- Add authentication dependency.
- Add authorization checks.
- Add consistent error responses.
- Add request logging.
- Configure LangGraph persistence and SQLite checkpointing (`app/persistence/checkpointer.py`, `app/persistence/conversation_store.py`) once the core workflow and API are integrated.

Files:

- `app/main.py`
- `app/api/routes.py`
- `app/api/dependencies.py`
- `app/security/authentication.py`
- `app/security/authorization.py`

Initial endpoint plan:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Service health |
| POST | `/api/v1/workflows/investigate` | Run investigation workflow |
| POST | `/api/v1/workflows/detect` | Detection engineering workflow |
| POST | `/api/v1/workflows/governance` | Governance workflow |

The final request and response schemas will be defined in `api-contract.md`.

Completion criteria:

- API starts successfully.
- Health endpoint works.
- Requests are validated.
- Unauthorized requests are rejected.
- Workflow results are returned as structured JSON.

## Phase 9 — Website Integration

**Priority:** Critical

Objectives:

- Connect the existing KRYPTRION Express backend to FastAPI.
- Establish authenticated service-to-service communication.
- Forward authorized user context.
- Forward tenant context.
- Map AI responses to existing website data structures.
- Display investigation findings.
- Display threat intelligence results.
- Display response recommendations and tasks.
- Handle service errors gracefully.

Integration path:

```text
React Frontend
      |
      v
Express Backend
      |
      v
Authenticated FastAPI Request
      |
      v
LangGraph Workflow
      |
      v
Structured AI Response
      |
      v
Express Backend
      |
      v
React Dashboard
```

Important:

- React must not directly access privileged AI endpoints.
- Existing Supabase RLS must remain enforced.
- The AI engine must not bypass backend authorization.
- Production data access must be explicitly scoped.

Completion criteria:

- Website can invoke the AI engine.
- Authorized users receive appropriate results.
- Unauthorized users cannot access restricted workflows.
- Results display correctly.
- Existing website functionality remains intact.

## Phase 10 — Detection Engineering Agent

**Priority:** Next

Objectives:

- Implement detection gap analysis.
- Generate Sigma rules.
- Validate generated Sigma YAML.
- Review existing detection logic.
- Map detections to MITRE ATT&CK.
- Provide testing recommendations.

Files:

- `app/agents/detection_engineering.py`
- `app/prompts/detection_engineering_prompt.py`
- `app/tools/detection_tools.py`
- `app/schemas/detection.py`

Completion criteria:

- Valid detection recommendations are generated.
- Sigma output is validated.
- False-positive considerations are included.
- Deployment remains a human-controlled operation.
- Security Engineer authorization is enforced.

## Phase 11 — Security Governance Agent

**Priority:** Last

Objectives:

- Implement security posture analysis.
- Analyze alert and incident trends.
- Analyze unresolved response tasks.
- Review detection coverage metrics.
- Identify governance issues.
- Generate management-level reports.

Files:

- `app/agents/security_governance.py`
- `app/prompts/governance_prompt.py`
- `app/tools/governance_tools.py`
- `app/schemas/governance.py`

Completion criteria:

- Only authorized governance data is analyzed.
- Reports contain traceable metrics.
- Tenant isolation is preserved.
- Recommendations are advisory.
- Administrative permissions cannot be changed by the agent.

## Phase 12 — Final Testing and Hardening

Objectives:

- Run all unit tests.
- Run end-to-end tests.
- Test authorization.
- Test tenant isolation.
- Test prompt injection scenarios.
- Test provider failures.
- Test timeouts and invalid model outputs.
- Review logs and error handling.
- Review dependency security.
- Update documentation.

Completion criteria:

- Critical tests pass.
- No known authorization bypass remains.
- Secrets are not exposed.
- Sensitive actions remain approval-controlled.
- Deployment and integration instructions are documented.

# 4. Testing Strategy

Testing will be incremental.

| Test level | Purpose |
|---|---|
| Unit tests | Verify individual functions and agents |
| Schema tests | Validate input and output contracts |
| Graph tests | Verify routing and state transitions |
| Integration tests | Verify API and graph integration |
| Security tests | Verify authorization and safe behavior |
| End-to-end tests | Verify complete workflows |

Synthetic scenarios will be used initially.

Example scenarios:

- Suspicious PowerShell execution.
- Malicious IP communication.
- Brute-force login activity.
- Suspicious file hash.
- Potential lateral movement.

Tests must not perform real destructive operations or write to production systems.

# 5. Development Workflow

Each feature should follow this sequence:

1. Read the relevant architecture and agent documentation.
2. Define or update the schema.
3. Implement required tools.
4. Implement the agent or graph node.
5. Connect it to the workflow.
6. Write tests.
7. Run tests.
8. Update documentation.
9. Commit changes through Git.
10. Review before merging.

# 6. GitHub Collaboration

Recommended branch structure:

- `main` — stable code.
- `develop` — integrated development.
- `feature/supervisor`
- `feature/soc-investigation`
- `feature/threat-intelligence`
- `feature/incident-response`
- `feature/detection-engineering`
- `feature/security-governance`
- `feature/api-integration`

All feature work should be reviewed before merging into the shared development branch.

Avoid having multiple contributors edit the same core workflow or shared schemas without coordination.

# 7. Definition of Project Completion

The initial integrated MVP is complete when:

- The first three agents work together.
- Supervisor routing works.
- Shared graph state is validated.
- FastAPI exposes authenticated endpoints.
- Express backend can invoke the engine.
- Results are displayed in KRYPTRION.
- Role and tenant boundaries are preserved.
- Tests cover core workflows and security boundaries.

The broader agent architecture is complete when Detection Engineering and Security Governance are also implemented, tested, and integrated.

**End of Development Roadmap.**