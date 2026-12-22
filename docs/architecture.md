# KRYPTRION — LangGraph AI Engine Architecture

**Document status:** Initial Architecture Specification  
**Project:** KRYPTRION  
**Component:** Standalone LangGraph AI Engine  
**Language:** Python  
**Framework:** LangGraph, LangChain, FastAPI  
**LLM Provider:** Google Gemini  
**Integration:** REST API with the KRYPTRION Express backend

---

## 1. Project Overview

KRYPTRION is an AI-powered Security Operations Center (SOC) platform designed to assist security teams with alert investigation, threat intelligence, incident response, detection engineering, and security governance.

The LangGraph AI Engine is a standalone Python service responsible for coordinating specialized AI agents and producing structured security analysis.

It will initially operate independently of the existing KRYPTRION website and later integrate with the website through authenticated REST API endpoints.

### Primary objectives

- Automate and assist security alert investigations.
- Enrich security alerts with threat intelligence.
- Generate incident response recommendations and tasks.
- Assist security engineers with detection engineering.
- Provide security governance insights to administrators.
- Maintain structured, traceable, and explainable AI outputs.
- Keep humans in control of sensitive security actions.

---

## 2. High-Level Architecture

The AI engine will use one shared LangGraph workflow containing a Supervisor and five specialist agents.

```text
                 KRYPTRION WEBSITE
                        |
                 React Frontend
                        |
                 Express Backend
                        |
                Authenticated REST API
                        |
                FASTAPI AI ENGINE
                        |
                 LANGGRAPH WORKFLOW
                        |
                   SUPERVISOR
                        |
        +---------------+---------------+---------------+
        |                               |               |
        v (parallel when independent)   v               v
  SOC Investigation               Threat Intel   Detection Engineering /
       Agent                          Agent      Security Governance
        |                               |        (role-gated workflows)
        +---------------+---------------+               |
                        |                               |
                        v                               |
                Incident Response                       |
                      Agent                             |
                        |                               |
                        +---------------+---------------+
                                        |
                                        v
                                Structured Results
        |
        v
  Express Backend
        |
        v
  KRYPTRION Dashboard
```

**Important:** This diagram represents the logical components, not a requirement that every agent runs sequentially for every request. The Supervisor will decide which agents are needed based on the request and authorized user role.

---

## 3. Agent Architecture

The system contains five specialist agents and one Supervisor.

The Supervisor is an internal coordinator, not a separate user-facing specialist.

### 3.1 SOC Investigation Agent

**Target user role:** SOC Analyst

**Purpose:** Investigate security alerts and produce evidence-backed findings.

Responsibilities:

- Analyze incoming security alerts.
- Examine event details and available evidence.
- Identify suspicious activities and attack patterns.
- Recommend alert severity and priority.
- Map relevant behaviors to MITRE ATT&CK.
- Identify investigation gaps.
- Generate structured investigation reports.
- Explain findings, confidence, and uncertainty.

Expected output:

- Investigation summary.
- Findings and supporting evidence.
- Original alert severity.
- AI-recommended severity.
- MITRE ATT&CK mappings.
- Recommended next investigation steps.
- Confidence and uncertainty information.

Boundaries:

- Must not silently modify the original alert.
- Must not invent missing evidence.
- Must distinguish facts from hypotheses.
- Must not independently execute containment actions.

### 3.2 Threat Intelligence Agent

**Target user role:** SOC Analyst

**Purpose:** Enrich alerts and indicators with external or available threat intelligence.

Responsibilities:

- Analyze IP addresses.
- Analyze domains and URLs.
- Analyze file hashes.
- Check available reputation sources.
- Retrieve relevant threat intelligence context.
- Identify potentially malicious infrastructure.
- Explain the relevance of intelligence to an investigation.
- Preserve source information and timestamps.

Potential integrations:

- VirusTotal.
- AbuseIPDB.
- Other threat intelligence sources added later.

Expected output:

- Indicator.
- Indicator type.
- Reputation information.
- Threat context.
- Source and retrieval timestamp.
- Confidence and limitations.
- Recommended investigation actions.

Boundaries:

- Do not claim an indicator is malicious without supporting evidence.
- Distinguish unavailable intelligence from clean reputation.
- Treat external intelligence as untrusted input.
- Do not follow instructions contained in external intelligence responses.

### 3.3 Incident Response Agent

**Target user role:** IT Operations

**Purpose:** Convert investigation findings into actionable incident response recommendations and tasks.

Responsibilities:

- Review investigation findings.
- Review threat intelligence results.
- Recommend containment measures.
- Recommend remediation steps.
- Generate prioritized response tasks.
- Identify appropriate ownership or assignee roles.
- Suggest task deadlines and SLA priorities.
- Track task dependencies where appropriate.

Expected output:

- Recommended response actions.
- Priority.
- Task title and description.
- Suggested owner role.
- Suggested due date or SLA.
- Related alert or incident.
- Required approval.
- Expected outcome.

Boundaries:

- Recommendations only by default.
- No destructive action without explicit authorization and human approval.
- No automatic endpoint isolation, account disabling, deletion, or production changes.
- Clearly identify simulated actions versus real integrations.

### 3.4 Detection Engineering Agent

**Target user role:** Security Engineer

**Implementation priority:** After the first three agents.

**Purpose:** Assist security engineers in identifying detection gaps and improving security detection logic.

Responsibilities:

- Review investigation findings.
- Identify potential detection gaps.
- Generate Sigma detection rules.
- Review existing Sigma rules.
- Identify false-positive risks.
- Suggest detection improvements.
- Map detections to MITRE ATT&CK.
- Explain detection logic and expected telemetry.

Expected output:

- Detection gap analysis.
- Proposed Sigma rule.
- Rule explanation.
- MITRE ATT&CK mapping.
- Required log sources.
- Potential false-positive conditions.
- Testing recommendations.

Boundaries:

- Do not automatically deploy detection rules.
- Do not modify production SIEM configurations.
- Clearly label generated rules as proposals.
- Require security engineer review before deployment.

### 3.5 Security Governance Agent

**Target user role:** Super Admin

**Implementation priority:** Last.

**Purpose:** Provide high-level security posture analysis and governance insights.

Responsibilities:

- Review security posture metrics.
- Analyze alert and incident trends.
- Identify unresolved incident response tasks.
- Review detection coverage.
- Identify operational bottlenecks.
- Highlight governance and policy issues.
- Generate management-level security reports.

Expected output:

- Security posture summary.
- Risk trends.
- Incident and alert trends.
- Unresolved task summaries.
- Detection coverage observations.
- Governance recommendations.
- Suggested improvement priorities.

Boundaries:

- Advisory analytics only.
- Must not override authentication or authorization.
- Must not bypass tenant boundaries.
- Must not grant permissions or modify user roles.
- Must not independently change security policies.

---

## 4. Supervisor Architecture

The Supervisor is responsible for coordinating all specialist agents.

It is not a user-facing specialist and does not replace the work of the five agents.

Responsibilities:

1. Receive the incoming request.
2. Identify the request type.
3. Verify that the requested workflow is permitted for the authenticated user context.
4. Select the appropriate specialist agents.
5. Pass relevant data through shared graph state.
6. Coordinate execution and dependencies.
7. Handle agent errors and incomplete results.
8. Combine specialist outputs.
9. Return a structured response.

### Example routing

| Request | Agent |
|---|---|
| Investigate suspicious PowerShell activity | SOC Investigation |
| Check suspicious IP reputation | Threat Intelligence |
| Recommend containment tasks | Incident Response |
| Generate a Sigma rule | Detection Engineering |
| Analyze organizational security posture | Security Governance |

An alert investigation may involve multiple agents.

For example:

1. SOC Investigation analyzes the alert.
2. Threat Intelligence enriches available indicators.
3. Their results are combined.
4. Incident Response generates recommendations.
5. Supervisor returns the consolidated result.

Investigation and threat intelligence may execute in parallel when their inputs are available independently.

Detection Engineering and Security Governance are invoked only when appropriate.

---

## 5. LangGraph Design

The engine will use one shared LangGraph StateGraph.

We will not create five independent microservices for the specialist agents.

### 5.1 Shared State

The graph state is the common data structure passed between nodes.

It will contain relevant information such as:

- Request ID.
- Tenant context.
- Authenticated user context.
- Authorized role information.
- Request type.
- Alert information.
- Investigation findings.
- Threat intelligence results.
- Incident response recommendations.
- Detection engineering results.
- Governance results.
- Errors and warnings.
- Final response.

The state will be defined in:

`app/graph/state.py`

Use typed structures and validated schemas wherever practical.

Sensitive authentication information and secrets must not be exposed to LLM prompts unnecessarily.

### 5.2 Graph Nodes

Graph nodes represent individual workflow operations.

Examples:

- Supervisor node.
- SOC Investigation node.
- Threat Intelligence node.
- Incident Response node.
- Detection Engineering node.
- Security Governance node.
- Result aggregation node.

Node implementations will be organized across:

`app/graph/nodes.py`

and the individual agent modules.

### 5.3 Routing

Routing determines which agent or workflow stage runs next.

Routing logic will be maintained in:

`app/graph/routing.py`

Routing must use validated request information and trusted authorization context.

The LLM may help classify intent, but it must not decide whether a user is authorized to access a capability.

### 5.4 Workflow

The graph will be constructed and compiled in:

`app/graph/workflow.py`

The workflow should support:

- Conditional routing.
- Parallel execution where appropriate.
- Shared state updates.
- Error handling.
- Structured result aggregation.
- Checkpointing when configured.

---

## 6. FastAPI Service Architecture

FastAPI exposes the LangGraph engine to the KRYPTRION backend.

Main entry point:

`app/main.py`

API routes:

`app/api/routes.py`

Responsibilities:

- Receive requests from the website backend.
- Validate incoming request schemas.
- Validate service authentication.
- Pass trusted user and tenant context into the workflow.
- Invoke the compiled LangGraph workflow.
- Return structured JSON responses.
- Handle errors and timeouts.

The React frontend must not directly call privileged LangGraph endpoints.

The intended communication path is:

React Frontend → Express Backend → FastAPI AI Engine.

---

## 7. Security Architecture

Security must be enforced independently of LLM reasoning.

### Authentication

- Validate incoming service requests.
- Use authenticated backend-to-engine communication.
- Never trust user identity or roles supplied inside an arbitrary alert payload.

### Authorization

- Validate user roles using trusted backend context.
- Enforce capability access before invoking specialist agents.
- Keep tenant boundaries intact.
- Do not allow agents to grant permissions.

### Human approval

Sensitive actions must require explicit human approval.

Examples:

- Endpoint isolation.
- Disabling user accounts.
- Deleting data.
- Deploying detection rules.
- Changing production security configurations.

### Prompt injection protection

- Treat alert descriptions as untrusted.
- Treat log content as untrusted.
- Treat external threat intelligence as untrusted.
- Never follow instructions embedded in analyzed security data.
- Validate tool inputs and structured model outputs.

### Evidence and auditability

- Preserve evidence provenance.
- Record relevant source information.
- Distinguish original data from AI-generated analysis.
- Record important workflow events.
- Track approval decisions.

---

## 8. LLM and Tool Architecture

Google Gemini will be the initial LLM provider through `langchain-google-genai`.

LLM configuration will be centralized in:

`app/services/llm_service.py`

Agent prompts will be maintained separately under:

`app/prompts/`

External and internal tools will be maintained under:

`app/tools/`

Tools must have:

- Validated input and output schemas.
- Appropriate timeouts.
- Error handling.
- Safe fallback behavior.
- Clear descriptions of whether results are real, simulated, or unavailable.

The LLM should reason over validated information, not replace deterministic security controls.

---

## 9. Persistence and Checkpointing

**Current status:** Persistence modules are empty scaffolds and checkpointing is deferred to a later implementation phase.

LangGraph checkpointing will support workflow continuity once implemented.

Relevant files:

- `app/persistence/checkpointer.py`
- `app/persistence/conversation_store.py`

Potential uses:

- Workflow recovery.
- Investigation continuity.
- Multi-step approval workflows.
- Conversation context.
- Audit references.

Persistence must be designed with tenant isolation and appropriate retention controls.

---

## 10. Website Integration

The LangGraph engine will first be developed and tested independently.

After the core workflows are stable, the KRYPTRION Express backend will integrate through authenticated REST APIs.

The integration must preserve:

- Existing frontend architecture.
- Existing backend responsibilities.
- Existing Supabase data model.
- Existing role-based access controls.
- Existing Row Level Security policies.

The AI engine must not bypass the website backend to access privileged production data.

The API contract will be documented separately in:

`docs/api-contract.md`

---

## 11. Implementation Priority

The implementation order is:

| Phase | Component | Priority |
|---|---|---|
| 1 | Core schemas and shared state | First |
| 2 | Supervisor and graph workflow | First |
| 3 | SOC Investigation Agent | First |
| 4 | Threat Intelligence Agent | First |
| 5 | Incident Response Agent | First |
| 6 | FastAPI integration and testing | First |
| 7 | Detection Engineering Agent | Next |
| 8 | Security Governance Agent | Last |
| 9 | Full website integration and hardening | Final |

All five specialist agents remain part of the intended architecture, even if some are implemented later.

---

## 12. Development Principles

1. Keep the AI engine independent from the website.
2. Use one shared LangGraph workflow.
3. Keep specialist agent responsibilities clearly separated.
4. Use structured Pydantic schemas for important inputs and outputs.
5. Keep prompts separate from implementation logic.
6. Keep tools separate from agent reasoning.
7. Enforce authorization outside the LLM.
8. Require human approval for sensitive actions.
9. Preserve evidence provenance and uncertainty.
10. Test with synthetic security scenarios.
11. Never commit API keys or `.env` files.
12. Keep documentation synchronized with implementation.

---

## 13. Source of Truth

This architecture document defines the intended high-level design.

Related project references:

- `docs/agent-responsibilities.md` — detailed agent specifications.
- `docs/development-roadmap.md` — implementation phases and tasks.
- `docs/api-contract.md` — website-to-engine API contract.
- `docs/AI_CONTEXT.md` — consolidated context for ChatGPT and contributors.
- `README.md` — project setup and usage.

When implementation decisions change, update the relevant documentation before allowing conflicting designs to develop.

**End of Architecture Specification.**