# KRYPTRION — AI Engine API Contract

## 1. Purpose

This document defines communication between the existing KRYPTRION Express backend and the standalone Python LangGraph AI Engine.

The React frontend must communicate with the Express backend. It must never directly access privileged AI engine endpoints.

## 2. Architecture

```text
React Frontend
      |
      v
Express Backend
      |
      | Authenticated HTTP Request
      v
FastAPI AI Engine
      |
      v
LangGraph Supervisor
      |
      v
Specialist Agents
      |
      v
Structured JSON Response
      |
      v
Express Backend
      |
      v
React Frontend
```

## 3. Service Configuration

The AI engine will initially run locally.

- Default host: `127.0.0.1`
- Default port: `8000`
- API prefix: `/api/v1`
- Protocol: HTTP during local development; HTTPS in production.

The Express backend will store the AI engine URL in its server-side environment configuration.

## 4. Initial Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Check service health |
| POST | `/api/v1/workflows/investigate` | Alert investigation |
| POST | `/api/v1/workflows/detect` | Detection engineering |
| POST | `/api/v1/workflows/governance` | Security governance |

The detection and governance endpoints will be implemented when their respective agents are ready.

## 5. Investigation Request

Example request:

```json
{
  "request_id": "req-001",
  "alert": {
    "alert_id": "ALT-001",
    "title": "Suspicious PowerShell Execution",
    "description": "Unusual PowerShell activity detected",
    "severity": "high",
    "source": "endpoint",
    "timestamp": "2026-12-17T10:00:00Z",
    "evidence": []
  },
  "requested_actions": [
    "investigate",
    "threat_intelligence",
    "response_recommendations"
  ]
}
```

This is an illustrative payload. The final schema will be validated against the actual KRYPTRION backend data model before integration.

## 6. Trusted Request Context

Authentication and authorization context must come from the trusted Express backend, not from arbitrary user-supplied alert data.

The service must validate:

- Authenticated user identity.
- User role.
- Tenant or organization scope.
- Permitted workflow.
- Request authorization.

Use authenticated service-to-service communication. Never trust a role merely because it appears in the JSON request.

## 7. Investigation Response

Example response:

```json
{
  "request_id": "req-001",
  "status": "completed",
  "investigation": {
    "summary": "Suspicious PowerShell activity requires further investigation.",
    "original_severity": "high",
    "recommended_severity": "high",
    "findings": [],
    "mitre_attack": [],
    "confidence": "medium"
  },
  "threat_intelligence": {
    "indicators": [],
    "sources": []
  },
  "incident_response": {
    "recommendations": [],
    "tasks": []
  },
  "errors": []
}
```

Actual fields will follow the Pydantic response schemas.

## 8. Error Handling

Use consistent HTTP status codes:

| Status | Meaning |
|---|---|
| 200 | Successful workflow |
| 400 | Invalid request |
| 401 | Authentication failure |
| 403 | Insufficient permissions |
| 404 | Unknown endpoint or resource |
| 422 | Schema validation failure |
| 429 | Rate limit exceeded |
| 500 | Internal engine error |
| 503 | AI engine or dependency unavailable |

Errors must not expose credentials, internal secrets, or sensitive implementation details.

Partial agent failures should be represented explicitly when successful partial results can safely be returned.

## 9. Security Requirements

- Only the Express backend should access privileged AI endpoints.
- Authenticate service-to-service requests.
- Enforce authorization before workflow execution.
- Preserve tenant isolation.
- Validate every request.
- Apply request size limits and timeouts.
- Never expose API keys in responses.
- Require human approval for sensitive operations.
- Record relevant audit events.
- Never allow the LLM to override security controls.

## 10. Integration Responsibilities

### Express Backend

- Authenticate the user.
- Determine authorized tenant and role context.
- Validate access to requested operations.
- Construct the AI engine request.
- Call FastAPI.
- Validate and store or transform results as appropriate.
- Return authorized results to the frontend.

### FastAPI AI Engine

- Authenticate the backend service.
- Validate incoming schemas.
- Validate trusted request context.
- Invoke the appropriate LangGraph workflow.
- Validate agent outputs.
- Return structured JSON.
- Record appropriate execution logs.

## 11. Implementation Rule

The API contract may evolve as implementation progresses.

Any changes to request fields, response fields, authentication, or endpoints must be reflected in this document and coordinated with the Express backend.

**End of API Contract.**