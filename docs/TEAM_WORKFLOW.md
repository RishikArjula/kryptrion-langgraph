# KRYPTRION - Development Workflow

## 1. Development Ownership

The entire KRYPTRION LangGraph AI Engine will be implemented and maintained by one designated developer.

That developer is responsible for:

- Reviewing and following all project documentation.
- Implementing the Supervisor and all five specialist agents.
- Maintaining shared graph state and workflow routing.
- Implementing tools, schemas, prompts, and services.
- Writing and running tests.
- Implementing FastAPI endpoints.
- Maintaining security and authorization boundaries.
- Keeping documentation synchronized with implementation.
- Preparing the engine for KRYPTRION website integration.

Other team members are not assigned separate LangGraph implementation tasks.

## 2. Implementation Order

Follow this development sequence:

1. Review project architecture and documentation. *(Done)*
2. Configure environment variables, logging, shared schemas, and graph state. *(Done)*
3. Implement Gemini LLM service, Supervisor, and core graph routing. *(Done)*
4. Implement the SOC Investigation Agent. *(Done)*
5. Implement the Threat Intelligence Agent (internal-only analysis). *(Done)*
6. Implement the Incident Response Agent. *(Done)*
7. Integrate and test the initial LangGraph workflow. *(Done)*
8. Implement FastAPI endpoints, JWT auth/authz, and error handling. *(Done; persistence/checkpointing deferred)*
9. Implement the Detection Engineering Agent. *(Done)*
10. Implement the Security Governance Agent. *(Done)*
11. Perform complete integration and security testing. *(Done — 197 mocked/local tests passing)*
12. Prepare for website integration. *(API contract & Express guide documented; Express implementation pending)*

Do not skip the initial testing stages to rush into the next agent.

## 3. Development Rules

Before implementing a feature:

1. Review `docs/AI_CONTEXT.md`.
2. Review `docs/architecture.md`.
3. Review `docs/agent-responsibilities.md`.
4. Review the relevant schemas and existing modules.
5. Check whether an existing file can be extended instead of creating another file.

Follow the existing architecture unless a documented change is necessary.

Avoid unnecessary dependencies and files.

## 4. Testing Requirements

The developer must test each agent immediately after implementation.

Testing should cover:

- Normal operation.
- Missing or invalid input.
- LLM failures.
- Tool failures and timeouts.
- Invalid structured output.
- Authorization boundaries.
- Human approval requirements.
- Prompt injection attempts through untrusted alert or log content.

After integrating agents, run end-to-end workflow tests.

Use synthetic test data. Do not modify production security systems or databases during testing.

Useful commands:

```powershell
pytest -q
```

Do not claim tests passed unless they have actually been executed.

## 5. Git Workflow

Use the `main` branch for this single-developer project unless a separate development branch is needed.

Commit after meaningful milestones.

Example:

```powershell
git status
git diff
git add <specific-files>
git commit -m "feat: implement SOC investigation agent"
git push
```

Before committing:

- Review modified files.
- Check for accidental secrets or `.env` files.
- Run relevant tests.
- Check the Git diff.
- Update documentation if interfaces or architecture change.

Never commit API keys, passwords, or credentials.

## 6. Documentation Synchronization

Whenever implementation changes:

- Update the relevant architecture documentation.
- Update agent responsibilities if behavior changes.
- Update API contracts if endpoints or payloads change.
- Keep `AI_CONTEXT.md` consistent with the actual project.
- Document new dependencies and important design decisions.

Documentation must describe actual implementation, not planned or assumed functionality.

## 7. Definition of Done

The LangGraph engine is considered complete when:

- All five specialist agents are implemented.
- The Supervisor coordinates the agents correctly.
- Shared state and schemas are validated.
- The main workflows execute successfully.
- FastAPI endpoints work correctly.
- Security and authorization boundaries are enforced.
- Human approval requirements are respected.
- Unit and integration tests pass.
- Documentation matches the implementation.
- The engine is ready for backend integration.

**End of Development Workflow.**