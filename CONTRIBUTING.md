# Contributing to KRYPTRION LangGraph

## Development Ownership

The KRYPTRION LangGraph AI Engine has one designated primary developer responsible for its complete implementation.

The project follows a centralized development workflow to maintain architectural consistency.

## Development Guidelines

Before making changes:

1. Read `README.md`.
2. Read `docs/AI_CONTEXT.md`.
3. Review `docs/architecture.md`.
4. Review `docs/agent-responsibilities.md`.
5. Follow the implementation order in `docs/development-roadmap.md`.

## Coding Guidelines

- Use Python and the existing project structure.
- Follow the defined LangGraph architecture.
- Reuse existing modules where practical.
- Use Pydantic schemas for validated data.
- Keep agent prompts separate from implementation code.
- Handle errors and unavailable services safely.
- Never hardcode API keys or credentials.
- Do not bypass authentication, authorization, or tenant isolation.
- Require human approval for sensitive security actions.

## Testing

Run the relevant tests after every meaningful implementation change.

Run the complete test suite using:

```powershell
pytest -q
```

Use synthetic data for development and testing.

## Git Guidelines

Use meaningful commit messages.

Examples:

```text
feat: implement SOC investigation agent
feat: add threat intelligence enrichment
feat: integrate incident response workflow
test: add supervisor workflow tests
fix: handle Gemini API timeout
docs: update API contract
```

Review changes before committing and never commit secrets or environment files.

## Architecture Changes

Any significant changes to the graph architecture, agent responsibilities, schemas, API contracts, or security design must be reflected in the corresponding documentation.

**The implementation must remain consistent with the KRYPTRION architecture specifications.**