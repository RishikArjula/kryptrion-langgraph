# KRYPTRION — Team Workflow and Task Tracking

## 1. Team Members

| Member | GitHub responsibility |
|---|---|
| Sudhavaishnavi | Core architecture and Supervisor |
| Bhavana | SOC Investigation and Threat Intelligence |
| Rishik | Incident Response, testing and API integration |

All members are responsible for reviewing their changes and keeping the project synchronized.

## 2. Task Ownership

### Sudhavaishnavi
- Supervisor implementation.
- LangGraph workflow.
- Shared graph state coordination.
- Routing logic.
- Core architecture consistency.

### Bhavana
- SOC Investigation Agent.
- Alert analysis.
- Evidence processing.
- MITRE ATT&CK mapping.
- Threat Intelligence Agent.
- Indicator enrichment.

### Rishik
- Incident Response Agent.
- Response recommendations.
- Task generation.
- Approval requirements.
- Integration testing.
- FastAPI integration.

### Shared future tasks
- Detection Engineering Agent — assign after core workflow completion.
- Security Governance Agent — implement last.
- Final website integration and testing — collaborative.

## 3. Before Starting Any Task

Every contributor must:

1. Pull the latest changes from the shared development branch.
2. Check this document and `AI_CONTEXT.md`.
3. Check the files they are responsible for.
4. Confirm that nobody else is modifying the same files.
5. Create a separate feature branch.
6. Work only on the assigned task unless changes are coordinated.

## 4. Git Branch Naming

Use these branch naming conventions:

- `feature/supervisor`
- `feature/soc-investigation`
- `feature/threat-intelligence`
- `feature/incident-response`
- `feature/api-integration`
- `feature/detection-engineering`
- `feature/security-governance`
- `fix/description-of-fix`

Never develop directly on `main`.

## 5. Before Commit

Every contributor must:

- Check all modified files.
- Remove debugging code and unnecessary files.
- Check for accidentally included `.env` files or API keys.
- Verify that no credentials or secrets are committed.
- Run relevant unit tests.
- Check that existing functionality is not broken.
- Confirm imports and dependencies.
- Update documentation if architecture or interfaces changed.
- Review the Git diff before committing.

Useful commands:

```powershell
git status
git diff
pytest -q
```

If tests fail, investigate and fix the issue before committing. Do not claim tests passed if they were not run.

## 6. Before Push

Before pushing:

1. Ensure the commit contains only related changes.
2. Pull or rebase the latest shared branch when appropriate.
3. Resolve conflicts carefully.
4. Run relevant tests again if integration changed.
5. Push only to the contributor's feature branch.

Example:

```powershell
git add .
git commit -m "feat: implement SOC investigation agent"
git push -u origin feature/soc-investigation
```

Avoid using `git add .` if unrelated or sensitive files are present. Prefer explicitly staging the intended files.

## 7. Pull Request Process

Every completed task must be submitted through a GitHub Pull Request.

Each PR must include:

- Contributor name.
- Task completed.
- Files created or modified.
- Summary of implementation.
- Tests performed.
- Test results.
- Known limitations.
- Dependencies on other work.
- Screenshots or sample outputs when relevant.

Another team member should review the changes before merging.

Do not merge unreviewed changes into `main`.

## 8. Task Change Tracking

Use this table to track work.

| Task | Assigned to | Status | Branch | PR |
|---|---|---|---|---|
| Supervisor | Sudhavaishnavi | Not started | feature/supervisor | — |
| SOC Investigation | Bhavana | Not started | feature/soc-investigation | — |
| Threat Intelligence | Bhavana | Not started | feature/threat-intelligence | — |
| Incident Response | Rishik | Not started | feature/incident-response | — |
| Core testing | Rishik | Not started | feature/api-integration | — |
| FastAPI integration | Rishik | Not started | feature/api-integration | — |
| Detection Engineering | To be assigned | Pending | — | — |
| Security Governance | To be assigned | Pending | — | — |

Update this table whenever work starts, changes ownership, is completed, or is merged.

## 9. File Change Reporting

Whenever a contributor changes project files, they must report:

- Their name.
- Task or feature.
- Files changed.
- Purpose of the changes.
- Tests performed.
- Commit hash.
- Pull request link.

This ensures everyone knows who changed what and why.

## 10. Important Collaboration Rules

1. Do not overwrite another contributor's work.
2. Do not independently change shared schemas without notifying the team.
3. Coordinate changes to `state.py`, `workflow.py`, and `routing.py`.
4. Do not change agent interfaces without communicating with dependent contributors.
5. Do not commit secrets or environment files.
6. Keep commits small and meaningful.
7. Do not merge code that has not been reviewed.
8. Update task status after completing work.
9. Keep all changes consistent with `architecture.md`.
10. Ask before introducing new dependencies or unnecessary files.

## 11. Definition of Completed Work

A task is considered complete only when:

- Implementation is finished.
- Relevant tests pass.
- Changes are committed.
- Changes are pushed to the feature branch.
- Pull Request is created.
- Changes are reviewed and approved.
- Changes are merged into the shared branch.

**End of Team Workflow.**