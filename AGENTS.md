# BloodTest Agent Instructions

These standing rules apply to every task and session in this repository.

## Documentation Standing Rule

- A change is not finished until its docs are updated in the same pull request.
- For each change to a command, option, status, message, exit code, limit, default, screen, build step, or CI step, check:
  - `README.md`
  - `CONTRIBUTING.md`
  - `SECURITY.md`
  - `docs/` (`ARCHITECTURE.md`, `DECISIONS.md`, `PLAN.md`, `ROADMAP.md`)
  - `browser-guard/README.md`
  - `site/public/` (including `site/public/privacy/index.html`)
  - The CLI help text (`packages/cli/bt_cli.blood`)
  - The screenshots (`docs/assets/` and `site/public/screenshots/`)
- Describe only what works today. Mark other items `Experimental` or `Planned`.
- Each pull request lists the docs changed. If none changed, it says why.

## Workflow & Review Standing Rules

- Always start a new branch from the latest `main` and open a **draft pull request** (never push directly to `main`).
- **Never merge** pull requests. The user reviews and merges every PR.
- **Stop after each gate** (and after each requested task) and wait for the user's review before starting the next gate.
- **Report every CI rerun**: state which job failed, why it failed, and what the first log said.
- **Mark unproven claims as unproven**: never guess root causes or overstate test coverage; save verbatim before/after proof in `evidence/`.
- Do not change app behavior unless the task asks for it. If code looks wrong during a docs-only task, report it rather than silently changing code.
- Never deploy the website, commit PII/secrets/live malware, or disable Microsoft Defender or SmartScreen.
- Run `pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/test-all.ps1` (including `tests/docs-sync.test.mjs`) before pushing.
