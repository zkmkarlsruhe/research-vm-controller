# AGENTS.md: research-vm-controller

Engineering rules for all vmctl repos: https://docs.vmctl.org/contributing/engineering/
(source: `vmctl-docs/contributing/engineering.md`). They apply here in full: size limits,
structure, code style, tests, workflow. This file adds only what is specific to this repo.

rvmc: research workbench controller (Python API in `rvmc/`, web UI in `web/`).

## Gate

Run before every push. These are the commands of the CI `check` job; the pipeline is the authority.

```sh
poetry check --lock
poetry install --no-interaction
poetry run ruff check .
poetry run ruff format --check .
poetry run mypy rvmc scripts
poetry run pytest
python3 scripts/check_sizes.py
cd web && npm ci && npm run check && npm run typecheck && npm run build
```

## Repo specifics

- `rvmc/controller.py` and `rvmc/api.py` are far over the limits and baselined. Do not add to them: put new behaviour in a feature module and call it from there. Every MR that touches them should leave them smaller.
- `pydantic_ai` may be imported only in `rvmc/agent.py` (ruff `banned-api`).
- `web/` is TypeScript, strict, with biome (`npm run check`) and `tsc` (`npm run typecheck`).
- MCP tools in `rvmc/mcp_tools.py` check project access on every call; a new tool does the same.
