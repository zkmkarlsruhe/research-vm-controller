# rvmc-web — control UI

React + Vite + TypeScript + Mantine + TanStack Query, with an **orval**-generated
typed client off the backend OpenAPI. Modular: one folder per feature under
`src/modules/`, registered in `src/modules/registry.tsx`.

## Dev

```bash
npm install
# run the backend separately:  poetry run rvmc serve            (port 8000)
npm run dev                     # Vite on :5173, proxies /api -> :8000
```

## Build (served by the controller)

```bash
npm run build                   # tsc + vite -> ../rvmc/static  (FastAPI serves it)
```

## Typed model from the backend (optional but recommended)

```bash
# 1. dump the spec from the backend:
poetry run python -c "import json,rvmc.api as a; open('web/openapi.json','w').write(json.dumps(a.app.openapi()))"
# 2. generate the typed client + model:
npm run gen                     # -> src/api/ (hooks) + src/api/model/ (types)
```

Modules currently use thin hand-written hooks (`src/lib/api.ts`) + `src/modules/model.ts`.
After `npm run gen` you can switch a module to the generated hooks/types; the model
stays DRY with the backend.

## Add a feature (the whole loop)

1. add the backend endpoint (pydantic + route + `operation_id`),
2. `npm run gen` (refresh types/hooks),
3. create `src/modules/<feature>/<Feature>Panel.tsx`,
4. add one line to `src/modules/registry.tsx`.

## Modules

`projects` · `instances` (power: start/stop/restart/hard-reset, settings, snapshots,
screenshot) · `screen` (embedded noVNC) · `network` (capture + live log + tshark
search/"catch") · `plugins`. Every backend capability is also exposed over MCP at
`/mcp` for AI agents.
