# Deployment

The multi-tenant server deployment (Traefik + Authentik forward-auth, wayback cache proxy,
code-server, MCP) is documented at
[docs.vmctl.org/operations/multi-tenant](https://docs.vmctl.org/operations/multi-tenant/).
For a single-user workbench, start from the README's
[Run it locally](README.md#run-it-locally-single-user-no-auth) section or the
[self-host quickstart](https://docs.vmctl.org/getting-started/quickstart-self-host/).

Before the first start:

1. `cp bases/catalog.example.yaml bases/catalog.yaml` and point its paths at your goldens (or
   set `RVMC_CATALOG_PATH` to a catalog elsewhere). Per-artwork bases go to
   `RVMC_WORK_CATALOG_DIR`.
2. Set the settings that have no default: `RVMC_TRAEFIK_DYNAMIC_DIR`, `RVMC_WBC_IMAGE`,
   `RVMC_AGENT_MODEL`, `RVMC_CODE_AI_CHAT_MODEL`, `RVMC_CODE_AI_AUTOCOMPLETE_MODEL`,
   `RVMC_MCP_TOKEN`. Each feature stays off while its setting is unset.
