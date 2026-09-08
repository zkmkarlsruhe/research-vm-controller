#!/usr/bin/env bash
# Live smoke test for a deployed vmctl stack — the tier the component suites cannot cover.
#
# Every check here is a channel that can die WITHOUT any test going red: it only breaks in the
# product. The MCP one is why this exists — the SDK's DNS-rebinding Host check started answering
# 421 for every proxied request after a dependency bump, so the chat panel silently had no tools
# for two months while the model narrated tool calls as prose.
#
# Run it ON the controller host, against the controller directly, presenting the PUBLIC Host —
# that combination is what the forward-auth headers need (Traefik strips them from outside) while
# still showing the mounted MCP server the Host it sees in production:
#
#   RVMC_URL=http://127.0.0.1:8000 RVMC_HOST=app.vmctl.org RVMC_USER=marc \
#   RVMC_PROXY_SECRET=... RVMC_MCP_TOKEN=... tests/smoke_live.sh
#
# Credentials (a check whose credential is missing is SKIPPED, never passed):
#   RVMC_URL           base URL of the controller                     (required)
#   RVMC_HOST          Host header to present (default: from the URL) — use the public origin
#   RVMC_MCP_TOKEN     rvmc.yaml mcp_token — the MCP channel
#   RVMC_PROXY_SECRET  rvmc.yaml proxy_secret, with RVMC_USER — the user-scoped REST routes
#   RVMC_USER          username to present as (default: smoke)
#   RVMC_GROUPS        that user's Authentik groups, comma-separated (project scope + role)
#   RVMC_PROJECT       project to exercise (default: first one the API lists)
#
# Read-only: starts nothing, changes nothing. Exits non-zero if any check failed.
set -uo pipefail

URL="${RVMC_URL:?set RVMC_URL, e.g. https://app.vmctl.org}"
TOKEN="${RVMC_MCP_TOKEN:-}"
PROXY="${RVMC_PROXY_SECRET:-}"
# NB: not USERNAME/GROUPS — `GROUPS` is a bash special variable (the caller's gids),
# so assigning to it silently yields "1000" in the header instead of the groups.
SMOKE_USER="${RVMC_USER:-smoke}"
SMOKE_GROUPS="${RVMC_GROUPS:-}"
PID="${RVMC_PROJECT:-}"
HOSTHDR="${RVMC_HOST:-}"
fails=0
skips=0

pass() { printf 'ok   %-44s %s\n' "$1" "${2:-}"; }
fail() { printf 'FAIL %-44s %s\n' "$1" "$2"; fails=$((fails + 1)); }
skip() { printf 'skip %-44s %s\n' "$1" "$2"; skips=$((skips + 1)); }

# The forward-auth headers Traefik injects for a logged-in researcher. Without the proxy secret
# the controller answers 401, so user-scoped checks stay skipped rather than reporting an empty
# result as a finding.
user_headers=(-H "X-authentik-username: ${SMOKE_USER}" -H "X-authentik-groups: ${SMOKE_GROUPS}" \
    -H "X-RVMC-Proxy: ${PROXY}")
# The Host the mounted MCP server sees. Presenting the public origin is the point of the MCP
# check: the SDK validates this header, and only a proxied-looking Host reproduces production.
host_header=()
[ -n "$HOSTHDR" ] && host_header=(-H "Host: ${HOSTHDR}")

if [ -n "$PROXY" ]; then
    code=$(curl -sS -o /dev/null -w '%{http_code}' "${host_header[@]}" "${user_headers[@]}" \
        "${URL}/api/v1/version")
    [ "$code" = "200" ] && pass "GET /api/v1/version" "$code" \
        || fail "GET /api/v1/version" "want 200, got $code"
else
    skip "GET /api/v1/version" "no RVMC_PROXY_SECRET"
fi

if [ -z "$PID" ]; then
    if [ -n "$PROXY" ]; then
        PID=$(curl -sS "${host_header[@]}" "${user_headers[@]}" "${URL}/api/v1/projects" \
            | sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
    fi
    [ -n "$PID" ] || { echo "set RVMC_PROJECT (or RVMC_PROXY_SECRET, to list projects)"; exit 1; }
fi
echo "     project: ${PID}"

# The MCP tool channel: a full initialize handshake through the PUBLIC origin, because that is the
# Host the mounted server sees in production. 421 here = the SDK's Host allowlist is rejecting
# proxied requests and every MCP client silently has zero tools.
if [ -n "$TOKEN" ]; then
    body=$(mktemp)
    mcp=$(curl -sS -o "$body" -w '%{http_code}' -X POST \
        "${host_header[@]}" \
        -H "Authorization: Bearer ${TOKEN}" \
        -H 'Content-Type: application/json' \
        -H 'Accept: application/json, text/event-stream' \
        -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}' \
        "${URL}/mcp/${PID}/")
    if [ "$mcp" != "200" ]; then
        fail "POST /mcp/${PID}/ (initialize)" "want 200, got $mcp"
    elif ! grep -q '"serverInfo"' "$body"; then
        fail "POST /mcp/${PID}/ (initialize)" "200 but no serverInfo in the response"
    else
        pass "POST /mcp/${PID}/ (initialize)" "200"
    fi
    rm -f "$body"
else
    skip "POST /mcp/${PID}/ (initialize)" "no RVMC_MCP_TOKEN"
fi

# The chat panel is only useful with a model catalog behind it: an empty list means the panel
# renders and every message falls back to "all models unavailable".
if [ -n "$PROXY" ]; then
    body=$(mktemp)
    code=$(curl -sS -o "$body" -w '%{http_code}' "${host_header[@]}" "${user_headers[@]}" \
        "${URL}/api/v1/projects/${PID}/chat/models")
    models=$(grep -c '"id"' "$body")
    if [ "$code" != "200" ]; then
        fail "GET chat/models" "want 200, got $code"
    elif [ "$models" -eq 0 ]; then
        fail "GET chat/models" "empty catalog — OWUI unreachable or no models"
    else
        pass "GET chat/models" "${models} models"
    fi
    rm -f "$body"
else
    skip "GET chat/models" "no RVMC_PROXY_SECRET"
fi

printf '\n%s check(s) failed, %s skipped\n' "$fails" "$skips"
exit $((fails > 0))
