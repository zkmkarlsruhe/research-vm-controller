# Security policy

## Status

Research VM Controller is **alpha** software. Only the latest `main` is supported; there
are no backported security releases yet.

## Reporting a vulnerability

**Do not open a public issue for a security problem.** Use GitHub's private vulnerability
reporting on this repository (**Security → Report a vulnerability**), which opens a private
advisory with the maintainers. Include what you'd need to reproduce it and, if you have one,
a suggested fix.

## Secrets

This repository ships **no secrets**. Every credential is supplied at runtime via
environment variables or gitignored files (`deploy/.env`, systemd drop-ins) — see
`deploy/.env.example`. The tree is scanned with [gitleaks](https://github.com/gitleaks/gitleaks)
(config: `.gitleaks.toml`).

If you believe a real secret has been committed (now or in history), treat it as a
vulnerability and report it privately as above — do not post the value in an issue or PR.

## Deployment note

`RVMC_AUTH_MODE=local` disables authentication entirely (single local owner) and is intended
**only** for a self-hoster running the controller on a machine that is not publicly reachable.
The public/multi-tenant deployment must keep the default `RVMC_AUTH_MODE=forward` (Authentik
forward-auth); a headerless request there is rejected with 401.
