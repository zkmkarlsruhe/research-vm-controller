# Contributing

Thanks for looking at Research VM Controller. It's part of the **vmctl** family of
born-digital-art conservation tools from ZKM | Center for Art and Media Karlsruhe.

## Repository layout

rvmc depends on a shared library, `vmctl-core`, via a **sibling path dependency**
(`../vmctl-core`). The easiest way to get a working checkout is the `vmctl` superproject,
which pins the family repos as submodules at the right sibling paths:

```bash
git clone --recurse-submodules https://github.com/zkmkarlsruhe/vmctl
cd vmctl/research-vm-controller
```

Working on rvmc alone? Clone `research-vm-controller` and `vmctl-core` next to each other so
`../vmctl-core` resolves.

## Dev setup

```bash
poetry install                       # controller + vmctl-core (editable path dep)
( cd web && npm ci --legacy-peer-deps )   # SPA toolchain
```

For running the app locally, see the **"Run it locally"** section of the [README](README.md)
(`RVMC_AUTH_MODE=local` gives you a no-auth single-user workbench; the only hard runtime
dependency is libvirt/qemu-KVM).

## Before you open a PR

Run the same checks CI runs:

```bash
# python
poetry check --lock                  # keep poetry.lock in sync with pyproject.toml
poetry run ruff check .
poetry run ruff format --check .
poetry run mypy rvmc guest-agent plugins scripts
poetry run pytest

# web (in web/)
npm run lint && npm run format:check && npm run typecheck && npm run build
```

- **Never downgrade a dependency to make an error go away** — fix the root cause on the
  current version. `poetry check --lock` and the `tsc`/`vite build` gates exist to catch
  stale-lock / incompatible-peer situations; solve them forward.
- Keep **secrets out of the tree** — runtime config goes through env vars / gitignored files
  (`deploy/.env.example` is the reference). The tree is gitleaks-scanned.
- The `guest-agent/` code ships **into** legacy guests (Python 2.5 on Win98, 2.7 on Win2000,
  3.4 on XP); it is deliberately excluded from the py3.11+ linter/formatter — don't "modernize"
  it. It's validated by running inside its guest, not by host ruff.

## Commits & PRs

- Branch off `main`; open the PR against `main`. CI must pass.
- Commit messages follow **Conventional Commits** (`feat(...)`, `fix(...)`, `chore(...)`,
  `docs:`), matching the existing history.
- Report security issues privately — see [SECURITY.md](SECURITY.md), not a public issue.

## License

By contributing you agree your contributions are licensed under the [MIT License](LICENSE).
