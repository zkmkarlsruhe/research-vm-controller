"""/etc/hosts convenience helper for the vmctl stack.

The stack routes by host: Traefik (file-provider, deploy/traefik/dynamic/routes.yml)
matches `auth.<domain>`, `chat.<domain>`, `llm.<domain>`, `app.<domain>`. In a real
deployment those names resolve via the deployer's DNS — that's the deployer's job. This
module is only the *convenience* helper: it renders the name->IP lines the stack needs
so an operator (or AI) can paste them into /etc/hosts when there is no DNS (dev /
`vmctl.local`), and can optionally write the managed block in place.

Cross-platform note: on Windows the hosts file lives at
``C:\\Windows\\System32\\drivers\\etc\\hosts`` (admin rights needed to write). We target
Linux (`/etc/hosts`, root needed) but `apply_hosts_block` accepts any path.
"""

from __future__ import annotations

import socket
from collections.abc import Iterable

# Subdomain prefixes the Traefik file-provider routes on (keep in sync with
# deploy/traefik/dynamic/routes.yml).
STACK_SUBDOMAINS = ("auth", "chat", "llm", "app")

BEGIN_MARK = "# >>> vmctl <<<"
END_MARK = "# >>> vmctl end <<<"


def stack_names(domain: str, projects: Iterable[str] | None = None) -> list[str]:
    """The fully-qualified hostnames the stack answers on, for `domain`.

    Only the four single-label names (`auth./chat./llm./app.<domain>`) — all covered
    by a `*.<domain>` wildcard (DNS + cert). Per-project workspaces are routed by
    PATH (`app.<domain>/project_<pid>/code/`), NOT by sub-subdomains: a
    `code.<pid>.<domain>` would be a two-label name the wildcard can't cover and, per
    ZKM policy, must never be published (it leaks the host map to CT logs). `projects`
    is accepted for call-compat but intentionally adds no names.
    """
    return [f"{sub}.{domain}" for sub in STACK_SUBDOMAINS]


def hosts_block(domain: str, host_ip: str, projects: Iterable[str] | None = None) -> str:
    """Render the managed /etc/hosts block (bounded by BEGIN/END markers) mapping
    `host_ip` to every stack hostname for `domain` (+ optional per-project names).

    Returns text with a trailing newline, ready to paste or to feed apply_hosts_block.
    """
    names = stack_names(domain, projects)
    lines = [
        BEGIN_MARK,
        f"# vmctl stack name resolution for {domain} (managed; edits in this block are overwritten)",
    ]
    for name in names:
        lines.append(f"{host_ip}\t{name}")
    lines.append(END_MARK)
    return "\n".join(lines) + "\n"


def current_host_ip() -> str:
    """Best-effort primary IPv4 of this host.

    Opens a UDP socket toward a public address (no packets are sent) to learn which
    local interface the OS would route out of, which is the address other machines
    should point the stack names at. Falls back to 127.0.0.1.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except OSError:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip


def _split_block(text: str) -> tuple[str, str]:
    """Return (before, after) the managed block, dropping the block itself.

    If there is no managed block, returns (text, "") — i.e. append at the end.
    Tolerant of a missing END marker (treats EOF as the end).
    """
    lines = text.splitlines(keepends=True)
    start = end = None
    for i, line in enumerate(lines):
        stripped = line.strip()
        if start is None and stripped == BEGIN_MARK:
            start = i
        elif start is not None and stripped == END_MARK:
            end = i
            break
    if start is None:
        return text, ""
    if end is None:
        end = len(lines) - 1
    return "".join(lines[:start]), "".join(lines[end + 1 :])


def apply_hosts_block(text: str, path: str = "/etc/hosts") -> dict:
    """Idempotently install the managed vmctl block `text` into the hosts file at
    `path` (read it, strip any existing managed block, append the new one, write back).

    `text` is the block to install (as produced by `hosts_block`). Any pre-existing
    `# >>> vmctl <<<` ... `# >>> vmctl end <<<` block is removed first, so repeated
    applies are stable.

    Returns {"ok": True, "path": path, "changed": bool}. Writing the system hosts file
    needs root (Linux) / admin (Windows); on a privilege error we DON'T raise — we
    return {"ok": False, "path": path, "error": "...needs root / paste manually..."}
    so callers can surface a clear message and fall back to the paste flow.
    """
    block = text if text.endswith("\n") else text + "\n"

    try:
        with open(path, encoding="utf-8") as f:
            existing = f.read()
    except FileNotFoundError:
        existing = ""
    except PermissionError:
        return {
            "ok": False,
            "path": path,
            "error": (
                f"cannot read {path}: needs root. Paste the block manually (GET /api/v1/hosts)."
            ),
        }

    before, after = _split_block(existing)
    # Reassemble file without the old block, then append the fresh one.
    body = before
    if body and not body.endswith("\n"):
        body += "\n"
    after = after.lstrip("\n")
    body += after
    if body and not body.endswith("\n"):
        body += "\n"
    new_text = body + block

    if existing == new_text:
        return {"ok": True, "path": path, "changed": False}

    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(new_text)
    except PermissionError:
        return {
            "ok": False,
            "path": path,
            "error": (
                f"cannot write {path}: needs root. Run the controller as root, "
                f"or paste the block manually (GET /api/v1/hosts)."
            ),
        }
    except OSError as e:
        return {"ok": False, "path": path, "error": f"cannot write {path}: {e}"}
    return {"ok": True, "path": path, "changed": True}
