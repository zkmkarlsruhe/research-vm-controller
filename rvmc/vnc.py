"""noVNC screen wiring.

One websockify process fronts ALL instances: a TokenFile maps a per-VIEW token to
that VM's local VNC port (research/03). The browser loads the vendored noVNC (served
by websockify's --web) and connects with ?token=<token>.

security/47 (C4): the token is a **per-session random secret**, never the instance id.
The iid is short (24-bit hex) and is leaked unauthenticated by GET /instances, so using
it as the screen token let anyone who saw an iid open (view + control) that VM. We now
mint a random token per grant; the TokenFile entry is keyed by that random token, and the
iid→token map lets us rotate (re-grant) or clear it. An old iid can no longer open a
screen. websockify itself is bound to 127.0.0.1 (only reachable via Traefik's /websockify
router, which is auth-gated).
"""

from __future__ import annotations

import secrets
import shutil
import subprocess
from pathlib import Path


class WebsockifyManager:
    def __init__(
        self,
        novnc_dir: str | Path,
        tokens_dir: str | Path,
        port: int = 6080,
        listen: str = "127.0.0.1",
    ) -> None:
        self.novnc_dir = Path(novnc_dir)
        self.tokens_dir = Path(tokens_dir)
        self.tokens_dir.mkdir(parents=True, exist_ok=True)
        self.port = port
        self.listen = listen
        self._proc: subprocess.Popen | None = None
        # iid -> current random token (so a re-grant rotates, clear removes the file)
        self._tokens: dict[str, str] = {}
        # On startup, drop any stale token files from a previous run so an old
        # iid-keyed (or previously-leaked) token can't survive a restart.
        self._purge_token_files()

    def _purge_token_files(self) -> None:
        try:
            for f in self.tokens_dir.iterdir():
                if f.is_file():
                    f.unlink(missing_ok=True)
        except FileNotFoundError:
            pass

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def ensure_running(self) -> None:
        if self.is_running():
            return
        ws = shutil.which("websockify")
        if not ws:
            raise RuntimeError("websockify not found (poetry add websockify)")
        cmd = [ws, "--token-plugin", "TokenFile", "--token-source", str(self.tokens_dir)]
        # noVNC is bundled in the SPA (RFB from npm); only serve --web if a
        # vendored noVNC dir actually exists (optional vnc.html fallback).
        if self.novnc_dir.is_dir():
            cmd += ["--web", str(self.novnc_dir)]
        cmd += [f"{self.listen}:{self.port}"]
        self._proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def set_token(self, iid: str, host: str, port: int | str) -> str:
        """Mint (or refresh) a random screen token for ``iid`` mapping it to the VM's VNC
        ``host:port`` (``unix_socket:<path>`` for a unix socket, websockify's TokenFile
        syntax). Returns the token. A fresh random token is minted each call so a
        re-grant rotates it; the previous token file (if any) is removed."""
        old = self._tokens.get(iid)
        if old:
            (self.tokens_dir / old).unlink(missing_ok=True)
        token = secrets.token_urlsafe(32)
        self._tokens[iid] = token
        (self.tokens_dir / token).write_text(f"{token}: {host}:{port}\n")
        return token

    def token_for(self, iid: str) -> str | None:
        """The current random token for ``iid`` (or None if no screen is granted)."""
        return self._tokens.get(iid)

    def clear_token(self, iid: str) -> None:
        tok = self._tokens.pop(iid, None)
        if tok:
            (self.tokens_dir / tok).unlink(missing_ok=True)

    def viewer_path(self, token: str) -> str:
        """Relative noVNC URL for a screen token. Goes through Traefik's /websockify
        router (auth-gated; websockify itself is loopback-only)."""
        return f"/websockify/?token={token}"

    def stop(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
