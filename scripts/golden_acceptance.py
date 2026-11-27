#!/usr/bin/env python3
"""Acceptance test for golden images: boot a throwaway clone of each base and measure it.

Run ON THE BOX (needs the local rvmc API, pactl/parec, ffmpeg, guestfish/hivexregedit).
Deterministic, no model in the loop. Every check is a measurement with a threshold:

  agent       VA1 conformance suite (bases with ``agent: true``)
  resolution  the framebuffer size equals the baseline
  desktop     the screen after boot differs from the baseline desktop by < DESKTOP_DIFF
              (catches balloons, dialogs, a wrong wallpaper/resolution)
  pointer     an absolute move lands where the guest reports the cursor (+-2 px; Windows)
  sound       a sound played in the guest reaches rvmc-<iid>.monitor above -40 dB
              (bases with ``sound:`` in the catalog)
  proxy       no WinINET proxy baked into the golden's user hive: ProxyEnable and the
              Connections blobs (DefaultConnectionSettings etc.) (Windows; offline read)
  awake       after --idle seconds the screen still matches the post-boot screen
              (screensaver / display sleep)

A check that does not apply to a base reports ``skip`` with the reason. Results land in
~/vmctl/state/acceptance/reports/<stamp>/ (report.md, report.json, screenshots).

    # first run for a base, after a human looked at the screenshot: store the baseline
    python3 scripts/golden_acceptance.py --base winxp-fresh --accept
    # every bake after that
    python3 scripts/golden_acceptance.py --base winxp-fresh --base win10 --idle 1500
    python3 scripts/golden_acceptance.py --all
    # after looking at a report's screenshots: adopt them as baselines
    python3 scripts/golden_acceptance.py --all --promote ~/vmctl/state/acceptance/reports/<stamp>

Exit code 0 only when no check failed. Clones are destroyed even on failure.
"""

from __future__ import annotations

import argparse
import array
import concurrent.futures as cf
import json
import math
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

API = os.environ.get("RVMC_API", "http://127.0.0.1:8000/api/v1")
STATE = Path(os.environ.get("RVMC_STATE_DIR", "~/vmctl/state")).expanduser()
CATALOG = Path(os.environ.get("RVMC_CATALOG_PATH", "bases/catalog.yaml")).expanduser()
OUT = STATE / "acceptance"

DESKTOP_DIFF = 0.01  # share of pixels that may differ from the baseline (clock, cursor)
AWAKE_DIFF = 0.01
SOUND_DB = -40.0
POINTER_TOL = 2
SETTLE_S = 90  # after the agent answers: logon scripts, balloons and autostarts appear

# How to make a sound / read the cursor, per guest OS (catalog ``os``). None = not possible.
WIN_PS_SOUND = (
    'powershell -NoProfile -Command "(New-Object Media.SoundPlayer '
    'C:\\Windows\\Media\\tada.wav).PlaySync()"'
)
WIN_PS_CURSOR = (
    'powershell -NoProfile -Command "Add-Type -AssemblyName System.Windows.Forms; '
    '$p=[System.Windows.Forms.Cursor]::Position; Write-Output (\\"$($p.X),$($p.Y)\\")"'
)
XP_PY = "C:\\Python34\\python.exe"
PROFILES: dict[str, dict[str, str | None]] = {
    "windows-xp": {
        "sound": f'{XP_PY} -c "import winsound;'
        "winsound.PlaySound('C:/WINDOWS/Media/tada.wav',winsound.SND_FILENAME)\"",
        "cursor": f'{XP_PY} -c "import ctypes;p=(ctypes.c_long*2)();'
        "ctypes.windll.user32.GetCursorPos(p);print('%d,%d'%(p[0],p[1]))\"",
    },
    **{
        os_: {"sound": WIN_PS_SOUND, "cursor": WIN_PS_CURSOR}
        for os_ in ("windows-7", "windows-8.1", "windows-10", "windows-11")
    },
    # 2000 / 98: the agent's own Python (2.7 / 2.5). No % in the command: 98 runs it through
    # command.com, which eats %-sequences.
    **{
        os_: {
            "sound": f'{py} -c "import winsound;'
            f"winsound.PlaySound('{wav}',winsound.SND_FILENAME)\"",
            "cursor": f'{py} -c "import ctypes;p=(ctypes.c_long*2)();'
            "ctypes.windll.user32.GetCursorPos(p);print(str(p[0])+','+str(p[1]))\"",
        }
        for os_, py, wav in (
            ("windows-2000", "C:\\Python27\\python.exe", "C:/WINNT/Media/tada.wav"),
            ("windows-98", "C:\\Python25\\python.exe", "C:/WINDOWS/MEDIA/TADA.WAV"),
        )
    },
    "mac-os-x-tiger": {"sound": "say acceptance test one two three", "cursor": None},
    "macos-10.6": {"sound": "say acceptance test one two three", "cursor": None},
    "mac-os-9": {
        "sound": "import MacOS, time\nfor i in range(4):\n    MacOS.SysBeep()\n    time.sleep(0.5)\n",
        "cursor": None,
    },
}
# Where the autologon user's hive lives in a Windows golden (first that exists wins).
HIVES = ("Documents and Settings/Administrator", "Users/Administrator", "Users/admin")


# --- pure helpers (tested in tests/test_golden_acceptance.py) ----------------------------


def diff_fraction(a: bytes, b: bytes, threshold: int = 24) -> float:
    """Share of pixels whose grey value differs by more than ``threshold`` (1.0 = all)."""
    if len(a) != len(b) or not a:
        return 1.0
    return sum(1 for x, y in zip(a, b, strict=True) if abs(x - y) > threshold) / len(a)


def peak_db(pcm: bytes) -> float:
    """Peak level of s16le PCM in dBFS (-inf for silence)."""
    s = array.array("h", pcm[: len(pcm) // 2 * 2])
    peak = max((abs(x) for x in s), default=0)
    return 20 * math.log10(peak / 32768) if peak else float("-inf")


def parse_xy(text: str) -> tuple[int, int] | None:
    m = re.search(r"(-?\d+)\s*,\s*(-?\d+)", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def proxy_enabled(reg_export: str) -> bool:
    """True if a hivexregedit export of Internet Settings turns a proxy on."""
    return bool(re.search(r'"ProxyEnable"=dword:0*1\b', reg_export))


def connection_proxies(reg_export: str) -> list[str]:
    """Proxies set in the binary blobs under ``Internet Settings\\Connections``
    (DefaultConnectionSettings, SavedLegacySettings, dial-up entries) of a hivexregedit export.
    Blob: version, counter, flags (0x02 proxy, 0x04 PAC URL), then length-prefixed proxy, bypass
    and PAC URL strings. WinINET reads these, not ``ProxyEnable``: win2000-golden-20261015 had
    ``ProxyEnable=0`` and ``10.177.5.1:28989`` with flags 0x0b here."""
    found = []
    in_conn = False
    for line in reg_export.replace("\\\n", "").splitlines():
        line = line.strip()
        if line.startswith("["):
            in_conn = line.rstrip("]").lower().endswith("\\internet settings\\connections")
            continue
        m = re.match(r'"([^"]+)"=hex(?:\(3\))?:([0-9a-fA-F, ]*)$', line)
        if not (in_conn and m):
            continue
        b = bytes.fromhex(m.group(2).replace(",", "").replace(" ", ""))
        strs, off = [], 12
        for _ in range(3):  # proxy, bypass, PAC URL
            n = struct.unpack_from("<I", b, off)[0] if off + 4 <= len(b) else 0
            strs.append(b[off + 4 : off + 4 + n].decode("latin-1"))
            off += 4 + n
        flags = struct.unpack_from("<I", b, 8)[0] if len(b) >= 12 else 0
        if flags & 0x06 or strs[0] or strs[2]:
            found.append(f"{m.group(1)} flags 0x{flags:02x} proxy {strs[0]!r} pac {strs[2]!r}")
    return found


def verdict(checks: dict[str, dict]) -> str:
    states = {c["state"] for c in checks.values()}
    return "fail" if "fail" in states else "pass"


# --- box plumbing ------------------------------------------------------------------------


def _secret() -> str:
    env = subprocess.run(
        ["systemctl", "--user", "show", "rvmc.service", "-p", "Environment"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    for tok in env.replace("Environment=", "").split():
        if tok.startswith("RVMC_PROXY_SECRET="):
            return tok.split("=", 1)[1]
    raise SystemExit("RVMC_PROXY_SECRET not found in rvmc.service")


class Api:
    def __init__(self) -> None:
        self.h = {
            "X-authentik-username": os.environ.get("RVMC_ACCEPT_USER", "marc"),
            "X-authentik-groups": "rvmc-owner|rvmc-users",
            "X-RVMC-Proxy": _secret(),
            "Content-Type": "application/json",
        }

    def call(self, method: str, path: str, body: dict | None = None, timeout: float = 120):
        req = urllib.request.Request(
            API + path,
            method=method,
            headers=self.h,
            data=None if body is None else json.dumps(body).encode(),
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read()
        ctype = r.headers.get("Content-Type", "")
        return json.loads(data) if "json" in ctype else data

    def run(self, iid: str, command: str, timeout: int = 60, *, lang: str = "") -> str:
        route = "script" if lang else "run"
        body = (
            {"lang": lang, "code": command, "timeout": timeout}
            if lang
            else {"command": command, "timeout": timeout}
        )
        res = self.call("POST", f"/instances/{iid}/guest/{route}", body, timeout=timeout + 30)
        if str(res.get("exit")) != "0":
            raise RuntimeError(f"guest {route} failed: {res}")
        return str(res.get("stdout", "")).replace("\r", "")


def gray(png: bytes, size: tuple[int, int] | None = None) -> tuple[bytes, tuple[int, int]]:
    """PNG -> 8-bit grey raw (via ffmpeg) and its size."""
    with tempfile.NamedTemporaryFile(suffix=".png") as f:
        f.write(png)
        f.flush()
        probe = subprocess.run(
            [
                "ffprobe",
                "-v",
                "error",
                "-select_streams",
                "v:0",
                "-show_entries",
                "stream=width,height",
                "-of",
                "csv=p=0",
                f.name,
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        w, h = (int(x) for x in probe.split(","))
        raw = subprocess.run(
            ["ffmpeg", "-v", "error", "-i", f.name, "-f", "rawvideo", "-pix_fmt", "gray", "-"],
            capture_output=True,
            check=True,
        ).stdout
    return raw, (w, h)


def load_catalog() -> list[dict]:
    try:
        import yaml  # present on the box (PyYAML); the rvmc venv has it too
    except ImportError:  # pragma: no cover
        raise SystemExit("PyYAML missing") from None
    if not CATALOG.is_file():
        raise SystemExit(
            f"catalog not found: {CATALOG} — set RVMC_CATALOG_PATH (see bases/catalog.example.yaml)"
        )
    return [
        base
        for base in yaml.safe_load(CATALOG.read_text())["bases"]
        if base.get("kind", "golden") != "work"
    ]


# --- the checks --------------------------------------------------------------------------


def ok(detail: str = "") -> dict:
    return {"state": "pass", "detail": detail}


def bad(detail: str) -> dict:
    return {"state": "fail", "detail": detail}


def skip(detail: str) -> dict:
    return {"state": "skip", "detail": detail}


def wait_agent(api: Api, iid: str, limit: float = 600) -> float | None:
    t0 = time.monotonic()
    while time.monotonic() - t0 < limit:
        try:
            st = api.call("GET", f"/instances/{iid}/guest", timeout=40)
            if isinstance(st, dict) and st.get("reachable"):
                return time.monotonic() - t0
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        time.sleep(5)
    return None


def check_agent(api: Api, base: dict, iid: str) -> dict:
    elapsed = wait_agent(api, iid)
    if elapsed is None:
        return bad("no answer in 600 s")
    checks = api.call("POST", f"/instances/{iid}/guest/conformance", {}, timeout=600)
    failed = [c for c in checks if c["status"] == "FAIL"]
    result = (bad if failed else ok)(
        f"VA1 conformance after {elapsed:.0f} s: "
        + "; ".join(f"{c['name']}: {c['status']} {c['detail']}" for c in checks)
    )
    result["checks"] = checks
    return result


def check_proxy(base: dict) -> dict:
    if not str(base.get("os", "")).startswith("windows"):
        return skip("not Windows")
    path = CATALOG.parent / base["path"]
    env = {**os.environ, "LIBGUESTFS_BACKEND": "direct", "LC_ALL": "C.UTF-8"}
    with tempfile.TemporaryDirectory() as td:
        for home in HIVES:
            hive = Path(td) / "NTUSER.DAT"
            r = subprocess.run(
                [
                    "guestfish",
                    "--ro",
                    "-a",
                    str(path),
                    "-i",
                    "download",
                    f"/{home}/NTUSER.DAT",
                    str(hive),
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            if r.returncode == 0:
                exp = subprocess.run(
                    [
                        "hivexregedit",
                        "--export",
                        str(hive),
                        "\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                ).stdout
                if proxy_enabled(exp):
                    return bad(f"ProxyEnable=1 in {home}\\NTUSER.DAT")
                conns = connection_proxies(exp)
                if conns:
                    return bad(f"Connections proxy in {home}\\NTUSER.DAT: {'; '.join(conns)}")
                return ok(f"no proxy in {home}\\NTUSER.DAT")
    return skip("no user hive found (win98 has none)")


def check_sound(api: Api, base: dict, iid: str) -> dict:
    if not (base.get("hw") or {}).get("sound"):
        return skip("no sound card in the catalog")
    cmd = (PROFILES.get(str(base.get("os"))) or {}).get("sound")
    if not cmd:
        return skip(f"no way to play a sound on {base.get('os')}")
    # record into a file: a pipe nobody reads during the play fills at 64 KB (0.3 s) and stalls
    with tempfile.NamedTemporaryFile(suffix=".raw") as f:
        rec = subprocess.Popen(
            [
                "parec",
                "-d",
                f"rvmc-{iid}.monitor",
                "--format=s16le",
                "--rate=48000",
                "--channels=2",
            ],
            stdout=f,
        )
        try:
            time.sleep(1)
            api.run(
                iid, cmd, timeout=90, lang="python" if base.get("os") == "mac-os-9" else ""
            )  # the first PowerShell after boot takes ~10 s
            time.sleep(2)
        finally:
            rec.terminate()
            rec.wait(timeout=10)
        pcm = Path(f.name).read_bytes()
    db = peak_db(pcm)
    return (ok if db > SOUND_DB else bad)(f"peak {db:.1f} dB over {len(pcm) / 192000:.1f} s")


def check_pointer(api: Api, base: dict, iid: str, size: tuple[int, int]) -> dict:
    cmd = (PROFILES.get(str(base.get("os"))) or {}).get("cursor")
    if not cmd:
        return skip(f"the guest cannot report its cursor on {base.get('os')}")
    misses = []
    for fx, fy in ((0.25, 0.3), (0.75, 0.6), (0.5, 0.85)):
        x, y = int(size[0] * fx), int(size[1] * fy)
        api.call("POST", f"/instances/{iid}/pointer", {"x": x, "y": y})
        time.sleep(1)
        got = parse_xy(api.run(iid, cmd))
        if got is None or abs(got[0] - x) > POINTER_TOL or abs(got[1] - y) > POINTER_TOL:
            misses.append(f"({x},{y})->{got}")
    return bad("misses " + " ".join(misses)) if misses else ok(f"3/3 within +-{POINTER_TOL} px")


def accept_one(api: Api, base: dict, project: str, idle: int, accept: bool, out: Path) -> dict:
    bid = base["id"]
    res: dict = {"base": bid, "path": base.get("path"), "checks": {}}
    checks = res["checks"]
    checks["proxy"] = check_proxy(base)
    bl_dir = OUT / "baselines" / bid
    iid = None
    try:
        inst = api.call("POST", f"/projects/{project}/instances", {"base_id": bid}, timeout=300)
        iid = inst["id"]
        res["instance"] = iid
        if base.get("agent"):
            checks["agent"] = check_agent(api, base, iid)
        else:
            checks["agent"] = skip("base has no agent")
        time.sleep(SETTLE_S)
        shot = api.call("GET", f"/instances/{iid}/screenshot")
        (out / f"{bid}-boot.png").write_bytes(shot)
        g, size = gray(shot)
        res["size"] = list(size)
        if accept:
            bl_dir.mkdir(parents=True, exist_ok=True)
            (bl_dir / "desktop.png").write_bytes(shot)
            (bl_dir / "baseline.json").write_text(json.dumps({"size": list(size)}))
            checks["resolution"] = ok(f"{size[0]}x{size[1]} stored as baseline")
            checks["desktop"] = ok("stored as baseline")
        elif (bl_dir / "baseline.json").exists():
            want = tuple(json.loads((bl_dir / "baseline.json").read_text())["size"])
            checks["resolution"] = (ok if tuple(size) == want else bad)(
                f"{size[0]}x{size[1]} (baseline {want[0]}x{want[1]})"
            )
            if tuple(size) == want:
                d = diff_fraction(g, gray((bl_dir / "desktop.png").read_bytes())[0])
                checks["desktop"] = (ok if d < DESKTOP_DIFF else bad)(f"{d:.2%} of pixels differ")
            else:
                checks["desktop"] = bad("resolution differs from the baseline")
        else:
            checks["resolution"] = skip(f"{size[0]}x{size[1]}; no baseline (run with --accept)")
            checks["desktop"] = skip("no baseline (run with --accept)")
        if checks["agent"]["state"] == "pass":
            checks["pointer"] = check_pointer(api, base, iid, size)
            checks["sound"] = check_sound(api, base, iid)
        else:
            checks["pointer"] = skip("needs the agent")
            checks["sound"] = skip("needs the agent")
        if idle:
            time.sleep(idle)
            later = api.call("GET", f"/instances/{iid}/screenshot")
            (out / f"{bid}-idle.png").write_bytes(later)
            g2, size2 = gray(later)
            d = diff_fraction(g, g2) if size2 == size else 1.0
            checks["awake"] = (ok if d < AWAKE_DIFF else bad)(
                f"after {idle} s idle {d:.2%} of pixels changed"
            )
        else:
            checks["awake"] = skip("--idle 0")
    except Exception as e:  # one broken base must not stop the others
        checks["run"] = bad(f"{type(e).__name__}: {e}")
    finally:
        if iid:
            try:
                api.call("DELETE", f"/instances/{iid}")
            except Exception as e:
                res["cleanup"] = f"destroy failed: {e}"
    res["verdict"] = verdict(checks)
    return res


def report_md(results: list[dict]) -> str:
    names = ["agent", "resolution", "desktop", "pointer", "sound", "proxy", "awake"]
    lines = [
        "# Golden acceptance",
        "",
        "| base | verdict | " + " | ".join(names) + " |",
        "|---|---|" + "---|" * len(names),
    ]
    for r in results:
        c = r["checks"]
        lines.append(
            f"| {r['base']} | {r['verdict']} | "
            + " | ".join(c.get(n, {}).get("state", "-") for n in names)
            + " |"
        )
    lines.append("")
    for r in results:
        lines.append(f"## {r['base']} ({r.get('path')}): {r['verdict']}")
        for n, c in r["checks"].items():
            lines.append(f"- {n}: {c['state']} {c['detail']}")
        if r.get("cleanup"):
            lines.append(f"- cleanup: {r['cleanup']}")
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", action="append", default=[], help="base id (repeatable)")
    ap.add_argument("--all", action="store_true", help="every golden base in the catalog")
    ap.add_argument("--project", default="test", help="project for the throwaway clones")
    ap.add_argument("--idle", type=int, default=0, help="seconds idle before the awake check")
    ap.add_argument("--accept", action="store_true", help="store screenshot + size as baseline")
    ap.add_argument("--parallel", type=int, default=3)
    ap.add_argument(
        "--promote",
        metavar="REPORT_DIR",
        help="adopt the boot screenshots of a reviewed report as baselines (with --base/--all)",
    )
    a = ap.parse_args(argv)
    if a.promote:
        rep = {r["base"]: r for r in json.loads((Path(a.promote) / "report.json").read_text())}
        for bid in [b["id"] for b in load_catalog() if a.all or b["id"] in a.base]:
            shot = Path(a.promote) / f"{bid}-boot.png"
            if bid not in rep or not shot.exists():
                print(f"{bid}: no boot screenshot in {a.promote}")
                continue
            d = OUT / "baselines" / bid
            d.mkdir(parents=True, exist_ok=True)
            (d / "desktop.png").write_bytes(shot.read_bytes())
            (d / "baseline.json").write_text(json.dumps({"size": rep[bid]["size"]}))
            print(f"{bid}: baseline {rep[bid]['size'][0]}x{rep[bid]['size'][1]} from {shot}")
        return 0
    bases = load_catalog()
    chosen = bases if a.all else [b for b in bases if b["id"] in a.base]
    missing = set(a.base) - {b["id"] for b in chosen}
    if missing or not chosen:
        ap.error(f"unknown or no base: {sorted(missing) or 'give --base or --all'}")
    out = OUT / "reports" / time.strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    api = Api()
    with cf.ThreadPoolExecutor(max_workers=a.parallel) as ex:
        results = list(
            ex.map(lambda b: accept_one(api, b, a.project, a.idle, a.accept, out), chosen)
        )
    (out / "report.json").write_text(json.dumps(results, indent=1))
    md = report_md(results)
    (out / "report.md").write_text(md)
    print(md)
    print(f"report: {out}")
    return 1 if any(r["verdict"] == "fail" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
