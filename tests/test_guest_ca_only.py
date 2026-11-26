"""The guest keeps only the project CA (plan step 5): no guest proxy writes, CA install for
plugin-only projects and Mac OS X."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from vmctl_core.agentwire import Reply
from vmctl_core.instance import VMInstance

import rvmc.controller as controller_mod
from rvmc.controller import ResearchController

# any base64 body passes ssl.PEM_cert_to_DER_cert; the guest side is faked
PEM = b"-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n"


@pytest.fixture
def ctl(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_PLUGINS_DIR", str(tmp_path / "plugins"))
    c = ResearchController()
    c.registry.create_project("p")
    c.registry.add_instance(
        VMInstance(
            id="abc",
            project_id="p",
            base_id="winxp-fresh",
            domain_name="rvmc-p-abc",
            overlay_path=str(tmp_path / "abc.qcow2"),
            xml_path=str(tmp_path / "abc.xml"),
        )
    )
    monkeypatch.setattr(c, "has_cap", lambda inst, cap: True)
    monkeypatch.setattr(controller_mod.time, "sleep", lambda s: None)
    return c


class _Guest:
    """Fake agent: records every call."""

    def __init__(self):
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, iid, tool, _timeout=30.0, **args):
        self.calls.append((tool, args))
        return Reply({"exit": "0", "stdout": "RVMC_OK\r\n"}, "-", None)

    def tools(self) -> list[str]:
        return [t for t, _ in self.calls]

    def commands(self) -> list[str]:
        return [a.get("cmd", "") for t, a in self.calls if t == "run_shell"]


def _os(ctl, monkeypatch, label: str) -> None:
    monkeypatch.setattr(ctl, "_base_os", lambda inst: label)


def test_ca_install_for_plugin_only_project_writes_no_proxy(ctl, monkeypatch):
    _os(ctl, monkeypatch, "windows-xp")
    assert not ctl.wbc.is_enabled("p")
    monkeypatch.setattr(ctl.wbc, "gateway_needed", lambda pid: True)
    monkeypatch.setattr(ctl.wbc, "ca_cert_pem", lambda pid, alg="sha256": PEM)
    monkeypatch.setattr(ctl.wbc, "set_cert_profile", lambda pid, prof: {})
    g = _Guest()
    monkeypatch.setattr(ctl, "guest_call", g)

    r = ctl.wbc_install_guest_ca("abc", by="t")

    assert r["installed"] is True
    assert "reg_write" not in g.tools()
    codes = [a["code"] for t, a in g.calls if t == "run_script"]
    assert any("SecureProtocols" in c for c in codes)
    assert any("addCertFromBase64" in c for c in codes)
    assert not any("network.proxy" in c for c in codes)
    assert not any("winhttp" in c or "proxycfg" in c for c in g.commands())


def _audit(ctl) -> list[str]:
    f = Path(ctl.config.state_dir) / "audit.log"
    return [json.loads(x)["action"] for x in f.read_text().splitlines()] if f.exists() else []


def test_ca_install_windows_installs_both_roots_before_the_audit(ctl, monkeypatch):
    _os(ctl, monkeypatch, "windows-2000")
    monkeypatch.setattr(ctl.wbc, "gateway_needed", lambda pid: True)
    sha1 = PEM.replace(b"AAEC", b"AAED")
    monkeypatch.setattr(
        ctl.wbc, "ca_cert_pem", lambda pid, alg="sha256": sha1 if alg == "sha1" else PEM
    )
    monkeypatch.setattr(ctl.wbc, "set_cert_profile", lambda pid, prof: {})
    g = _Guest()
    monkeypatch.setattr(ctl, "guest_call", g)

    r = ctl.wbc_install_guest_ca("abc", by="t")

    ders = [base64.b64encode(base64.b64decode(p.split(b"\n")[1])).decode() for p in (PEM, sha1)]
    ca_codes = [a["code"] for t, a in g.calls if t == "run_script" and "CertOpenStore" in a["code"]]
    assert [any(d in c for c in ca_codes) for d in ders] == [True, True]
    assert r["root_store_sha1"]["exit"] == "0"
    assert "wbc_ca_install" in _audit(ctl)


def test_ca_install_windows_guest_script_failure_is_not_audited_as_installed(ctl, monkeypatch):
    """win98 (Python 2.5) died on `import json` with exit 1; rvmc audited wbc_ca_install."""
    _os(ctl, monkeypatch, "windows-98")
    monkeypatch.setattr(ctl.wbc, "gateway_needed", lambda pid: True)
    monkeypatch.setattr(ctl.wbc, "ca_cert_pem", lambda pid, alg="sha256": PEM)
    monkeypatch.setattr(ctl.wbc, "set_cert_profile", lambda pid, prof: {})
    g = _Guest()
    dead = {"exit": "1", "stdout": "", "stderr": "ImportError: No module named json\r\n"}
    monkeypatch.setattr(
        ctl,
        "guest_call",
        lambda iid, tool, _timeout=30.0, **a: (
            Reply(dead, "-", None) if tool == "run_script" else g(iid, tool, **a)
        ),
    )

    with pytest.raises(RuntimeError, match="No module named json"):
        ctl.wbc_install_guest_ca("abc")
    assert "wbc_ca_install" not in _audit(ctl)


def test_ca_install_windows_needs_the_ok_marker(ctl, monkeypatch):
    """exit 0 without RVMC_OK (e.g. an old script raising SystemExit) is a failure too."""
    _os(ctl, monkeypatch, "windows-xp")
    monkeypatch.setattr(ctl.wbc, "gateway_needed", lambda pid: True)
    monkeypatch.setattr(ctl.wbc, "ca_cert_pem", lambda pid, alg="sha256": PEM)
    monkeypatch.setattr(ctl.wbc, "set_cert_profile", lambda pid, prof: {})
    monkeypatch.setattr(
        ctl,
        "guest_call",
        lambda iid, tool, _timeout=30.0, **a: Reply(
            {"exit": "0", "stdout": "RVMC_ERR CertOpenStore failed"}, "-", None
        ),
    )

    with pytest.raises(RuntimeError, match="CertOpenStore failed"):
        ctl.wbc_install_guest_ca("abc")


def test_ca_install_without_a_gateway_refuses(ctl, monkeypatch):
    monkeypatch.setattr(ctl.wbc, "gateway_needed", lambda pid: False)
    with pytest.raises(RuntimeError, match="gateway"):
        ctl.wbc_install_guest_ca("abc")


@pytest.mark.parametrize("label", ["macos-10.6", "mac-os-x-tiger"])
def test_ca_install_mac_os_x_uses_the_keychain(ctl, monkeypatch, label):
    _os(ctl, monkeypatch, label)
    monkeypatch.setattr(ctl.wbc, "gateway_needed", lambda pid: True)
    monkeypatch.setattr(ctl.wbc, "ca_cert_pem", lambda pid, alg="sha256": PEM)
    monkeypatch.setattr(ctl.wbc, "set_cert_profile", lambda pid, prof: {})
    g = _Guest()
    monkeypatch.setattr(ctl, "guest_call", g)

    ctl.wbc_install_guest_ca("abc")

    assert (
        "write_file",
        {"path": "/tmp/rvmc_ca.pem", "payload": PEM, "truncate": True},
    ) in g.calls
    cmds = g.commands()
    # 10.5+ trusts via `security add-trusted-cert`; 10.4 has no such verb (vmctl-core: certtool)
    assert any("security add-trusted-cert" in c or "certtool i" in c for c in cmds)
    assert not any("update-ca-certificates" in c or "gsettings" in c for c in cmds)
    assert "run_script" not in g.tools()  # no Firefox step on OS X


def test_ca_install_mac_os_x_refused_keychain_raises(ctl, monkeypatch):
    """10.6 agent without root: the keychain write fails; that must not audit as installed."""
    _os(ctl, monkeypatch, "macos-10.6")
    monkeypatch.setattr(ctl.wbc, "gateway_needed", lambda pid: True)
    monkeypatch.setattr(ctl.wbc, "ca_cert_pem", lambda pid, alg="sha256": PEM)
    monkeypatch.setattr(ctl.wbc, "set_cert_profile", lambda pid, prof: {})
    g = _Guest()
    monkeypatch.setattr(
        ctl,
        "guest_call",
        lambda iid, tool, _timeout=30.0, **a: (
            Reply({"exit": "1", "stderr": "Could not write to the file"}, "-", None)
            if tool == "run_shell"
            else g(iid, tool, **a)
        ),
    )

    with pytest.raises(RuntimeError, match="keychain trust failed"):
        ctl.wbc_install_guest_ca("abc")


def test_ca_install_linux_writes_both_roots(ctl, monkeypatch):
    _os(ctl, monkeypatch, "debian-12")
    monkeypatch.setattr(ctl.wbc, "gateway_needed", lambda pid: True)
    sha1 = PEM.replace(b"AAEC", b"AAED")
    monkeypatch.setattr(
        ctl.wbc, "ca_cert_pem", lambda pid, alg="sha256": sha1 if alg == "sha1" else PEM
    )
    monkeypatch.setattr(ctl.wbc, "set_cert_profile", lambda pid, prof: {})
    g = _Guest()
    monkeypatch.setattr(ctl, "guest_call", g)

    ctl.wbc_install_guest_ca("abc")

    written = {a["path"]: a["payload"] for t, a in g.calls if t == "write_file"}
    d = "/usr/local/share/ca-certificates/"
    assert written[d + "wbc-mitm-ca.crt"] == PEM
    assert written[d + "wbc-mitm-ca-sha1.crt"] == sha1
    tools = [t for t, _ in g.calls]
    assert tools.index("run_shell") > max(i for i, t in enumerate(tools) if t == "write_file")


# --- the guest scripts, run here against a fake profile tree --------------------------------


def _run(code: str, tmp_path: Path) -> dict:
    env = {
        **os.environ,
        "ProgramFiles": str(tmp_path / "pf"),
        "APPDATA": str(tmp_path / "ad"),
        "HOME": str(tmp_path / "home"),
    }
    env.pop("ProgramFiles(x86)", None)
    r = subprocess.run(
        [sys.executable, "-"], input=code, env=env, capture_output=True, text=True, check=True
    )
    return json.loads(r.stdout)


def _profile(tmp_path: Path, name: str) -> Path:
    p = tmp_path / "ad" / "Mozilla" / "Firefox" / "Profiles" / name
    p.mkdir(parents=True)
    return p


def test_firefox_harden_rewrites_user_js_without_proxy(tmp_path):
    ff = tmp_path / "pf" / "Mozilla Firefox"
    ff.mkdir(parents=True)
    (ff / "firefox.exe").write_bytes(b"")
    prof = _profile(tmp_path, "a.default")
    (prof / "user.js").write_text(
        'user_pref("x.keep", 1);\n\n// rvmc wbc hardening (CA trust + HSTS off + proxy + TLS)\n'
        'user_pref("security.enterprise_roots.enabled", true);\n'
    )
    code = controller_mod._WIN_FF_HARDEN_PY.replace("__CA_B64__", "QUJD").replace(
        "__FLAGS_PY__", repr({"hsts": True, "tls": True})
    )

    _run(code, tmp_path)
    first = (prof / "user.js").read_text()
    _run(code, tmp_path)

    assert (prof / "user.js").read_text() == first  # idempotent: rewritten, not appended
    assert first.startswith('user_pref("x.keep", 1);\n// rvmc wbc hardening')
    assert first.count("security.enterprise_roots.enabled") == 1
    cfg = (ff / "mozilla.cfg").read_text()
    assert "network.proxy" not in cfg + first
    assert 'addCertFromBase64("QUJD"' in cfg
