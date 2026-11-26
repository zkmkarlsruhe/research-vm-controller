"""set_audio_capture per backend family: x86 libvirt (<sound> + pipewire <audio>), ppc/mac99
(onboard screamer: pulseaudio <audio>, no '-audiodev' left in qemu:commandline), q800
(onboard ASC: the instance definition's audio_sink). Host pactl calls are stubbed."""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest
from vmctl_core.backends import Q800Backend
from vmctl_core.instance import VMInstance

from rvmc.controller import ResearchController

CATALOG = """bases:
- id: winxp
  path: winxp.qcow2
  os: windows-xp
  hw: {arch: x86_64, machine: pc}
- id: win7
  path: win7.qcow2
  os: windows-7
  hw: {arch: x86_64, machine: pc, sound: ich6}
- id: mac9
  path: mac9.qcow2
  os: mac-os-9.2.2
  hw: {arch: ppc, machine: mac99, memory_mb: 512}
- id: q800-system753
  path: q800-753-agent-golden.qcow2
  os: system-7.5.3
  agent: true
  hw: {arch: m68k, machine: q800, backend: q800, nvram: q800-753-pram.qcow2,
       rom_checksum: F1ACAD13, memory_mb: 128, vcpus: 1, mac_screen: 640x480x8}
"""

X86_XML = """<domain type='kvm'><name>rvmc-p-x86001</name><devices>
<graphics type='vnc'/><audio id='1' type='none'/></devices></domain>"""
PPC_XML = """<domain type='qemu' xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>
<name>rvmc-p-ppc001</name><devices><audio id='1' type='none'/></devices>
<qemu:commandline><qemu:arg value='-boot'/><qemu:arg value='c'/>
<qemu:arg value='-audiodev'/><qemu:arg value='none,id=audio1'/>
<qemu:arg value='-usb'/></qemu:commandline></domain>"""
QNS = "{http://libvirt.org/schemas/domain/qemu/1.0}"


class FakeLibvirt:
    def __init__(self, xml):
        self.xml = xml
        self.name = ET.fromstring(xml).findtext("name")

    def dumpxml(self):
        return self.xml


@pytest.fixture
def ctl(monkeypatch, tmp_path):
    bases = tmp_path / "bases"
    bases.mkdir()
    (bases / "catalog.yaml").write_text(CATALOG)
    (bases / "q800-753-agent-golden.qcow2").write_bytes(b"g")
    (bases / "q800-753-pram.qcow2").write_bytes(b"p")
    fake_img = tmp_path / "qemu-img"
    fake_img.write_text('#!/bin/sh\nfor a; do last=$a; done\n: > "$last"\n')
    fake_img.chmod(0o755)
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_CATALOG_PATH", str(bases / "catalog.yaml"))
    monkeypatch.setenv("VMCTL_QEMU_IMG_BIN", str(fake_img))
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/4242")
    monkeypatch.setattr(Q800Backend, "start", lambda self, **kw: None)
    monkeypatch.setattr(Q800Backend, "is_running", lambda self: False)
    monkeypatch.setattr(Q800Backend, "vnc_endpoint", lambda self: None)
    monkeypatch.setattr(Q800Backend, "audio_drivers", lambda self: ["none", "pipewire"])
    c = ResearchController()
    c.registry.create_project("p")
    sinks: set[str] = set()
    monkeypatch.setattr(c, "audio_ensure_sink", lambda iid: sinks.add(iid) or {"ok": True})
    monkeypatch.setattr(c, "audio_remove_sink", lambda iid: sinks.discard(iid) or {"ok": True})
    monkeypatch.setattr(c, "audio_status", lambda iid: {})
    libvirt: dict[str, FakeLibvirt] = {}
    real_backend = c.backend
    monkeypatch.setattr(c, "backend", lambda name: libvirt.get(name) or real_backend(name))
    monkeypatch.setattr(c, "_hw_persistent_xml", lambda be: be.xml)

    def set_xml(iid, xml, by="?"):
        libvirt[c.registry.get_instance(iid).domain_name].xml = xml

    monkeypatch.setattr(c, "set_xml", set_xml)

    def add(iid, base, xml):
        be = FakeLibvirt(xml)
        libvirt[be.name] = be
        c.registry.add_instance(
            VMInstance(
                id=iid,
                project_id="p",
                base_id=base,
                domain_name=be.name,
                overlay_path="/x.qcow2",
                xml_path="/x.xml",
            )
        )
        return be

    c._add, c._sinks = add, sinks
    return c


def test_x86_gets_ac97_and_a_pulseaudio_audiodev_into_its_sink(ctl):
    be = ctl._add("x86001", "winxp", X86_XML)
    out = ctl.set_audio_capture("x86001")
    assert out["family"] == "x86" and out["sound_model"] == "ac97"
    dev = ET.fromstring(be.xml).find("devices")
    assert dev.find("sound").get("model") == "ac97"
    (audio,) = dev.findall("audio")
    assert audio.get("type") == "pulseaudio"
    assert audio.get("serverName") == "unix:/run/user/4242/pulse/native"
    assert audio.find("output").get("name") == "rvmc-x86001"
    assert ctl._sinks == {"x86001"} and ctl._audio_capture_on(
        ctl.registry.get_instance("x86001"), be
    )
    with pytest.raises(ValueError, match="sound_model"):
        ctl.set_audio_capture("x86001", sound_model="none")
    ctl.set_audio_capture("x86001", enable=False)
    (audio,) = ET.fromstring(be.xml).find("devices").findall("audio")
    assert audio.get("type") == "none" and ctl._sinks == set()


def test_ppc_uses_onboard_screamer_and_one_pulseaudio_audiodev(ctl):
    be = ctl._add("ppc001", "mac9", PPC_XML)
    out = ctl.set_audio_capture("ppc001", sound_model="ich6")  # ignored: onboard sound
    assert out["family"] == "ppc" and out["sound_model"] is None
    root = ET.fromstring(be.xml)
    assert root.find("devices/sound") is None
    (audio,) = root.find("devices").findall("audio")
    assert audio.get("type") == "pulseaudio"
    assert audio.get("serverName") == "unix:/run/user/4242/pulse/native"
    assert audio.find("output").get("name") == "rvmc-ppc001"
    args = [a.get("value") for a in root.iter(f"{QNS}arg")]
    assert args == ["-boot", "c", "-usb"]  # the duplicate -audiodev pair is gone
    ctl.set_audio_capture("ppc001", enable=False)
    root = ET.fromstring(be.xml)
    assert [a.get("type") for a in root.find("devices").findall("audio")] == ["none"]


def test_q800_persists_the_sink_in_the_instance_definition(ctl, monkeypatch):
    inst = ctl.start_instance("p", "q800-system753")
    be = ctl.backend(inst.domain_name)
    out = ctl.set_audio_capture(inst.id, sound_model="ac97")
    assert out["family"] == "q800" and out["sound_model"] is None
    assert be.spec()["audio_sink"] == f"rvmc-{inst.id}"
    argv = be.build_argv(be.spec())
    assert argv[argv.index("-audiodev") + 1] == f"pipewire,id=snd0,out.name=rvmc-{inst.id}"
    ctl._sinks.clear()
    ctl.power_action(inst.id, "start")  # the sink is recreated before QEMU connects
    assert ctl._sinks == {inst.id}
    ctl.set_audio_capture(inst.id, enable=False)
    assert be.spec()["audio_sink"] == "" and ctl._sinks == set()
    ctl.set_audio_capture(inst.id)
    monkeypatch.setattr(Q800Backend, "stop", lambda self: None)
    ctl.destroy_instance(inst.id)  # the null sink goes with the instance
    assert ctl._sinks == set()


def test_catalog_sound_is_the_x86_default_model(ctl):
    be = ctl._add("x86002", "win7", X86_XML)
    assert ctl.set_audio_capture("x86002")["sound_model"] == "ich6"
    assert ET.fromstring(be.xml).find("devices/sound").get("model") == "ich6"


def test_default_audio_applies_hw_sound_before_first_boot(ctl, monkeypatch):
    be = FakeLibvirt(X86_XML)
    be.define_xml = lambda xml: setattr(be, "xml", xml)
    ctl._default_audio("x86003", be, ctl.catalog().get("win7"))
    assert ET.fromstring(be.xml).find("devices/sound").get("model") == "ich6"
    assert ctl._sinks == {"x86003"}
    be2 = FakeLibvirt(X86_XML)
    ctl._default_audio("x86004", be2, ctl.catalog().get("winxp"))  # no hw.sound: untouched
    assert be2.xml == X86_XML and "x86004" not in ctl._sinks
    # a failure never blocks the clone
    monkeypatch.setattr(ctl, "_apply_audio", lambda *a, **k: 1 / 0)
    ctl._default_audio("x86005", be2, ctl.catalog().get("win7"))


def test_streamer_survives_a_chatty_ffmpeg(monkeypatch):
    """ffmpeg warnings must not fill an unread stderr pipe and freeze the stream."""
    import queue

    from rvmc import media_capture

    s = media_capture.AudioStreamer("x", "src", "pulse")
    monkeypatch.setattr(media_capture, "ffmpeg_path", lambda: "/bin/sh")
    script = "yes warning | head -n 20000 >&2; printf data; exit 3"
    monkeypatch.setattr(s, "_build_cmd", lambda: ["sh", "-c", script])
    q: queue.Queue = queue.Queue()
    s.subscribe(q)
    assert q.get(timeout=10) == b"data"
    s._thread.join(timeout=10)
    assert s._last_error == "warning"


def test_ensure_sink_makes_silent_sink_the_host_default(monkeypatch, tmp_path):
    """The first per-VM null sink must not become the host default: QEMU capture inputs
    follow the default source and would hear that VM (seen 2026-10-14: a HyperStudio work's monitor
    linked into the mic input of three other VMs)."""
    import subprocess

    from rvmc import controller as cmod

    calls = []
    sinks = set()

    def fake_run(cmd, **kw):
        calls.append(cmd[1:])
        if cmd[1] == "load-module":
            sinks.add(cmd[3].split("=", 1)[1])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    c = cmod.ResearchController.__new__(cmod.ResearchController)
    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(c, "audio_daemon_ok", lambda: True)
    monkeypatch.setattr(c, "_pactl_sink_exists", lambda n: n in sinks)
    monkeypatch.setattr(c, "_pactl_env", lambda: {})
    monkeypatch.setattr(c, "_sink_name", lambda iid: f"rvmc-{iid}")

    assert c.audio_ensure_sink("abc123")["created"] is True
    assert c.audio_ensure_sink("def456")["created"] is True
    assert ["set-default-sink", "rvmc-default"] in calls
    assert ["set-default-source", "rvmc-default.monitor"] in calls
    assert [x for x in calls if x[0] == "load-module" and "sink_name=rvmc-default" in x[2]] == [
        [
            "load-module",
            "module-null-sink",
            "sink_name=rvmc-default",
            "sink_properties=device.description=rvmc-default-silent",
        ]
    ]
    assert not any(x[0].startswith("set-default") and "rvmc-abc123" in x[1] for x in calls)
