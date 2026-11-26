"""Process probes share the heartbeat cadence and never require a guest agent."""

from copy import deepcopy
from types import SimpleNamespace

import pytest
from vmctl_core.backends import BackendError, ProcessBackend, ProcessSpec
from vmctl_core.backends.process import clone_process
from vmctl_core.project import VMInstance

from rvmc.catalog import load_catalog
from rvmc.controller import CapabilityUnsupported, ResearchController


@pytest.fixture
def work(monkeypatch, tmp_path):
    catalog = tmp_path / "catalog.yaml"
    catalog.write_text(
        "bases:\n- id: work\n  path: disk.img\n  os: amigaos-3\n  agent: false\n"
        "  hw:\n    backend: process\n    process:\n      argv: [emulator]\n"
        "      probe: {kind: amiga, kickstart: kick.rom, expect: [prog_a, prog_b]}\n"
    )
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("RVMC_DRIVES_ROOT", str(tmp_path / "drives"))
    monkeypatch.setenv("RVMC_CATALOG_PATH", str(catalog))
    ctl = ResearchController()
    ctl.registry.create_project("p")
    pdir = ctl.process_dir("process-work")
    pdir.mkdir(parents=True)
    spec = ProcessSpec.model_validate(ctl.catalog().get("work").hw.process)
    (pdir / "process.json").write_text(spec.model_dump_json())
    disk = pdir / "disk.img"
    disk.touch()
    inst = VMInstance(
        id="work",
        project_id="p",
        base_id="work",
        domain_name="process-work",
        overlay_path=str(disk),
        xml_path=str(pdir / "process.json"),
    )
    ctl.registry.add_instance(inst)
    state = SimpleNamespace(
        running=True,
        error=None,
        calls=[],
        detail={
            "alive": True,
            "reason": "ok",
            "counter": "heartbeat",
            "missing": [],
            "tasks": [{"name": "prog_a"}, {"name": "prog_b"}],
            "ports": ["MIDI"],
        },
    )

    class FakeBackend(ProcessBackend):
        def guest_ping(self, timeout=5.0):
            state.calls.append(self)
            if state.error:
                raise state.error
            self._probe_state["detail"] = deepcopy(state.detail)
            if len([b for b in state.calls if b is self]) == 1:
                self._probe_state["detail"].update(alive=None, reason="warming up")
            return self._probe_state["detail"]["alive"] is True

        def guest_tasks(self):
            return (
                self._probe_state["detail"]
                if state.running
                else {"alive": False, "status": "stopped"}
            )

        def is_running(self):
            return state.running

        def state(self):
            return "running" if state.running else "shut off"

        def vnc_endpoint(self):
            return None

        def stop(self):
            state.running = False

    monkeypatch.setattr(ctl, "backend", lambda name: FakeBackend(name, instance_dir=pdir))

    def forbidden(*args, **kwargs):
        pytest.fail("process work monitoring reached libvirt or the guest agent")

    monkeypatch.setattr(ctl, "_agent_ping", forbidden)
    monkeypatch.setattr(ctl, "_libvirt_states", forbidden)
    return ctl, inst, state


def test_heartbeat_retains_baseline_and_reads_do_not_probe(work):
    ctl, inst, state = work
    assert ctl.instance_view(inst)["work"] == {
        "alive": None,
        "reason": "not checked",
        "counter": None,
        "missing": [],
        "checked_at": None,
    }
    ctl._heartbeat_pass()
    assert ctl.work_status(inst.id)["alive"] is None
    assert ctl.work_status(inst.id)["reason"] == "warming up"
    ctl._heartbeat_pass()
    detail = ctl.work_status(inst.id)
    assert detail["alive"] is True
    assert detail["tasks"] == state.detail["tasks"]
    assert detail["ports"] == ["MIDI"]
    assert detail["checked_at"] > 0
    view = ctl.list_instances("p")[0]
    assert view["work"] == {
        key: detail[key] for key in ("alive", "reason", "counter", "missing", "checked_at")
    }
    assert view["agent"] is None
    assert ctl.agent_health.view(inst.id) is None
    assert len(state.calls) == 2 and state.calls[0] is state.calls[1]
    detail["tasks"].clear()
    assert ctl.work_status(inst.id)["tasks"] == state.detail["tasks"]


@pytest.mark.parametrize(
    "detail",
    [
        {
            "alive": False,
            "reason": "expected program missing",
            "missing": ["prog_b"],
            "counter": "dispatch",
        },
        {
            "alive": False,
            "reason": "counter stuck",
            "counter": "ticks",
            "ticks": 123,
            "cur_app": "Example App 1.0",
        },
        {"alive": False, "reason": "unreadable", "status": "unreadable", "error": "no RAM"},
    ],
)
def test_probe_detail_and_failure_replace_old_success(work, detail):
    ctl, inst, state = work
    ctl._heartbeat_pass()
    ctl._heartbeat_pass()
    state.detail = detail
    ctl._heartbeat_pass()
    assert ctl.work_status(inst.id).items() >= detail.items()
    assert ctl.instance_view(inst)["work"]["alive"] is False


def test_probe_exception_does_not_keep_success_or_abort_other_instances(work, monkeypatch):
    ctl, inst, state = work
    ctl._heartbeat_pass()
    ctl._heartbeat_pass()
    state.error = BackendError("cannot read emulator memory; check kernel.yama.ptrace_scope")
    other = inst.model_copy(update={"id": "agent", "domain_name": "agent-vm"})
    ctl.registry.add_instance(other)
    pings = []
    monkeypatch.setattr(ctl, "_libvirt_states", lambda: {"agent-vm": "running"})
    monkeypatch.setattr(ctl, "_agent_ping", lambda inst: pings.append(inst.id))
    ctl._heartbeat_pass()
    assert pings == ["agent"]
    detail = ctl.work_status(inst.id)
    assert detail["alive"] is None and detail["reason"] == "probe failed"
    assert "ptrace_scope" in detail["error"]
    assert "tasks" not in detail
    state.error = None
    ctl._heartbeat_pass()
    assert ctl.work_status(inst.id)["alive"] is True


def test_stopped_and_deleted_instances_drop_work_state(work):
    ctl, inst, state = work
    ctl._heartbeat_pass()
    ctl._heartbeat_pass()
    state.running = False
    ctl._heartbeat_pass()
    assert ctl.work_status(inst.id)["alive"] is False
    assert ctl.instance_view(inst)["work"]["reason"] == "stopped"
    ctl.stop_instance(inst.id)
    state.running = True
    assert ctl.work_status(inst.id)["alive"] is None
    ctl._heartbeat_pass()
    assert ctl.work_status(inst.id)["reason"] == "warming up"
    ctl.destroy_instance(inst.id)
    assert inst.id not in ctl.work_health._backends
    assert inst.id not in ctl.work_health._details
    with pytest.raises(KeyError):
        ctl.work_status(inst.id)


def test_no_probe_and_nonprocess_instances_are_unsupported(work, monkeypatch):
    ctl, inst, state = work
    spec = ctl.backend(inst.domain_name).spec.model_copy(update={"probe": None})
    (ctl.process_dir(inst.domain_name) / "process.json").write_text(spec.model_dump_json())
    ctl._heartbeat_pass()
    assert ctl.instance_view(inst)["work"] is None
    assert state.calls == []
    with pytest.raises(CapabilityUnsupported, match="no work probe"):
        ctl.work_status(inst.id)
    monkeypatch.setattr(ctl, "_is_process", lambda inst: False)
    with pytest.raises(CapabilityUnsupported, match="no work probe"):
        ctl.work_status(inst.id)


_PROBES = {
    "amiga": {"kind": "amiga", "kickstart": "kick.rom", "expect": ["prog_a", "prog_b"]},
    "mac68k": {"kind": "mac68k", "ram_bytes": 33554432, "expect": ["Example App 1.0"]},
}


@pytest.mark.parametrize("kind", sorted(_PROBES))
def test_catalog_probe_survives_clone(kind, tmp_path):
    # Work bases live outside the repo (RVMC_WORK_CATALOG_DIR); a synthetic one carries the probe.
    work_dir = tmp_path / "works"
    work_dir.mkdir()
    (tmp_path / "disk.img").write_bytes(b"disk")
    (work_dir / "work.yaml").write_text(
        "bases:\n"
        f"- id: work-{kind}\n"
        f"  path: {tmp_path / 'disk.img'}\n"
        "  os: example\n"
        "  kind: work\n"
        "  artwork: example-work\n"
        "  hw:\n"
        "    backend: process\n"
        f"    process: {{argv: [emulator], probe: {_PROBES[kind]!r}}}\n".replace("'", '"')
    )
    main = tmp_path / "catalog.yaml"
    main.write_text("bases: []\n")
    base = load_catalog(main, work_dir).get(f"work-{kind}")
    probe = ProcessSpec.model_validate(base.hw.process).probe
    assert probe is not None and probe.kind == kind
    assert probe.expect == _PROBES[kind]["expect"]
    _, spec_path = clone_process(
        base,
        catalog_dir=tmp_path,
        domain_name="test-work",
        instance_dir=tmp_path / "instance",
        spec_dir=tmp_path,
        display_num=80,
        vnc_port=5980,
    )
    assert ProcessSpec.model_validate_json(spec_path.read_text()).probe == probe


def test_forget_during_poll_does_not_restore_old_result(work, monkeypatch):
    ctl, inst, state = work
    backend = ctl.backend(inst.domain_name)
    monkeypatch.setattr(backend, "guest_ping", lambda: ctl.work_health.forget(inst.id))
    monkeypatch.setattr(backend, "guest_tasks", lambda: state.detail)
    ctl.work_health.poll(inst.id, backend)
    assert ctl.work_health.view(inst.id)["reason"] == "not checked"
    assert inst.id not in ctl.work_health._backends
