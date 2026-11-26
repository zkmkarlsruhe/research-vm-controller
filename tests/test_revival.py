"""Tier-3 close-the-loop: verify_running EXTRACTS revival signals (guest/process/network vs the
autopsy's predicted endpoints); record_revival WRITES the outcome to the drive + moves the stage.
Exercised on a light fake controller (the real one is too heavy for a unit test)."""

import json
from types import SimpleNamespace

from vmctl_core.agentwire import Reply
from vmctl_core.drive import ArtworkDrive

from rvmc.controller import ResearchController


def _inst(pid="aw1", base="winxp-sp3"):
    return SimpleNamespace(project_id=pid, base_id=base)


def test_verify_running_extracts_signals_and_endpoint_diff():
    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: _inst()),
        guest_call=lambda iid, tool, **k: Reply(
            {}, "rows", [{"name": "PLAY.exe"}, {"name": "explorer.exe"}]
        ),
        capture_summary=lambda iid, n=50: {
            "http": [{"host": "www.example.ac.jp"}],
            "dns": [{"name": "images.google.com"}],
            "tls_sni": [],
        },
        analysis=SimpleNamespace(
            report=lambda pid: {
                "manifest": {
                    "layers": {
                        "network": {
                            "endpoints": [
                                {"url": "http://www.example.ac.jp/getNetText"},
                                {"url": "http://dead.example.com/api"},
                            ]
                        }
                    }
                }
            }
        ),
    )
    out = ResearchController.verify_running(fake, "vm1", "PLAY.exe")
    assert out["guest_alive"] is True
    assert out["process_running"] is True
    assert "www.example.ac.jp" in out["network"]["reached_hosts"]
    ep = out["endpoints"]
    assert "www.example.ac.jp" in ep["reached"]  # predicted AND reached
    assert "dead.example.com" in ep["missed"]  # predicted but NOT reached (still dead)
    assert "images.google.com" in ep["unexpected"]  # reached but not predicted
    assert out["looks_alive"] is True


def test_verify_running_reports_dead_guest_gracefully():
    def _boom(*a, **k):
        raise RuntimeError("agent unreachable")

    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: _inst()),
        guest_call=_boom,
        capture_summary=lambda iid, n=50: {},
        analysis=SimpleNamespace(report=lambda pid: (_ for _ in ()).throw(KeyError("none"))),
    )
    out = ResearchController.verify_running(fake, "vm1", "PLAY.exe")
    assert out["guest_alive"] is False and out["looks_alive"] is False
    assert "unreachable" in out["note"]


def test_revival_plan_compiles_report_into_ordered_steps():
    fake = SimpleNamespace(
        analysis=SimpleNamespace(
            report=lambda pid: {
                "manifest": {
                    "entry_point": {"path": "PLAY.exe"},
                    "layers": {"network": {"endpoints": [{"url": "http://dead.example.com/api"}]}},
                },
                "suggestions": {"suggested_tools": [{"tool_id": "director-6"}]},
            },
            status=lambda pid: {"catalog_matches": ["winxp-sp3-ie6"]},
        ),
    )
    plan = ResearchController.revival_plan(fake, "aw1")
    assert plan["base"] == "winxp-sp3-ie6" and plan["entry_point"] == "PLAY.exe"

    tools = [s["tool"] for s in plan["steps"]]
    assert tools[:3] == ["autopsy_report", "start_vm", "capture_start"]
    assert {"helpers_add", "guest_run", "verify_running", "record_revival"} <= set(tools)
    assert [s["n"] for s in plan["steps"]] == list(range(1, len(plan["steps"]) + 1))  # ordered

    start = next(s for s in plan["steps"] if s["tool"] == "start_vm")
    assert start["args"]["base"] == "winxp-sp3-ie6"  # the suggested golden
    gr = next(s for s in plan["steps"] if s["tool"] == "guest_run")
    assert (
        gr["args"]["instance_id"] == "$vm" and "PLAY.exe" in gr["args"]["command"]
    )  # runtime binding
    assert any("dead.example.com" in n for n in plan["notes"])  # names the dead host it reaches
    # data-driven: the plan references shared-library techniques, not a hard-coded wbc string
    tech_ids = {t["id"] for t in plan["techniques"]}
    assert {"dead-host-archive-replay", "live-endpoint-reshim", "freeze-known-good"} <= tech_ids
    assert "supply-the-missing-runtime" in tech_ids  # report carried suggested_tools (director-6)


def test_revival_plan_without_report_is_empty():
    fake = SimpleNamespace(
        analysis=SimpleNamespace(report=lambda pid: (_ for _ in ()).throw(KeyError("none")))
    )
    plan = ResearchController.revival_plan(fake, "aw1")
    assert plan["steps"] == [] and any("no autopsy report" in n for n in plan["notes"])


def test_record_revival_writes_drive_and_moves_stage(tmp_path):
    root = tmp_path / "drives"
    ArtworkDrive.create(root, "aw1")

    def _shot(iid, by="?"):
        raise RuntimeError("no display")  # evidence is best-effort; must not block the record

    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: _inst()),
        drive=lambda pid: ArtworkDrive(root / pid),
        screenshot_save=_shot,
        verify_running=lambda iid: {"guest_alive": True, "looks_alive": True},
        _audit=lambda *a, **k: None,
    )
    out = ResearchController.record_revival(
        fake, "vm1", True, notes="runs", snapshot="rev-1", by="marc"
    )
    assert out["ok"] is True and out["revived"] is True and out["snapshot"] == "rev-1"

    rec = json.loads((ArtworkDrive(root / "aw1").work_dir / "revival.json").read_text())
    assert rec["revived"] is True and rec["notes"] == "runs" and rec["by"] == "marc"
    assert rec["verify"] == {"guest_alive": True, "looks_alive": True}
    assert ArtworkDrive(root / "aw1").load().stage == "workbench"  # loop closed → workbench stage


def test_visual_liveness_maps_oracle_dead_state():
    """controller.visual_liveness wires the LivenessOracle: a shut-off domain → verdict 'dead',
    read purely from qemu run-state (no framebuffer needed)."""
    inst = SimpleNamespace(project_id="aw1", base_id="dos622", domain_name="dom-vm1")
    be = SimpleNamespace(state=lambda: "shut off", screenshot=lambda *a, **k: b"x")
    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: inst),
        backend=lambda dom: be,
    )
    out = ResearchController.visual_liveness(fake, "vm1")
    assert out["verdict"] == "dead"
    assert out["run_state"] == "shut off"


def test_verify_running_folds_rendering_and_paint_implies_alive():
    """On an AGENTLESS guest the in-guest agent can't answer (guest_alive False), but a rendering
    framebuffer proves the work is up — verify_running folds visual liveness in and looks_alive
    reflects it."""

    def _boom(*a, **k):
        raise RuntimeError("no in-guest agent (DOS)")

    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: _inst()),
        guest_call=_boom,
        capture_summary=lambda iid, n=50: {},
        analysis=SimpleNamespace(report=lambda pid: (_ for _ in ()).throw(KeyError("none"))),
        visual_liveness=lambda iid: {"verdict": "alive", "run_state": "running"},
    )
    out = ResearchController.verify_running(fake, "vm1")
    assert out["guest_alive"] is False  # no agent
    assert out["rendering"]["verdict"] == "alive"
    assert out["looks_alive"] is True  # the screen is painting → alive anyway


def test_verify_running_paint_uncertain_does_not_fake_aliveness():
    """A non-rendering screen (uncertain) with a dead agent stays not-alive — no false positive."""

    def _boom(*a, **k):
        raise RuntimeError("agent unreachable")

    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: _inst()),
        guest_call=_boom,
        capture_summary=lambda iid, n=50: {},
        analysis=SimpleNamespace(report=lambda pid: (_ for _ in ()).throw(KeyError("none"))),
        visual_liveness=lambda iid: {"verdict": "uncertain", "run_state": "running"},
    )
    out = ResearchController.verify_running(fake, "vm1")
    assert out["rendering"]["verdict"] == "uncertain"
    assert out["looks_alive"] is False
    assert out["run_id"] is None  # fake has no drive: run not persisted, verify still succeeds


def test_visual_liveness_uses_mac9_aware_screenshot_not_backend():
    """The framebuffer is read via self.screenshot (mac9-aware), NOT backend.screenshot — so a
    PPC/Mac OS 9 guest, where backend.screenshot 409s on the screamer fork, still yields a verdict."""
    inst = SimpleNamespace(project_id="aw1", base_id="macos9", domain_name="dom-vm1")

    def _backend_shot(*a, **k):
        raise RuntimeError("screendump 409: no libpng (screamer fork)")

    be = SimpleNamespace(state=lambda: "running", screenshot=_backend_shot)
    frames = [b"frameA", b"frameB"]  # changing framebuffer via the agent-routed path -> ALIVE
    fake = SimpleNamespace(
        registry=SimpleNamespace(get_instance=lambda iid: inst),
        backend=lambda dom: be,
        screenshot=lambda iid: (
            frames.pop(0) if frames else b"frameB"
        ),  # the mac9-aware controller path
    )
    out = ResearchController.visual_liveness(fake, "vm1")
    assert out["verdict"] == "alive"  # read via self.screenshot despite backend.screenshot 409
    assert out["run_state"] == "running"
