"""Controller integration with VA1, including native bytes and mutation-safe retries."""

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from va1_stream import connect
from vmctl_core.agentwire import (
    AgentClient,
    AgentError,
    ProtocolError,
    Reply,
    SocketTransport,
    TCPTransport,
    UnixTransport,
)
from vmctl_core.agentwire.conformance import run
from vmctl_core.agentwire.fakeagent import FakeAgent
from vmctl_core.backends import Q800Backend
from vmctl_core.backends.libvirt_backend import LibvirtBackend

from rvmc import capabilities
from rvmc.agent_health import AgentHealth
from rvmc.controller import ResearchController


@pytest.fixture
def wired():
    agent = FakeAgent(charset="macroman", max_frame=2048)
    transport = SocketTransport(lambda timeout: connect(agent, timeout), pool_size=4)
    client = AgentClient(transport, retry_delay=0.001, grace=0.05)
    inst = SimpleNamespace(id="i", domain_name="domain", base_id="base")
    ctl = object.__new__(ResearchController)
    ctl.registry = SimpleNamespace(get_instance=lambda _: inst, list_instances=lambda: [inst])
    ctl.agent_health = AgentHealth()
    ctl.config = SimpleNamespace(files_max_mb=1, files_chunk_kb=1, agent_unreachable_misses=3)
    ctl._guest_ip_cache = {}
    ctl._agent_hellos = {}
    ctl._agent_clients = {("i", "test"): client}
    ctl._agent_clients_lock = threading.Lock()
    ctl._agent_capture_locks = {}
    ctl._agent_client = lambda inst, tool="hello": client
    ctl._is_process = lambda inst: False
    ctl._is_q800 = lambda inst: False
    ctl._base_os = lambda inst: "mac-os-9"
    ctl._libvirt_states = lambda: {"domain": "running"}
    ctl.backend = lambda d: SimpleNamespace(state=lambda: "running")
    ctl.require_cap = lambda iid, cap: inst
    yield ctl, agent, client, inst
    transport.close()
    agent.close()


def test_hello_ping_and_heartbeat_version(wired):
    ctl, agent, _, inst = wired
    ctl._heartbeat_pass()
    assert ctl.agent_health.view(inst.id)["agent_version"] == "1"
    assert [call[1] for call in agent.calls] == ["hello", "ping"]
    assert ctl._agent_hellos[inst.id]["cs"] == "macroman"
    assert ctl._agent_hellos[inst.id]["protocol"] == "1.1"
    assert ctl._agent_hellos[inst.id]["temp"] == agent.temp
    ctl._libvirt_states = lambda: {}
    ctl._heartbeat_pass()
    assert ctl.agent_health.view(inst.id) is None


@pytest.mark.parametrize(
    "data", [b"", bytes(range(256)), bytes(range(256)) * 40], ids=["empty", "all-bytes", "chunked"]
)
def test_file_roundtrip_native_bytes_and_chunking(wired, data):
    ctl, agent, _, inst = wired
    path = "/tmp/café"
    ctl._push_bytes_to_guest(inst.id, data, path)
    assert agent.files[path] == data
    assert ctl._pull_guest_bytes(inst.id, path) == data
    writes = [args for _, tool, args in agent.calls if tool == "write_file"]
    assert writes[0]["truncate"] == "1"
    assert all(args["truncate"] == "0" for args in writes[1:])
    assert all("content" not in args and "data_b64" not in args for args in writes)


@pytest.mark.parametrize("fault", ["drop", "bad_crc", "garbage"])
def test_lost_or_corrupt_mutation_reply_executes_once(wired, fault):
    ctl, agent, _, inst = wired
    agent.inject(fault, tool="write_file")
    reply = ctl.guest_call(inst.id, "write_file", {"path": "/tmp/x", "truncate": True}, b"abc")
    assert reply.kv["written"] == "3"
    assert agent.executions["write_file"] == 1
    ids = [ident for ident, tool, _ in agent.calls if tool == "write_file"]
    assert len(set(ids)) == 1


def test_tool_error_is_alive_and_old_names_are_rejected(wired):
    ctl, _, _, inst = wired
    for tool in ("system_info", "python", "click", "exec", "process_list"):
        with pytest.raises(AgentError) as exc:
            ctl.guest_call(inst.id, tool)
        assert exc.value.code == "unknown_tool"
    assert ctl.agent_health.view(inst.id)["misses"] == 0


def test_transport_failure_counts_one_miss_and_drops_lease(wired):
    ctl, _, client, inst = wired
    ctl._guest_ip_cache[inst.domain_name] = ("10.0.0.1", time.monotonic())
    client.hello = MagicMock(side_effect=ConnectionRefusedError("refused"))
    with pytest.raises(ConnectionRefusedError):
        ctl.guest_call(inst.id, "ping")
    assert ctl.agent_health.view(inst.id)["misses"] == 1
    assert inst.domain_name not in ctl._guest_ip_cache


def test_ping_does_not_wait_for_running_tool(wired):
    ctl, agent, _, inst = wired
    agent.inject("slow", tool="run_script", delay=0.4)
    with ThreadPoolExecutor() as pool:
        work = pool.submit(
            ctl.guest_call, inst.id, "run_script", {"lang": "python", "code": "pass"}
        )
        deadline = time.monotonic() + 2
        while not agent.executions["run_script"] and time.monotonic() < deadline:
            time.sleep(0.001)
        ctl._heartbeat_pass()
        assert not work.done()
        assert ctl.agent_health.view(inst.id)["misses"] == 0
        work.result()


def test_process_rows_and_raw_screenshot(wired):
    ctl, _, _, inst = wired
    reply = ctl.guest_call(inst.id, "list_processes")
    assert reply.payload == [{"pid": "1", "name": "init"}]
    data, mime = ctl.guest_screenshot(inst.id)
    assert mime == "image/png" and data.startswith(b"\x89PNG\r\n\x1a\n")


def test_read_rejects_oversized_file_before_accumulating(wired):
    ctl, agent, _, inst = wired
    agent.files["/tmp/big"] = b"x" * (1024 * 1024 + 1)
    with pytest.raises(RuntimeError, match="max transfer size"):
        ctl._pull_guest_bytes(inst.id, "/tmp/big")
    assert agent.executions["read_file"] == 1


def test_short_write_and_nonadvancing_read_are_errors(wired):
    ctl, _, _, inst = wired
    ctl.guest_call = lambda *a, **k: Reply({"written": "0", "size": "0"}, "-", None)
    with pytest.raises(ProtocolError, match="short write"):
        ctl._push_bytes_to_guest(inst.id, b"abc", "/tmp/x")
    ctl.guest_call = lambda *a, **k: Reply({"size": "3", "offset": "0", "eof": "0"}, "raw", b"")
    with pytest.raises(ProtocolError, match="no progress"):
        ctl._pull_guest_bytes(inst.id, "/tmp/x")


def test_close_streams_on_power_transition(wired):
    ctl, _, client, inst = wired
    ctl.guest_call(inst.id, "ping")
    ctl._forget_agent_handshake(inst)
    assert not ctl._agent_clients and not ctl._agent_hellos
    with pytest.raises(RuntimeError, match="closed"):
        client.hello()


def test_capability_callers_use_catalog_names_and_fields(wired):
    ctl, _, _, _ = wired
    calls = []
    ctl.guest_call = lambda *a, **k: calls.append((a, k)) or Reply({}, "-", None)
    capabilities.guest_run(ctl, "p", None, instance_id="i", command="ls")
    capabilities.guest_python(ctl, "p", None, instance_id="i", code="pass")
    capabilities.guest_click(ctl, "p", None, instance_id="i", x=2, y=3)
    capabilities.guest_window_action(ctl, "p", None, instance_id="i", action="activate", id="42")
    capabilities.guest_reg_write(
        ctl, "p", None, instance_id="i", key="HKLM\\x", value="v", data="d"
    )
    assert [(a[1], k) for a, k in calls] == [
        ("run_shell", {"_timeout": 45, "cmd": "ls", "timeout": 30}),
        ("run_script", {"lang": "python", "_timeout": 75, "code": "pass", "timeout": 60}),
        ("mouse", {"action": "click", "x": 2, "y": 3, "button": 1, "count": 1}),
        ("window_action", {"action": "activate", "id": "42"}),
        ("win.reg_write", {"key": "HKLM\\x", "value": "v", "data": "d", "type": "REG_SZ"}),
    ]


def test_conformance_suite_on_controller_client(wired):
    ctl, agent, _, inst = wired
    agent.temp = "/guest-specific/scratch"
    agent.directories.add(agent.temp)
    with SocketTransport(lambda timeout: connect(agent, timeout)) as transport:
        second = AgentClient(transport)
        checks = run(ctl._agent_client(inst), second=second)
    assert checks and not [check for check in checks if check.status == "FAIL"]
    writes = [args["path"] for _, tool, args in agent.calls if tool == "write_file"]
    assert writes and all(path.startswith(agent.temp) for path in writes)
    assert (
        next(c for c in checks if c.name == "stored reply replay across streams").status == "PASS"
    )


def test_endpoint_selection(tmp_path):
    ctl = object.__new__(ResearchController)
    inst = SimpleNamespace(domain_name="d")
    ctl.config = SimpleNamespace(agent_tcp_port=9009)
    ctl._is_process = lambda inst: False
    ctl._base_os = lambda inst: "windows-11"
    sock = tmp_path / "d.sock"
    ctl.agent_sock_path = lambda d: sock
    ctl._guest_ip_cached = lambda d: "10.0.0.2"
    ctl.backend = lambda d: SimpleNamespace()
    assert ctl._agent_endpoint(inst) == ("10.0.0.2", 9009)
    sock.touch()
    assert ctl._agent_endpoint(inst) == str(sock)
    ctl._base_os = lambda inst: "windows-98-se"
    assert ctl._agent_endpoint(inst) == ("10.0.0.2", 9009)
    backend = MagicMock(spec=Q800Backend)
    backend.agent_endpoint.return_value = ("unix_socket", "/q800/agent.sock")
    ctl.backend = lambda d: backend
    assert ctl._agent_endpoint(inst) == "/q800/agent.sock"
    ctl.backend = lambda d: SimpleNamespace(agent_sock_path="/mac_emu/agent.sock")
    assert ctl._agent_endpoint(inst) == "/mac_emu/agent.sock"


def test_status_probe_refreshes_hello_and_health(wired):
    ctl, _, _, inst = wired
    ctl._transport_name = lambda inst: "tcp"
    assert ctl.guest_status(inst.id)["state"] == "unreachable"
    status = ctl.guest_status(inst.id, probe=True)
    assert status["state"] == "ok" and status["reachable"]
    assert status["heartbeat"]["fresh"] is True
    assert status["wire"]["version"] == status["info"]["version"] == "1"


def test_client_selection_and_cache_use_agentwire(wired, monkeypatch):
    import rvmc.controller as controller

    ctl, agent, _, inst = wired
    ctl.config.guest_call_max_attempts = 2
    ctl.config.guest_call_retry_backoff = 0.001
    created = []

    def transport(*args, **kwargs):
        created.append((args, kwargs))
        return SocketTransport(lambda timeout: connect(agent, timeout), pool_size=4)

    monkeypatch.setattr(controller, "TCPTransport", transport)
    monkeypatch.setattr(controller, "UnixTransport", transport)
    del ctl._agent_client
    ctl._agent_endpoint = lambda inst: ("10.0.0.2", 9009)
    tcp = ctl._agent_client(inst)
    assert ctl._agent_client(inst) is tcp
    ctl.guest_call(inst.id, "ping")
    ctl._agent_endpoint = lambda inst: "/q800/agent.sock"
    ctl.guest_call(inst.id, "ping")
    assert created == [
        (("10.0.0.2", 9009), {"pool_size": 4}),
        (("/q800/agent.sock",), {"policy": "per_call", "pool_size": 1}),
    ]
    ctl._forget_agent_handshake(inst)


def test_serial_base64_capability_stays_inside_agentwire(wired):
    ctl, agent, _, inst = wired
    agent.caps = frozenset({"b64"})
    data = bytes(range(256)) * 20
    ctl._push_bytes_to_guest(inst.id, data, "/tmp/serial")
    assert ctl._pull_guest_bytes(inst.id, "/tmp/serial") == data


def test_mac68k_launch_uses_catalog_process_rows(wired, monkeypatch):
    ctl, agent, _, inst = wired
    agent.files["/tmp/art"] = b"application"
    monkeypatch.setattr("rvmc.controller.time.sleep", lambda seconds: None)
    result = ctl._launch_probe_mac68k(inst.id, "/tmp/art", "art", 3, {})
    assert result["available"] and result["spawned"]


@pytest.mark.parametrize("serial", [False, True])
def test_screenshot_reassembles_capture_pages(wired, serial):
    ctl, agent, _, inst = wired
    if serial:
        agent.caps = frozenset({"b64"})
    data, mime = ctl.guest_screenshot(inst.id)
    assert (data, mime) == (agent.screenshot[3], "image/png")
    pages = [args for _, tool, args in agent.calls if tool == "screenshot"]
    assert len(pages) > 1 and pages[0]["offset"] == "0"
    assert "capture" not in pages[0]
    assert len({page["capture"] for page in pages[1:]}) == 1
    assert all(int(page["offset"]) > 0 for page in pages[1:])


def test_concurrent_screenshots_keep_capture_until_complete(wired):
    ctl, agent, _, inst = wired
    agent.inject("slow", tool="screenshot", delay=0.05)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: ctl.guest_screenshot(inst.id), range(4)))
    assert all(data == agent.screenshot[3] for data, _ in results)
    pages = [args for _, tool, args in agent.calls if tool == "screenshot"]
    starts = [i for i, page in enumerate(pages) if page["offset"] == "0"]
    assert len(starts) == 4
    for start, end in zip(starts, [*starts[1:], len(pages)], strict=True):
        assert len({page["capture"] for page in pages[start + 1 : end]}) == 1


def test_screenshot_protocol_failure_updates_health(wired):
    ctl, agent, _, inst = wired
    agent.screenshot = ("png", 32, 32, b"not an image")
    with pytest.raises(ProtocolError):
        ctl.guest_screenshot(inst.id)
    assert ctl.agent_health.view(inst.id)["misses"] == 1


@pytest.mark.parametrize("second_kind", ["none", "lane", "tcp"])
def test_conformance_never_opens_two_streams_on_one_serial_port(
    wired, tmp_path, monkeypatch, second_kind
):
    ctl, agent, _, inst = wired
    ctl.config.guest_call_max_attempts = 2
    ctl.config.guest_call_retry_backoff = 0.001
    ctl.config.agent_tcp_port = 9009
    sock = tmp_path / "domain.sock"
    sock.touch()
    lane = tmp_path / "domain.1.sock"
    if second_kind == "lane":
        lane.touch()
    monkeypatch.setenv("AGENT_LANES", "2")
    ctl.agent_sock_path = lambda _: sock
    ctl._guest_ip_cached = lambda _: "10.0.0.2" if second_kind == "tcp" else None
    ctl.backend = lambda _: MagicMock(spec=LibvirtBackend)
    del ctl._agent_client
    clients = [ctl._agent_client(inst)]
    if second_kind != "none":
        endpoint = str(lane) if second_kind == "lane" else ("10.0.0.2", 9009)
        clients.append(ctl._agent_client(inst, endpoint=endpoint))
    streams = {}
    counts = {}

    def factory(key, timeout):
        previous = streams.get(key)
        assert previous is None or previous.closed, "second connection to the same serial port"
        stream = connect(agent, timeout)
        streams[key] = stream
        counts[key] = counts.get(key, 0) + 1
        return stream

    for i, client in enumerate(clients):
        client.transport.connect = lambda timeout, key=i: factory(key, timeout)
    assert isinstance(clients[0].transport, UnixTransport)
    if second_kind == "tcp":
        assert isinstance(clients[1].transport, TCPTransport)
        # TCP allows concurrent sockets, unlike either serial port.
        clients[1].transport.connect = lambda timeout: connect(agent, timeout)
    checks = ctl.guest_conformance(inst.id)
    assert not [check for check in checks if check.status == "FAIL"]
    replay = next(c for c in checks if c.name == "stored reply replay across streams")
    assert replay.status == ("SKIP" if second_kind == "none" else "PASS")
    assert counts[0] > 1 and streams[0].closed
    # Normal heartbeat shares the exact transport used by conformance.
    ctl.guest_call(inst.id, "ping")
    assert streams[0].closed
    ctl._forget_agent_handshake(inst)
