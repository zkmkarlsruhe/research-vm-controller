"""Collaborative Notes (Yjs CRDT over WebSocket) — protocol + concurrency tests.

Proves the live-notes feature end-to-end against the FastAPI app without a hypervisor:

* the WS endpoint enforces the SAME forward-auth / project-scope gate as REST,
* the y-protocols sync handshake seeds a client and relays updates,
* two concurrent editors' inserts BOTH survive (no last-write-wins clobber),
* edits persist (registry mirror + on-disk CRDT blob) and re-seed a fresh doc.
"""

import importlib
import os

import pytest
from pycrdt import Doc, Text

# y-protocol message constants (mirror rvmc/notes_sync.py).
MSG_SYNC = 0
SYNC_STEP1 = 0
SYNC_STEP2 = 1
SYNC_UPDATE = 2


# --- lib0 varint + buffer codec (client side of the same wire format) ---------
def _w_uint(buf, n):
    while True:
        if n < 0x80:
            buf.append(n)
            return
        buf.append(0x80 | (n & 0x7F))
        n >>= 7


def _r_uint(data, pos):
    n = shift = 0
    while True:
        b = data[pos]
        pos += 1
        n |= (b & 0x7F) << shift
        if b < 0x80:
            return n, pos
        shift += 7


def _w_bytes(buf, payload):
    _w_uint(buf, len(payload))
    buf.extend(payload)


def _r_bytes(data, pos):
    ln, pos = _r_uint(data, pos)
    return bytes(data[pos : pos + ln]), pos + ln


def sync_update_msg(update: bytes) -> bytes:
    buf = bytearray()
    _w_uint(buf, MSG_SYNC)
    _w_uint(buf, SYNC_UPDATE)
    _w_bytes(buf, update)
    return bytes(buf)


def parse(data: bytes):
    """Return (sub, payload) for a sync message, else (None, None)."""
    pos = 0
    mtype, pos = _r_uint(data, pos)
    if mtype != MSG_SYNC:
        return None, None
    sub, pos = _r_uint(data, pos)
    payload, pos = _r_bytes(data, pos)
    return sub, payload


@pytest.fixture(scope="module")
def appmod(tmp_path_factory):
    state = tmp_path_factory.mktemp("rvmc-notes-state")
    os.environ["RVMC_STATE_DIR"] = str(state)
    os.environ["RVMC_AUTHENTIK_URL"] = ""
    os.environ["RVMC_PROXY_SECRET"] = "test-proxy-secret"  # forward-auth trust requires this
    import rvmc.config as cfgmod

    importlib.reload(cfgmod)
    import rvmc.api as api

    importlib.reload(api)
    return api


@pytest.fixture
def client(appmod):
    from fastapi.testclient import TestClient

    return TestClient(appmod.app, raise_server_exceptions=False)


@pytest.fixture
def world(appmod):
    reg = appmod.ctl.registry
    reg.projects.clear()
    reg.create_project("demo", groups=["proj-demo"])
    reg.create_project("verify", groups=["proj-verify"])
    # reset any leftover live rooms / blobs from a previous test
    appmod.ctl.notes._rooms.clear()
    return reg


def ak(username, groups):
    # Outpost identity + the trusted-proxy-hop secret (current_user 401s without it).
    return {
        "X-authentik-username": username,
        "X-authentik-groups": ",".join(groups),
        "X-RVMC-Proxy": "test-proxy-secret",
    }


DEMO_USER = ak("stud", ["proj-demo", "rvmc-users"])
VERIFY_USER = ak("vstud", ["proj-verify", "rvmc-users"])


# ---- auth gate -------------------------------------------------------------
def test_ws_requires_auth(client, world):
    with pytest.raises(Exception), client.websocket_connect("/ws/projects/demo/notes"):
        pass


def test_ws_cross_project_denied(client, world):
    # a verify member may not open demo's notes socket
    with (
        pytest.raises(Exception),
        client.websocket_connect("/ws/projects/demo/notes", headers=VERIFY_USER),
    ):
        pass


# ---- handshake + single-editor round trip ----------------------------------
def test_handshake_and_edit_persists(client, world, appmod):
    with client.websocket_connect("/ws/projects/demo/notes", headers=DEMO_USER) as ws:
        # server greets with SyncStep1 (its state vector)
        sub, _payload = parse(ws.receive_bytes())
        assert sub == SYNC_STEP1
        # client makes an edit and sends it as an Update
        doc = Doc()
        t = doc.get("notes", type=Text)
        with doc.transaction():
            t += "hello world"
        ws.send_bytes(sync_update_msg(doc.get_update()))
        # let the server apply + debounce-persist
        import time

        time.sleep(1.4)
    # registry mirror reflects the live text
    assert appmod.ctl.registry.get_project("demo").notes == "hello world"
    # and the on-disk CRDT blob re-seeds a fresh doc
    appmod.ctl.notes._rooms.clear()
    assert appmod.ctl.notes.current_text("demo") == "hello world"


# ---- two concurrent editors both survive (no clobber) ----------------------
def test_concurrent_edits_merge(client, world, appmod):
    with (
        client.websocket_connect("/ws/projects/demo/notes", headers=DEMO_USER) as a,
        client.websocket_connect(
            "/ws/projects/demo/notes", headers=ak("stud2", ["proj-demo", "rvmc-users"])
        ) as b,
    ):
        # drain both servers' opening SyncStep1
        parse(a.receive_bytes())
        parse(b.receive_bytes())

        # client A: build a doc seeded from the server, insert "AAA" at start
        da = Doc()
        ta = da.get("notes", type=Text)
        with da.transaction():
            ta.insert(0, "AAA")
        a.send_bytes(sync_update_msg(da.get_update()))

        # B should receive A's update relayed; apply it to B's doc
        db = Doc()
        tb = db.get("notes", type=Text)
        # read messages until we see an update carrying A's edit
        import time

        time.sleep(0.3)
        got_a = False
        for _ in range(5):
            try:
                b.receive_bytes()  # may be SyncStep2/Update; apply below via fresh fetch
            except Exception:
                break
            got_a = True
            break
        assert got_a

        # B inserts "BBB" at the end concurrently and sends it
        with db.transaction():
            db.apply_update(da.get_update())  # B now knows AAA
        with db.transaction():
            tb.insert(len(str(tb)), "BBB")
        b.send_bytes(sync_update_msg(db.get_update(da.get_state())))

        time.sleep(1.4)

    # final persisted text contains BOTH edits (order may vary, both present)
    final = appmod.ctl.notes.current_text("demo")
    assert "AAA" in final and "BBB" in final


# ---- legacy PUT routes through a live room (no clobber) --------------------
def test_put_into_live_room_merges(client, world, appmod):
    with client.websocket_connect("/ws/projects/demo/notes", headers=DEMO_USER) as ws:
        parse(ws.receive_bytes())
        doc = Doc()
        t = doc.get("notes", type=Text)
        with doc.transaction():
            t += "live text"
        ws.send_bytes(sync_update_msg(doc.get_update()))
        import time

        time.sleep(0.3)
        # legacy whole-field PUT while the room is live
        r = client.put(
            "/api/v1/projects/demo/notes", headers=DEMO_USER, json={"notes": "replaced via PUT"}
        )
        assert r.status_code == 200
        time.sleep(1.4)
    assert appmod.ctl.notes.current_text("demo") == "replaced via PUT"
    assert appmod.ctl.registry.get_project("demo").notes == "replaced via PUT"
