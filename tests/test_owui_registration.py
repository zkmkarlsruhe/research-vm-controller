"""OwuiRegistrar must write the tool-server connection into whichever `config`
schema OWUI is running — the pre-0.6 single JSON row (id, data, version) OR the
post-migration key/value row (key, value). Registration silently broke once when
OWUI upgraded and the registrar still issued `SELECT ... data FROM config`
against the new key/value table. These tests pin both schemas + the token refresh,
group scoping, sibling preservation, and unregister.
"""

from __future__ import annotations

import contextlib
import io
import json
import sqlite3

import pytest

from rvmc import owui


def _render(pid: str, url: str, enable: bool, token: str = "realtoken123") -> str:
    return owui._INSERT % {
        "group": f"proj-{pid}",
        "tid": f"VMCTL_{pid.upper()}",
        "url": url,
        "token": token,
        "name": f"vmctl · {pid}",
        "enable": "True" if enable else "False",
    }


def _run(db_path: str, code: str) -> str:
    src = code.replace("/app/backend/data/webui.db", db_path)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        exec(compile(src, "<owui_insert>", "exec"), {"__name__": "__main__"})
    return buf.getvalue().strip()


def _seed(db_path: str, schema: str) -> None:
    c = sqlite3.connect(db_path)
    c.execute('CREATE TABLE "group" (id TEXT, name TEXT)')
    c.execute('INSERT INTO "group" VALUES ("g1","proj-demo")')
    if schema == "kv":
        c.execute("CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT, updated_at TEXT)")
        c.execute(
            "INSERT INTO config VALUES ('tool_server.connections', ?, '')",
            (
                json.dumps(
                    [
                        {"type": "mcp", "key": "changeme", "info": {"id": "VMCTL_DEMO"}},
                        {"type": "mcp", "info": {"id": "VMCTL_OTHER"}},
                    ]
                ),
            ),
        )
    else:
        c.execute(
            "CREATE TABLE config (id INT, data TEXT, version INT, created_at TEXT, updated_at TEXT)"
        )
        c.execute(
            "INSERT INTO config VALUES (1, ?, 0, '', '')",
            (
                json.dumps(
                    {
                        "tool_server": {
                            "connections": [{"info": {"id": "VMCTL_DEMO"}, "key": "changeme"}]
                        }
                    }
                ),
            ),
        )
    c.commit()
    c.close()


def _connections(db_path: str, schema: str) -> list:
    c = sqlite3.connect(db_path)
    try:
        if schema == "kv":
            row = c.execute(
                "SELECT value FROM config WHERE key='tool_server.connections'"
            ).fetchone()
            return json.loads(row[0])
        row = c.execute("SELECT data FROM config").fetchone()
        return json.loads(row[0])["tool_server"]["connections"]
    finally:
        c.close()


@pytest.mark.parametrize("schema", ["kv", "legacy"])
def test_register_refreshes_token_and_scopes(tmp_path, schema):
    db = str(tmp_path / "webui.db")
    _seed(db, schema)

    out = _run(db, _render("demo", "https://app.vmctl.org/mcp/demo/", True))
    assert "OWUI_TS VMCTL_DEMO scoped:g1" in out

    conns = _connections(db, schema)
    demo = [x for x in conns if x["info"]["id"] == "VMCTL_DEMO"]
    assert len(demo) == 1  # replaced, not duplicated
    assert demo[0]["key"] == "realtoken123"  # stale 'changeme' token refreshed
    assert demo[0]["url"] == "https://app.vmctl.org/mcp/demo/"
    assert demo[0]["access_control"]["read"]["group_ids"] == ["g1"]


def test_kv_preserves_unrelated_connections(tmp_path):
    db = str(tmp_path / "webui.db")
    _seed(db, "kv")
    _run(db, _render("demo", "https://app.vmctl.org/mcp/demo/", True))
    conns = _connections(db, "kv")
    assert any(x["info"]["id"] == "VMCTL_OTHER" for x in conns)


@pytest.mark.parametrize("schema", ["kv", "legacy"])
def test_unregister_removes(tmp_path, schema):
    db = str(tmp_path / "webui.db")
    _seed(db, schema)
    _run(db, _render("demo", "https://app.vmctl.org/mcp/demo/", True))
    _run(db, _render("demo", "", False))
    conns = _connections(db, schema)
    assert not [x for x in conns if x["info"]["id"] == "VMCTL_DEMO"]
