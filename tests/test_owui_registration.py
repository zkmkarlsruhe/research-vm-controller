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
    # OWUI >= 0.12 format: config.access_grants (has_connection_access ignores access_control)
    assert demo[0]["config"]["access_grants"] == [
        {"principal_type": "group", "principal_id": "g1", "permission": "read"}
    ]
    assert "access_control" not in demo[0]
    assert demo[0]["config"]["enable"] is True


_OWUI_GROUP_COLS = (
    "id TEXT PRIMARY KEY, user_id TEXT, name TEXT, description TEXT, data JSON, meta JSON, "
    "permissions JSON, created_at BIGINT, updated_at BIGINT, parent_group_id TEXT"
)


def _seed_no_group(db_path: str) -> None:
    """OWUI 0.12 kv schema with the real group table and NO proj-<pid> group yet
    (OIDC group creation is off, so nothing creates it on login)."""
    c = sqlite3.connect(db_path)
    c.execute(f'CREATE TABLE "group" ({_OWUI_GROUP_COLS})')
    c.execute("CREATE TABLE user (id TEXT, role TEXT, created_at BIGINT)")
    c.execute("INSERT INTO user VALUES ('u-user', 'user', 1), ('u-admin', 'admin', 2)")
    c.execute("CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT, updated_at TEXT)")
    c.commit()
    c.close()


def test_register_creates_missing_project_group_and_grants_it(tmp_path):
    db = str(tmp_path / "webui.db")
    _seed_no_group(db)
    out = _run(db, _render("demo", "https://app.vmctl.org/mcp/demo/", True))
    assert "group-created" in out and "UNSCOPED" not in out

    c = sqlite3.connect(db)
    rows = c.execute('SELECT id, name, user_id, data FROM "group"').fetchall()
    c.close()
    assert len(rows) == 1
    gid, name, owner, data = rows[0]
    assert name == "proj-demo"
    assert owner == "u-admin"
    assert json.loads(data) == {"config": {}}

    (demo,) = _connections(db, "kv")
    assert demo["config"]["access_grants"] == [
        {"principal_type": "group", "principal_id": gid, "permission": "read"}
    ]


def test_reregister_reuses_group(tmp_path):
    db = str(tmp_path / "webui.db")
    _seed_no_group(db)
    _run(db, _render("demo", "https://app.vmctl.org/mcp/demo/", True))
    out = _run(db, _render("demo", "https://app.vmctl.org/mcp/demo/", True))
    assert "group-created" not in out
    c = sqlite3.connect(db)
    assert c.execute('SELECT count(*) FROM "group"').fetchone()[0] == 1
    c.close()


def test_unregister_does_not_create_group(tmp_path):
    db = str(tmp_path / "webui.db")
    _seed_no_group(db)
    _run(db, _render("demo", "", False))
    c = sqlite3.connect(db)
    assert c.execute('SELECT count(*) FROM "group"').fetchone()[0] == 0
    c.close()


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
