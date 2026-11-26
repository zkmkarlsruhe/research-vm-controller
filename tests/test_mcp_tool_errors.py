"""mcp 2.x hides the text of any non-ToolError exception (`Error executing tool <name>` only); the
rvmc MCP surface must pass the cause through (live P4 test: guest_run timed out, model saw nothing)."""

import asyncio

import pytest
from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError

from rvmc.mcp_tools import build_mcp


class _Ctl:
    def catalog(self):
        raise TimeoutError("guest agent gave no reply within 25s (the call may still run)")


def test_tool_exception_reaches_the_client_with_its_cause():
    m = build_mcp(_Ctl())
    with pytest.raises(ToolError) as ei:
        asyncio.run(m.call_tool("list_catalog", {}))
    assert not isinstance(ei.value, UnexpectedToolError)
    msg = str(ei.value)
    assert msg.startswith("Error executing tool list_catalog: TimeoutError: ")
    assert "no reply within 25s" in msg


def test_empty_message_still_names_the_exception_type():
    class _TimeoutCtl:
        def catalog(self):
            raise TimeoutError()

    with pytest.raises(ToolError, match=r"list_catalog: TimeoutError$"):
        asyncio.run(build_mcp(_TimeoutCtl()).call_tool("list_catalog", {}))
