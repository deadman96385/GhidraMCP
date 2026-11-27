import asyncio
import json

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp.backend import GhidraBackend
from ghidra_mcp.server import DIRECT_EDIT_TOOLS, GUI_ONLY_TOOLS, create_server


def tool_names(mcp) -> set[str]:
    return {t.name for t in asyncio.run(mcp.list_tools())}


def call(mcp, tool, **args):
    result = asyncio.run(mcp.call_tool(tool, args))
    if isinstance(result, tuple):
        return result[1]
    return json.loads(result[0].text)


@pytest.mark.parametrize("capabilities", [None, {"gui_context"}])
def test_gui_tools_registered_when_available_or_unknown(capabilities):
    names = tool_names(create_server(GhidraBackend(), capabilities=capabilities))
    assert set(GUI_ONLY_TOOLS) <= names


def test_gui_tools_hidden_in_headless():
    names = tool_names(create_server(GhidraBackend(), capabilities=set()))
    assert not set(GUI_ONLY_TOOLS) & names
    assert {"get_program_info", "read_memory", "get_function_calls", "list_functions"} <= names


def test_backend_error_becomes_tool_error(fake_backend):
    fake_backend.fail("/decompile", 409, "AMBIGUOUS_NAME", "'f' matches 2 functions")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="AMBIGUOUS_NAME"):
        asyncio.run(mcp.call_tool("decompile_function", {"name": "f"}))


def test_structured_result_is_passed_through(fake_backend):
    page = {"items": [{"name": "main", "address": "00401000"}], "offset": 0, "limit": 100,
            "total": 1, "has_more": False}
    fake_backend.ok("/functions", page)
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "list_functions", filter="ma") == page
    assert fake_backend.requests[-1][2]["filter"] == "ma"


def test_list_methods_is_alias_returning_names(fake_backend):
    fake_backend.ok("/functions", {"items": [{"name": "a", "address": "1"}, {"name": "b", "address": "2"}],
                                   "offset": 0, "limit": 100, "total": 2, "has_more": False})
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "list_methods") == {"result": ["a", "b"]}


def test_rename_variable_requires_function_identity():
    mcp = create_server(GhidraBackend("http://127.0.0.1:1/"))
    with pytest.raises(ToolError, match="MISSING_PARAMETER"):
        asyncio.run(mcp.call_tool("rename_variable", {"old_name": "a", "new_name": "b"}))


@pytest.mark.parametrize("policy,can_direct,can_review", [
    ("direct", True, True), ("review", False, True), ("read_only", False, False),
])
def test_write_policy_discovery(policy, can_direct, can_review):
    names = tool_names(create_server(GhidraBackend(), write_policy=policy))
    review = {"preview_edits", "apply_edits", "discard_edits", "preview_annotation_transfer"}
    assert (names & set(DIRECT_EDIT_TOOLS)) == (set(DIRECT_EDIT_TOOLS) if can_direct else set())
    assert (names & review) == (review if can_review else set())
    assert {"get_data_type", "search_findings", "create_finding", "compare_functions"} <= names


def test_program_selection_and_new_analysis_schemas(fake_backend):
    fake_backend.ok("/programs", {"programs": [{"program_id": "selected"}]})
    fake_backend.ok("/function_analysis", {"function": {"address": "overlay:42"}})
    fake_backend.ok("/function_calls", {"function": {"address": "overlay:42"}})
    mcp = create_server(GhidraBackend(fake_backend.url))
    catalog = {tool.name: tool.inputSchema for tool in asyncio.run(mcp.list_tools())}
    assert catalog["get_function_analysis"]["required"] == ["address"]
    assert catalog["get_function_analysis"]["properties"]["include_pseudocode"]["default"] is False
    assert catalog["get_function_calls"]["properties"]["depth"]["default"] is None
    assert catalog["get_function_calls"]["properties"]["program_id"]["default"] is None

    reply = call(mcp, "get_function_analysis", address="overlay:42", program_id="selected",
                 include_pseudocode=True, reference_limit=17)
    assert reply["function"]["address"] == "overlay:42"
    method, endpoint, params = fake_backend.requests[-1]
    assert (method, endpoint) == ("GET", "/function_analysis")
    assert params["address"] == "overlay:42" and params["program_id"] == "selected"
    assert params["include_pseudocode"] == "true" and params["reference_limit"] == "17"

    call(mcp, "get_function_calls", address="overlay:42", offset=6, limit=2)
    assert fake_backend.requests[-1][2] == {
        "address": "overlay:42", "direction": "both", "offset": "6", "limit": "2",
    }
    call(mcp, "get_function_calls", address="overlay:42", depth=2, node_limit=7)
    assert fake_backend.requests[-1][2]["depth"] == "2"
    assert fake_backend.requests[-1][2]["node_limit"] == "7"
