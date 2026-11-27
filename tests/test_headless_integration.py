"""End-to-end tests against a real headless Ghidra. Skipped unless GHIDRA_INSTALL_DIR is set.

The extension jar is taken from GHIDRA_MCP_EXTENSION_JAR or extension/build/libs/GhidraMCP.jar
(build it with `gradle` in extension/ first).
"""

import asyncio
import json

import pytest
import requests
from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp.backend import BackendError, GhidraBackend
from ghidra_mcp.server import create_server
from integration_support import FIXTURES, INSTALL, JAR, call, functions, mcp_call, mcp_session, transaction

pytestmark = pytest.mark.ghidra

BINARIES = {"elf": "sample_x86_64.elf", "pe": "sample_x86_64.exe"}


@pytest.fixture(scope="module", params=sorted(BINARIES))
def analyzed_sample(request):
    from ghidra_mcp.backend import DeferredBackend
    from ghidra_mcp.headless import HeadlessOptions, HeadlessSession

    backend = DeferredBackend(5, 120, wait_timeout=1)
    session = HeadlessSession(
        HeadlessOptions(
            binary=FIXTURES / BINARIES[request.param],
            ghidra_install_dir=INSTALL,
            extension_jar=JAR,
        ),
        backend,
    )
    session.start()
    session.load()
    try:
        yield request.param, backend, create_server(backend, capabilities=set()), session._program
    finally:
        session.close()


@pytest.fixture
def headless(analyzed_sample):
    return analyzed_sample[:3]


def test_program_info(headless):
    kind, _, mcp = headless
    info = call(mcp, "get_program_info")
    assert info["name"] == BINARIES[kind]
    assert info["language_id"] == "x86:LE:64:default"
    expected_format = "Executable and Linking Format (ELF)" if kind == "elf" else "Portable Executable (PE)"
    assert info["executable_format"] == expected_format
    assert info["function_count"] > 0
    assert info["function_count"] == call(mcp, "list_functions", limit=1)["total"]
    imports = call(mcp, "list_imports")["items"]
    assert {i["namespace"] for i in imports if i["namespace"]} <= set(call(mcp, "list_namespaces")["items"])
    assert info["sha256"]


def test_list_functions_pagination_and_filter(headless):
    _, _, mcp = headless
    first = call(mcp, "list_functions", limit=2)
    assert len(first["items"]) == 2 and first["has_more"]
    second = call(mcp, "list_functions", offset=2, limit=2)
    assert first["items"][0] != second["items"][0]
    found = call(mcp, "list_functions", filter="NUMBERS")
    assert {f["name"] for f in found["items"]} >= {"add_numbers", "mul_numbers"}


def test_handoff_detects_project_byte_patch(analyzed_sample):
    import jpype
    _, backend, mcp, program = analyzed_sample
    address = call(mcp, "list_strings", limit=1)["items"][0]["address"]
    pid = backend.get("programs")["default_program_id"]
    note = call(mcp, "create_finding", address=address, title="Anchor", body="Byte observation", author="test")
    manifest = call(mcp, "create_handoff", program_id=pid, finding_ids=[note["id"]],
                    observation="Read memory", open_question="Persisted?", next_check="Verify anchor")
    at = program.getAddressFactory().getAddress(address)
    memory = program.getMemory()
    prior = int(memory.getByte(at))
    try:
        with transaction(program, "Patch fixture byte"):
            memory.setByte(at, jpype.JByte(prior ^ 1))
        checked = call(mcp, "resume_handoff", manifest=manifest, program_id=pid)
        assert checked["status"] == "needs_review"
        assert checked["checks"][0]["current"]["anchors"][0]["bytes_sha256"] != manifest["findings"][0]["anchors"][0]["bytes_sha256"]
    finally:
        with transaction(program, "Restore fixture byte"):
            memory.setByte(at, jpype.JByte(prior))


def test_decompile_by_name_and_address(headless):
    _, _, mcp = headless
    by_name = call(mcp, "decompile_function", name="compute")
    assert "add_numbers" in by_name["code"] and "mul_numbers" in by_name["code"]
    by_addr = call(mcp, "decompile_function_by_address", address=by_name["function"]["address"])
    assert by_addr["function"] == by_name["function"]


def test_disassembly_stays_inside_function_body(headless):
    _, _, mcp = headless
    fns = functions(mcp)
    info = call(mcp, "get_function_by_address", address=fns["add_numbers"])
    lines = call(mcp, "disassemble_function", address=fns["add_numbers"])["items"]
    assert lines
    start, end = int(info["body_start"], 16), int(info["body_end"], 16)
    assert all(start <= int(line["address"], 16) <= end for line in lines)
    assert "RET" in lines[-1]["instruction"]


def test_function_calls(headless):
    _, _, mcp = headless
    fns = functions(mcp)
    calls = call(mcp, "get_function_calls", address=fns["compute"])
    callee_names = {c["name"] for c in calls["callees"]["items"]}
    assert {"add_numbers", "mul_numbers"} <= callee_names
    callers = call(mcp, "get_function_calls", address=fns["add_numbers"], direction="callers")
    assert callers["callees"] is None
    assert "compute" in {c["caller"]["name"] for c in callers["callers"]["items"] if c["caller"]}
    with pytest.raises(ToolError, match="callees"):
        asyncio.run(mcp.call_tool("get_function_calls", {"address": fns["compute"], "direction": "up"}))


def test_strings_and_read_memory(headless):
    _, _, mcp = headless
    strings = call(mcp, "list_strings", filter="fixture-secret")["items"]
    assert strings
    secret = strings[0]
    mem = call(mcp, "read_memory", address=secret["address"], length=9)
    assert mem["ascii"] == "GhidraMCP"
    assert mem["gaps"] == []


def test_read_memory_reports_unmapped_and_limits(headless):
    _, _, mcp = headless
    mem = call(mcp, "read_memory", address="0x0", length=4)
    assert mem["hex"] == "?? ?? ?? ??"
    assert mem["gaps"][0]["reason"] == "unmapped"
    with pytest.raises(ToolError, match="INVALID_PARAMETER"):
        asyncio.run(mcp.call_tool("read_memory", {"address": "0x0", "length": 5000}))


def test_errors_are_tool_errors(headless):
    _, _, mcp = headless
    with pytest.raises(ToolError, match="BAD_ADDRESS"):
        asyncio.run(mcp.call_tool("decompile_function_by_address", {"address": "not-an-address"}))
    with pytest.raises(ToolError, match="FUNCTION_NOT_FOUND"):
        asyncio.run(mcp.call_tool("rename_function", {"old_name": "does_not_exist", "new_name": "x"}))


def test_rename_and_annotate_round_trip(headless):
    _, _, mcp = headless
    fns = functions(mcp)

    renamed = call(mcp, "rename_function_by_address", function_address=fns["mul_numbers"], new_name="multiply")
    assert renamed == {"address": fns["mul_numbers"], "old_name": "mul_numbers", "new_name": "multiply"}
    assert call(mcp, "get_function_by_address", address=fns["mul_numbers"])["name"] == "multiply"
    call(mcp, "rename_function", old_name="multiply", new_name="mul_numbers")

    proto = call(mcp, "set_function_prototype", function_address=fns["add_numbers"],
                 prototype="int add_numbers(int a, int b)")
    assert proto["signature"] == "int add_numbers(int a, int b)"
    proto = call(mcp, "set_function_prototype", function_address=fns["add_numbers"],
                 prototype="int add_ints(int a, int b)")
    assert proto["function"]["name"] == "add_ints"
    call(mcp, "rename_function_by_address", function_address=fns["add_numbers"], new_name="add_numbers")

    var = call(mcp, "rename_variable", function_address=fns["checksum"], old_name="param_1", new_name="buf")
    assert var["new_name"] == "buf"
    typed = call(mcp, "set_local_variable_type", function_address=fns["checksum"],
                 variable_name="buf", new_type="uchar *")
    assert typed["new_type"] == "uchar *"
    assert "uchar *buf" in call(mcp, "decompile_function", name="checksum")["code"]

    comment = call(mcp, "set_disassembly_comment", address=fns["add_numbers"], comment="adds two ints")
    assert comment["comment"] == "adds two ints"
    lines = call(mcp, "disassemble_function", address=fns["add_numbers"])["items"]
    assert lines[0]["comment"] == "adds two ints"
    cleared = call(mcp, "set_disassembly_comment", address=fns["add_numbers"], comment="")
    assert cleared["comment"] is None


def test_unknown_type_is_rejected(headless):
    _, _, mcp = headless
    fns = functions(mcp)
    with pytest.raises(ToolError, match="NOT_FOUND"):
        asyncio.run(mcp.call_tool("set_local_variable_type", {
            "function_address": fns["checksum"], "variable_name": "param_2", "new_type": "NoSuchType_t"}))


def test_backend_rejects_browser_and_rebinding_requests(headless):
    _, backend, _ = headless
    url = backend.base_url + "health"
    with requests.Session() as s:
        s.trust_env = False
        assert s.get(url).json()["data"]["mode"] == "headless"
        assert s.get(url, headers={"Origin": "http://evil.example"}).status_code == 403
        assert s.get(url, headers={"Host": "evil.example"}).status_code == 403
        assert s.get(backend.base_url + "rename_data").status_code == 405
        assert s.get(backend.base_url + "nope").json()["error"]["code"] == "UNKNOWN_ENDPOINT"


def test_bounded_analysis_and_call_traversal(headless):
    _, _, mcp = headless
    address = functions(mcp)["compute"]
    summary = call(mcp, "get_function_analysis", address=address, include_pseudocode=True,
                   range_limit=1, call_limit=1, code_limit=24)
    assert summary["function"]["address"] == address
    assert summary["body_ranges"]
    assert len(summary["callees"]["items"]) == 1 and summary["callees"]["has_more"]
    assert summary["pseudocode"]["truncated"]
    assert len(summary["pseudocode"]["code"]) <= 24

    legacy = call(mcp, "get_function_calls", address=address)
    assert set(legacy) == {"function", "callers", "callees"}
    traversed = call(mcp, "get_function_calls", address=address, direction="callees",
                     depth=2, node_limit=1, limit=1)
    assert traversed["callees"]["has_more"]
    assert len(traversed["graph"]["nodes"]) == 1
    assert any(item["reason"] == "node_limit" for item in traversed["graph"]["frontier"])

    checksum = functions(mcp)["checksum"]
    cfg = call(mcp, "get_function_cfg", address=checksum)
    assert any(edge["kind"] == "conditional" and edge["instruction"] for edge in cfg["edges"])
    assert any(edge["kind"] == "fallthrough" for edge in cfg["edges"])
    limited = call(mcp, "get_function_cfg", address=checksum, block_limit=1, edge_limit=1)
    assert len(limited["blocks"]) == 1 and limited["blocks_truncated"]
    assert len(limited["edges"]) <= 1 and limited["edges_truncated"]


def test_failed_decompilation_preserves_listing_response(analyzed_sample):
    _, _, mcp, program = analyzed_sample
    externals = program.getFunctionManager().getExternalFunctions()
    assert externals.hasNext()
    external = externals.next()
    address = str(external.getEntryPoint())
    summary = call(mcp, "get_function_analysis", address=address, include_pseudocode=True)
    assert summary["function"]["is_external"]
    assert summary["pseudocode"]["status"] in {"failed", "unavailable"}
    assert summary["pseudocode"]["code"] is None
    assert summary["callees"]["items"] == []
    cfg = call(mcp, "get_function_cfg", address=address)
    assert cfg["blocks"] == []


def test_stack_storage_and_high_pcode_merge(analyzed_sample):
    from jpype import JClass

    _, _, mcp, program = analyzed_sample
    address = functions(mcp)["checksum"]
    manager = program.getFunctionManager()
    function = manager.getFunctionAt(program.getAddressFactory().getAddress(address))
    with transaction(program, "Add disposable stack slot"):
        function.getStackFrame().createVariable(
            "reviewed_stack_slot", -64, JClass("ghidra.program.model.data.DWordDataType").dataType,
            JClass("ghidra.program.model.symbol.SourceType").USER_DEFINED,
        )

    layout = call(mcp, "get_stack_frame", address=address, include_inferred=True)
    slot = next(item for item in layout["defined"] if item["name"] == "reviewed_stack_slot")
    assert slot["offset"] == -64 and slot["size"] == 4
    assert slot["provenance"] != "decompiler" and slot["storage"]
    assert all(item["provenance"] == "decompiler" for item in layout["inferred"])

    function_info = call(mcp, "get_function_by_address", address=address)
    bounds = {"start": address, "end": function_info["body_end"]}
    raw = call(mcp, "get_pcode", **bounds, view="raw", limit=1)["operations"]
    assert len(raw["items"]) == 1 and raw["has_more"]
    second = call(mcp, "get_pcode", **bounds, view="raw", offset=1, limit=1)["operations"]
    assert second["items"][0]["id"] != raw["items"][0]["id"]
    high = call(mcp, "get_pcode", **bounds, view="high")["operations"]
    merge = next(op for op in high["items"] if op["opcode"] == "MULTIEQUAL")
    trace = call(mcp, "trace_value", function_address=address, operation=merge["id"])
    root = trace["nodes"][trace["root"]]
    assert root["merge"] and root["instruction"] == merge["address"]
    assert len(root["inputs"]) >= 2
    limited = call(mcp, "trace_value", function_address=address, operation=merge["id"], node_limit=1)
    assert len(limited["nodes"]) == 1 and "node_limit" in limited["limits"]


def test_masked_byte_search_round_trips_overlay_addresses(analyzed_sample):
    from jpype import JClass

    _, _, mcp, program = analyzed_sample
    default_address = functions(mcp)["compute"]
    address = program.getAddressFactory().getAddress(default_address)
    with transaction(program, "Install test overlay bytes"):
        block = program.getMemory().createInitializedBlock(
            "phase8_overlay", address, JClass("java.io.ByteArrayInputStream")(b"ZZZZ"),
            4, JClass("ghidra.util.task.TaskMonitor").DUMMY, True,
        )
    start = block.getStart()
    results = call(mcp, "find_bytes", block="phase8_overlay", pattern="5a 00",
                   mask="ff 00", limit=2)
    assert [match["address"] for match in results["matches"]] == [str(start), str(start.add(1))]
    assert all(match["bytes"] == "5a 5a" for match in results["matches"])
    assert results["truncated"]
    by_range = call(mcp, "find_bytes", start=str(start), end=str(start.add(7)),
                    pattern="5a 5a")
    assert len(by_range["matches"]) == 3 and by_range["skipped_bytes"] == 4
    for parameters in (
        {"start": default_address, "end": str(start), "pattern": "5a"},
        {"block": "phase8_overlay", "pattern": "5a", "mask": "ff 00"},
        {"start": "0x0", "end": "0x2000000", "pattern": "5a"},
    ):
        with pytest.raises(ToolError, match="INVALID_PARAMETER"):
            call(mcp, "find_bytes", **parameters)


@pytest.fixture
def policy_backend(analyzed_sample):
    from jpype import JClass

    program = analyzed_sample[3]
    system = JClass("java.lang.System")
    servers = []

    def start(policy):
        key = "ghidra.mcp.writePolicy"
        previous = system.setProperty(key, policy)
        try:
            provider = JClass("com.lauriewired.ghidramcp.headless.HeadlessProgramProvider")(program)
            server = JClass("com.lauriewired.ghidramcp.http.BackendHttpServer")(provider)
            server.start(0)
            servers.append(server)
            return GhidraBackend(f"http://127.0.0.1:{server.getPort()}")
        finally:
            if previous is None:
                system.clearProperty(key)
            else:
                system.setProperty(key, previous)

    yield start
    for server in servers:
        server.stop()


@pytest.mark.parametrize("policy,error", [("read_only", "READ_ONLY"), ("review", "REVIEW_REQUIRED")])
def test_write_policy_applies_to_direct_http_and_mcp(headless, policy_backend, policy, error):
    _, _, original = headless
    address = functions(original)["compute"]
    backend = policy_backend(policy)
    assert backend.health()["write_policy"] == policy
    mcp = create_server(backend, write_policy=policy)
    names = {item.name for item in asyncio.run(mcp.list_tools())}
    assert "set_decompiler_comment" not in names
    assert ("preview_edits" in names) == (policy == "review")
    with pytest.raises(BackendError, match=error):
        backend.post("set_decompiler_comment", address=address, comment="blocked")
    edits = [{"operation": "set_decompiler_comment", "address": address, "comment": "reviewed"}]
    if policy == "read_only":
        with pytest.raises(BackendError, match="READ_ONLY"):
            backend.post("preview_edits", operations=json.dumps(edits))
        finding = call(mcp, "create_finding", address=address, title="Sidecar note",
                       author="analyst", body="Program database remained read-only")
        assert call(mcp, "get_finding", id=finding["id"])["address"] == address
    else:
        preview = call(mcp, "preview_edits", operations=edits)
        assert call(mcp, "apply_edits", preview_id=preview["preview_id"])["needs_save"]
        with pytest.raises(ToolError, match="NOT_FOUND"):
            call(mcp, "apply_edits", preview_id=preview["preview_id"])


def test_stale_preview_and_batch_failure_roll_back(headless):
    _, backend, mcp = headless
    address = functions(mcp)["compute"]
    write_comment = {"operation": "set_disassembly_comment", "address": address, "comment": "pending"}
    preview = call(mcp, "preview_edits", operations=[write_comment])
    backend.post("set_disassembly_comment", address=address, comment="new revision")
    with pytest.raises(ToolError, match="STALE_PREVIEW"):
        call(mcp, "apply_edits", preview_id=preview["preview_id"])

    # The function is valid at preview time, but Ghidra rejects a name containing a NUL on apply.
    rename = {"operation": "rename_function_by_address", "function_address": address, "new_name": "bad\u0000name"}
    batch = call(mcp, "preview_edits", operations=[write_comment, rename])
    with pytest.raises(ToolError, match="INVALID_PARAMETER|OPERATION_FAILED"):
        call(mcp, "apply_edits", preview_id=batch["preview_id"])
    assert call(mcp, "get_function_by_address", address=address)["name"] == "compute"
    disassembly = call(mcp, "disassemble_function", address=address, limit=1)["items"]
    assert disassembly[0]["comment"] == "new revision"


def test_type_review_and_layout_conflicts(analyzed_sample):
    from jpype import JClass

    _, _, mcp, program = analyzed_sample
    field = {"name": "counter", "type": "/uint", "offset": 0, "width": 4}
    definition = {"operation": "define_struct", "name": "PhaseEightLayout", "size": 8, "fields": [field]}
    overlap = {**definition, "fields": [field, {**field, "name": "overlap", "offset": 2}]}
    with pytest.raises(ToolError, match="Overlapping field"):
        call(mcp, "preview_edits", operations=[overlap])
    enum = {"operation": "define_enum", "name": "PhaseEightMode", "size": 1,
            "values": [{"name": "READY", "value": "0x80"}]}
    physical = program.getAddressFactory().getAddress(functions(mcp)["compute"])
    with transaction(program, "Add storage for reviewed layout"):
        block = program.getMemory().createInitializedBlock(
            "phase8_data", physical, JClass("java.io.ByteArrayInputStream")(bytes(8)),
            8, JClass("ghidra.util.task.TaskMonitor").DUMMY, True,
        )
    destination = str(block.getStart())
    apply_type = {"operation": "apply_data_type", "address": destination, "type": "/PhaseEightLayout"}
    preview = call(mcp, "preview_edits", operations=[definition, enum, apply_type])
    assert preview["changes"][2]["before"] is None
    applied = call(mcp, "apply_edits", preview_id=preview["preview_id"])
    assert applied["results"][2]["new_type"] == "/PhaseEightLayout"
    stored = program.getListing().getDefinedDataAt(block.getStart())
    assert str(stored.getDataType().getPathName()) == "/PhaseEightLayout"
    details = call(mcp, "get_data_type", path="/PhaseEightLayout")
    assert details["type"]["size"] == 8 and details["fields"][0]["offset"] == 0
    assert call(mcp, "get_data_type", path="/PhaseEightMode")["values"] == [{"name": "READY", "value": "128"}]
    assert call(mcp, "list_data_types", filter="PhaseEight", limit=1)["has_more"]

    instruction = functions(mcp)["compute"]
    with pytest.raises(ToolError, match="overlaps.*code|overlaps instructions"):
        call(mcp, "preview_edits", operations=[{"operation": "apply_data_type", "address": instruction,
                                               "type": "/PhaseEightLayout", "replace": True}])
    with pytest.raises(ToolError, match="already exists"):
        call(mcp, "preview_edits", operations=[definition])


def test_cli_stdio_session(tmp_path):
    """The checkout CLI over real MCP stdio on Windows and POSIX."""

    async def verify():
        arguments = ["-m", "ghidra_mcp", "--headless", "--binary", str(FIXTURES / BINARIES["elf"]),
                     "--ghidra-install-dir", str(INSTALL), "--extension-jar", str(JAR),
                     "--ready-timeout", "120"]
        async with mcp_session(arguments, tmp_path / "cli.log") as session:
            names = {tool.name for tool in (await session.list_tools()).tools}
            assert "get_current_address" not in names
            assert {"get_function_analysis", "find_bytes", "list_programs"} <= names
            assert (await mcp_call(session, "get_program_info"))["name"] == BINARIES["elf"]

    asyncio.run(verify())
