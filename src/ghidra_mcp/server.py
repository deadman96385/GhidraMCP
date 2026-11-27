"""MCP tool definitions."""

from __future__ import annotations

import json
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp import artifacts as external_evidence, comparison, handoffs, inventory, capabilities as session_caps
from ghidra_mcp.backend import BackendError, GhidraBackend

CAP_GUI_CONTEXT = "gui_context"

DIRECT_EDIT_TOOLS = (
    "rename_function_by_address", "rename_function", "rename_data", "rename_variable",
    "set_function_prototype", "set_local_variable_type",
    "set_decompiler_comment", "set_disassembly_comment",
)

GUI_ONLY_TOOLS = ("get_current_address", "get_current_function")

INSTRUCTIONS = """\
Tools for reverse engineering the program open in Ghidra. Call get_program_info first to confirm
which binary you are working on. Addresses are hex strings such as "0x401000". List tools are
paginated: pass offset/limit and check has_more. Prefer the address-based tools for modifications,
since function names can be ambiguous.
"""

Result = dict[str, Any]


def create_server(
    backend: GhidraBackend,
    host: str = "127.0.0.1",
    port: int = 8081,
    capabilities: set[str] | None = None,
    write_policy: str | None = None,
) -> FastMCP:
    """Builds the MCP server.

    `capabilities` comes from the backend's /health. When it is None (backend not reachable at
    startup) every tool is registered.
    """
    mcp = FastMCP("ghidra-mcp", instructions=INSTRUCTIONS, host=host, port=port)
    gui_context = capabilities is None or CAP_GUI_CONTEXT in capabilities

    def call(method: str, endpoint: str, **params: Any) -> Any:
        if params.get("program_id") is None:
            params.pop("program_id", None)
        try:
            return backend.request(method, endpoint, params)
        except BackendError as e:
            raise ToolError(str(e)) from e

    def get(endpoint: str, **params: Any) -> Any:
        return call("GET", endpoint, **params)

    def post(endpoint: str, **params: Any) -> Any:
        return call("POST", endpoint, **params)

    @mcp.tool()
    async def get_session_capabilities(program_id: str | None = None, detailed: bool = False) -> Result:
        """Report selected backend state, policy and usable tools. Request detailed for names."""
        names = [tool.name for tool in await mcp.list_tools()]
        return session_caps.describe(backend, names, program_id, detailed, DIRECT_EDIT_TOOLS, GUI_ONLY_TOOLS)

    @mcp.tool()
    def create_handoff(program_id: str, finding_ids: list[str], observation: str,
                       open_question: str, next_check: str) -> Result:
        """Capture import identity, findings, live anchor bytes and the next question."""
        return handoffs.create(backend, program_id, finding_ids, observation, open_question, next_check)

    @mcp.tool()
    def resume_handoff(manifest: Result, program_id: str | None = None, binary_path: str | None = None,
                       artifact_paths: dict[str, str] | None = None) -> Result:
        """Resolve and verify a handoff in this client. Return fresh target and per-finding results."""
        return handoffs.resume(backend, manifest, program_id, binary_path, artifact_paths)

    @mcp.tool()
    def start_function_inventory(program_id: str | None = None, addresses: list[str] | None = None,
                                 block: str | None = None, include_thunks: bool = False,
                                 code_only: bool = True, include_code: bool = False) -> Result:
        """Freeze an address-ordered selection and reviewed-function count for resumable export."""
        return inventory.start(backend, program_id, addresses, block, include_thunks, code_only, include_code)

    @mcp.tool()
    def continue_function_inventory(inventory_id: str, cursor: str, limit: int = 5,
                                    program_id: str | None = None) -> Result:
        """Process or replay a bounded page, verifying program and selection before continuing."""
        return inventory.advance(backend, inventory_id, cursor, limit, program_id)

    @mcp.tool()
    def get_function_inventory(inventory_id: str, offset: int = 0, limit: int = 25) -> Result:
        """Inspect persisted inventory totals and committed entries, including stale inventories."""
        return inventory.inspect(inventory_id, offset, limit)

    # ---- Program ---------------------------------------------------------------------------

    @mcp.tool()
    def get_program_info(program_id: str | None = None) -> Result:
        """Identify the target program: name, format, language/architecture, compiler spec,
        image base, address range, size, entry points, and hashes."""
        return get("program_info", program_id=program_id)

    @mcp.tool()
    def list_programs() -> Result:
        """List live program IDs and the default target. Use a program ID to pin a tool call."""
        return get("programs")

    @mcp.tool()
    def compare_functions(
        reference_program_id: str, reference_address: str, target_program_id: str,
        target_address: str, limit: int = 100,
    ) -> Result:
        """Compare explicitly selected functions across two programs. Return changed constants,
        strings, call sites and listing control flow with addresses in the relevant programs."""
        return comparison.compare_functions(
            get, reference_program_id, reference_address, target_program_id, target_address, limit,
        )

    @mcp.tool()
    def import_function_matches(
        reference_program_id: str, target_program_id: str, export: Result,
    ) -> Result:
        """Validate an existing matcher export against two live programs. The format is
        ghidramcp.function-matches.v1 with reference_sha256, target_sha256 and matches.
        Each match has reference_address and target_address, with optional confidence and
        evidence. Stale and ambiguous pairs are reported for review."""
        return comparison.import_matches(get, post, reference_program_id, target_program_id, export)

    if write_policy != "read_only":

        @mcp.tool()
        def preview_annotation_transfer(
            reference_program_id: str, reference_address: str, target_program_id: str,
            target_address: str, reference_sha256: str, target_sha256: str,
            names: bool = True, types: bool = True, comments: bool = True,
        ) -> Result:
            """Preview selected annotations from an explicit reference function. Confirm the two
            binary hashes and function entries first. The preview can be applied to the target
            program with apply_edits."""
            return comparison.preview_transfer(
                get, post, reference_program_id, reference_address, target_program_id,
                target_address, reference_sha256, target_sha256, names, types, comments,
            )

    # ---- Listings --------------------------------------------------------------------------

    @mcp.tool()
    def list_functions(
        offset: int = 0, limit: int = 100, filter: str | None = None,
        program_id: str | None = None,
    ) -> Result:
        """List functions (name and entry address), optionally filtered by a case-insensitive
        substring of the name."""
        return get("functions", program_id=program_id, offset=offset, limit=limit, filter=filter)

    @mcp.tool()
    def list_methods(offset: int = 0, limit: int = 100, program_id: str | None = None) -> list[str]:
        """Deprecated: use list_functions. Lists function names only."""
        page = get("functions", program_id=program_id, offset=offset, limit=limit)
        return [f["name"] for f in page["items"]]

    @mcp.tool()
    def search_functions_by_name(
        query: str, offset: int = 0, limit: int = 100,
        program_id: str | None = None,
    ) -> Result:
        """Search for functions whose name contains the given substring (case-insensitive)."""
        if not query:
            raise ToolError("[MISSING_PARAMETER] query is required")
        return get("functions", program_id=program_id, offset=offset, limit=limit, filter=query)

    @mcp.tool()
    def list_classes(offset: int = 0, limit: int = 100, program_id: str | None = None) -> Result:
        """List class namespaces (fully qualified names)."""
        return get("classes", program_id=program_id, offset=offset, limit=limit)

    @mcp.tool()
    def list_namespaces(offset: int = 0, limit: int = 100, program_id: str | None = None) -> Result:
        """List all non-global namespaces (fully qualified names)."""
        return get("namespaces", program_id=program_id, offset=offset, limit=limit)

    @mcp.tool()
    def list_segments(offset: int = 0, limit: int = 100, program_id: str | None = None) -> Result:
        """List memory blocks with address range, size, and permissions."""
        return get("segments", program_id=program_id, offset=offset, limit=limit)

    @mcp.tool()
    def list_imports(offset: int = 0, limit: int = 100, program_id: str | None = None) -> Result:
        """List imported (external) symbols and their libraries."""
        return get("imports", program_id=program_id, offset=offset, limit=limit)

    @mcp.tool()
    def list_exports(offset: int = 0, limit: int = 100, program_id: str | None = None) -> Result:
        """List exported symbols / entry points."""
        return get("exports", program_id=program_id, offset=offset, limit=limit)

    @mcp.tool()
    def list_data_items(offset: int = 0, limit: int = 100, program_id: str | None = None) -> Result:
        """List defined data with address, label, type, and value."""
        return get("data", program_id=program_id, offset=offset, limit=limit)

    @mcp.tool()
    def list_strings(
        offset: int = 0, limit: int = 200, filter: str | None = None,
        program_id: str | None = None,
    ) -> Result:
        """List defined strings with their addresses, optionally filtered by a case-insensitive
        substring of the content."""
        return get("strings", program_id=program_id, offset=offset, limit=limit, filter=filter)

    # ---- Functions -------------------------------------------------------------------------

    @mcp.tool()
    def get_function_by_address(address: str, program_id: str | None = None) -> Result:
        """Get the function at or containing an address: name, signature, body range,
        calling convention."""
        return get("function", program_id=program_id, address=address)

    if gui_context:

        @mcp.tool()
        def get_current_address(program_id: str | None = None) -> Result:
            """Get the address currently selected in the Ghidra GUI listing."""
            return get("current_address", program_id=program_id)

        @mcp.tool()
        def get_current_function(program_id: str | None = None) -> Result:
            """Get the function containing the address currently selected in the Ghidra GUI."""
            return get("current_function", program_id=program_id)

    @mcp.tool()
    def decompile_function(name: str, program_id: str | None = None) -> Result:
        """Decompile a function by name and return C pseudocode. Fails if the name is ambiguous;
        use decompile_function_by_address in that case."""
        return get("decompile", program_id=program_id, name=name)

    @mcp.tool()
    def decompile_function_by_address(address: str, program_id: str | None = None) -> Result:
        """Decompile the function at or containing an address and return C pseudocode."""
        return get("decompile_function", program_id=program_id, address=address)

    @mcp.tool()
    def disassemble_function(
        address: str, offset: int = 0, limit: int = 500,
        program_id: str | None = None,
    ) -> Result:
        """Disassemble the instructions in a function's body (address, bytes, instruction,
        end-of-line comment)."""
        return get("disassemble_function", program_id=program_id, address=address, offset=offset, limit=limit)

    @mcp.tool()
    def get_function_analysis(
        address: str, include_pseudocode: bool = False, range_limit: int = 100,
        call_limit: int = 100, reference_limit: int = 100, code_limit: int = 20000,
        program_id: str | None = None,
    ) -> Result:
        """Summarize a function's body, signature, call sites, referenced data, and strings.
        Request pseudocode to include the decompiler output and diagnostics."""
        return get("function_analysis", program_id=program_id, address=address, include_pseudocode=str(include_pseudocode).lower(),
                   range_limit=range_limit, call_limit=call_limit,
                   reference_limit=reference_limit, code_limit=code_limit)

    @mcp.tool()
    def get_function_cfg(
        address: str, block_limit: int = 256, edge_limit: int = 512,
        program_id: str | None = None,
    ) -> Result:
        """Return listing basic blocks and typed edges with the originating instruction."""
        return get("function_cfg", program_id=program_id, address=address, block_limit=block_limit, edge_limit=edge_limit)

    @mcp.tool()
    def find_bytes(
        pattern: str, mask: str | None = None, start: str | None = None,
        end: str | None = None, block: str | None = None, limit: int = 100,
        program_id: str | None = None,
    ) -> Result:
        """Search an inclusive address range or named block for hex bytes. Mask bits set to zero
        are ignored. Finds overlapping matches and skips uninitialized or unmapped bytes."""
        return get("find_bytes", program_id=program_id, pattern=pattern, mask=mask, start=start, end=end, block=block, limit=limit)

    # ---- References ------------------------------------------------------------------------

    @mcp.tool()
    def get_xrefs_to(
        address: str, offset: int = 0, limit: int = 100,
        program_id: str | None = None,
    ) -> Result:
        """List references to an address, with the function each reference comes from."""
        return get("xrefs_to", program_id=program_id, address=address, offset=offset, limit=limit)

    @mcp.tool()
    def get_xrefs_from(
        address: str, offset: int = 0, limit: int = 100,
        program_id: str | None = None,
    ) -> Result:
        """List references from a single instruction or data address."""
        return get("xrefs_from", program_id=program_id, address=address, offset=offset, limit=limit)

    @mcp.tool()
    def get_function_xrefs(
        name: str | None = None, address: str | None = None, offset: int = 0, limit: int = 100,
        program_id: str | None = None,
    ) -> Result:
        """List references to a function's entry point, by name or (preferably) address."""
        if not name and not address:
            raise ToolError("[MISSING_PARAMETER] name or address is required")
        return get("function_xrefs", program_id=program_id, name=name, address=address, offset=offset, limit=limit)

    @mcp.tool()
    def get_function_calls(
        address: str,
        direction: Literal["both", "callers", "callees"] = "both",
        offset: int = 0,
        limit: int = 100,
        depth: int | None = None,
        node_limit: int | None = None,
        program_id: str | None = None,
    ) -> Result:
        """Return one-hop call sites with independent caller and callee pages. Supply depth
        (1â€“8) or node_limit (1â€“256) to include a bounded traversal and its unexpanded frontier."""
        params: Result = dict(address=address, direction=direction, offset=offset, limit=limit)
        if depth is not None:
            params["depth"] = depth
        if node_limit is not None:
            params["node_limit"] = node_limit
        return get("function_calls", program_id=program_id, **params)

    @mcp.tool()
    def get_stack_frame(
        address: str, include_inferred: bool = False, limit: int = 100,
        program_id: str | None = None,
    ) -> Result:
        """Show database-defined stack slots and optionally decompiler-inferred stack storage."""
        return get("stack_frame", program_id=program_id, address=address, include_inferred=str(include_inferred).lower(),
                   limit=limit)

    @mcp.tool()
    def get_pcode(
        start: str, end: str | None = None, view: Literal["raw", "high"] = "raw",
        offset: int = 0, limit: int = 100,
        program_id: str | None = None,
    ) -> Result:
        """Read instruction or high P-code in an inclusive address range. Use high operation IDs
        with trace_value or infer_struct_fields within the same function."""
        return get("pcode", program_id=program_id, start=start, end=end, view=view, offset=offset, limit=limit)

    @mcp.tool()
    def trace_value(
        function_address: str, operation: str, operand: str = "output",
        depth: int = 16, node_limit: int = 250, time_ms: int = 1000,
        program_id: str | None = None,
    ) -> Result:
        """Trace a high P-code output or zero-based input backward within a function.
        Returns instruction evidence, merge inputs, and reasons for stopping."""
        return get("trace_value", program_id=program_id, function_address=function_address, operation=operation,
                   operand=operand, depth=depth, node_limit=node_limit, time_ms=time_ms)

    @mcp.tool()
    def infer_struct_fields(
        function_address: str, operation: str, operand: str = "output",
        depth: int = 16, node_limit: int = 250, time_ms: int = 1000,
        program_id: str | None = None,
    ) -> Result:
        """Infer candidate field offsets and widths from reads and writes through a selected
        high P-code pointer. Returns observations without changing Ghidra data types."""
        return get("infer_struct_fields", program_id=program_id, function_address=function_address, operation=operation,
                   operand=operand, depth=depth, node_limit=node_limit, time_ms=time_ms)

    # ---- Memory ----------------------------------------------------------------------------

    @mcp.tool()
    def read_memory(address: str, length: int = 64, program_id: str | None = None) -> Result:
        """Read up to 4096 bytes of program memory as hex and ASCII. Unmapped or uninitialized
        bytes are shown as '??' and listed in `gaps`."""
        return get("read_memory", program_id=program_id, address=address, length=length)

    @mcp.tool()
    def list_data_types(
        filter: str | None = None, offset: int = 0, limit: int = 100,
        program_id: str | None = None,
    ) -> Result:
        """List program data types with paths, kinds, and sizes."""
        return get("data_types", program_id=program_id, filter=filter, offset=offset, limit=limit)

    @mcp.tool()
    def get_data_type(path: str, program_id: str | None = None) -> Result:
        """Inspect a full data type path, including declared fields or enum members."""
        return get("data_type", program_id=program_id, path=path)

    if write_policy != "read_only":

        @mcp.tool()
        def preview_edits(operations: list[Result], program_id: str | None = None) -> Result:
            """Review a batch before applying it. Each object names an operation and its arguments.
            Supports existing rename, prototype, local type and comment operations, define_struct
            (name, category, size, fields with offset/width/name/type), define_enum (name, category,
            size, values with name/value strings), and apply_data_type (address, type). Use replace
            only to explicitly replace a compatible existing definition or exact data range."""
            return post("preview_edits", program_id=program_id, operations=json.dumps(operations, ensure_ascii=False))

        @mcp.tool()
        def apply_edits(preview_id: str, program_id: str | None = None) -> Result:
            """Approve and apply a reviewed batch to its original program in a single transaction."""
            return post("apply_edits", program_id=program_id, preview_id=preview_id)

        @mcp.tool()
        def discard_edits(preview_id: str, program_id: str | None = None) -> Result:
            """Discard an unapplied edit preview."""
            return post("discard_edits", program_id=program_id, preview_id=preview_id)

    @mcp.tool()
    def create_finding(
        address: str, title: str, body: str, author: str,
        evidence: list[dict[str, str]] | None = None,
        program_id: str | None = None, artifacts: list[Result] | None = None,
    ) -> Result:
        """Save a finding for this binary. Each optional evidence link has an address and label."""
        return post("create_finding", program_id=program_id, address=address, title=title, body=body, author=author,
                    evidence=json.dumps(evidence, ensure_ascii=False) if evidence is not None else None,
                    artifacts=json.dumps(artifacts) if artifacts else None)

    @mcp.tool()
    def verify_finding_artifacts(id: str, artifact_paths: dict[str, str], program_id: str | None = None) -> Result:
        """Verify local mapped files against stored digests and versioned locators."""
        finding = get("finding", program_id=program_id, id=id)
        return {"id": id, "checks": external_evidence.verify(finding.get("artifacts", []), artifact_paths)}

    @mcp.tool()
    def review_finding(
        id: str, status: Literal["open", "reviewed", "rejected"], reviewer: str,
        program_id: str | None = None,
    ) -> Result:
        """Set a finding's review status without editing the Ghidra program."""
        return post("review_finding", program_id=program_id, id=id, status=status, reviewer=reviewer)

    @mcp.tool()
    def get_finding(id: str, program_id: str | None = None) -> Result:
        """Read a saved finding and its evidence addresses for the selected binary."""
        return get("finding", program_id=program_id, id=id)

    @mcp.tool()
    def search_findings(
        query: str | None = None, address: str | None = None,
        status: Literal["open", "reviewed", "rejected"] | None = None,
        offset: int = 0, limit: int = 50,
        program_id: str | None = None, legacy: bool = False,
    ) -> Result:
        """Search saved findings by literal full-text phrase, address, or review status."""
        return get("findings", program_id=program_id, query=query, address=address, status=status, offset=offset, limit=limit,
                   legacy="true" if legacy else None)

    @mcp.tool()
    def export_findings(
        status: Literal["open", "reviewed", "rejected"] | None = None,
        offset: int = 0, limit: int = 50,
        program_id: str | None = None,
    ) -> Result:
        """Return a JSON Lines page with evidence provenance for this binary."""
        return get("export_findings", program_id=program_id, status=status, offset=offset, limit=limit)

    # ---- Modifications ---------------------------------------------------------------------

    @mcp.tool()
    def rename_function_by_address(
        function_address: str, new_name: str,
        program_id: str | None = None,
    ) -> Result:
        """Rename the function at or containing an address."""
        return post(
            "rename_function_by_address", program_id=program_id, function_address=function_address, new_name=new_name
        )

    @mcp.tool()
    def rename_function(old_name: str, new_name: str, program_id: str | None = None) -> Result:
        """Rename a function by its current name. Fails if the name is ambiguous; prefer
        rename_function_by_address."""
        return post("rename_function", program_id=program_id, old_name=old_name, new_name=new_name)

    @mcp.tool()
    def rename_data(address: str, new_name: str, program_id: str | None = None) -> Result:
        """Rename the label of defined data (or an existing symbol) at an address."""
        return post("rename_data", program_id=program_id, address=address, new_name=new_name)

    @mcp.tool()
    def rename_variable(
        old_name: str,
        new_name: str,
        function_address: str | None = None,
        function_name: str | None = None,
        program_id: str | None = None,
    ) -> Result:
        """Rename a local variable or parameter as shown in the decompiler. Identify the function
        by function_address (preferred) or function_name."""
        if not function_address and not function_name:
            raise ToolError("[MISSING_PARAMETER] function_address or function_name is required")
        return post(
            "rename_variable", program_id=program_id,
            function_address=function_address,
            function_name=function_name,
            old_name=old_name,
            new_name=new_name,
        )

    @mcp.tool()
    def set_function_prototype(
        function_address: str, prototype: str,
        program_id: str | None = None,
    ) -> Result:
        """Set a function's signature from a C prototype, e.g. "int foo(char *buf, int len)"."""
        return post("set_function_prototype", program_id=program_id, function_address=function_address, prototype=prototype)

    @mcp.tool()
    def set_local_variable_type(
        function_address: str, variable_name: str, new_type: str,
        program_id: str | None = None,
    ) -> Result:
        """Set the data type of a decompiler variable, e.g. "char *", "DWORD", "MY_STRUCT *"."""
        return post(
            "set_local_variable_type", program_id=program_id,
            function_address=function_address,
            variable_name=variable_name,
            new_type=new_type,
        )

    @mcp.tool()
    def set_decompiler_comment(address: str, comment: str, program_id: str | None = None) -> Result:
        """Set the pre-comment at an address (shown in the decompiler). An empty comment clears
        it."""
        return post("set_decompiler_comment", program_id=program_id, address=address, comment=comment)

    @mcp.tool()
    def set_disassembly_comment(address: str, comment: str, program_id: str | None = None) -> Result:
        """Set the end-of-line comment at an address (shown in the disassembly). An empty comment
        clears it."""
        return post("set_disassembly_comment", program_id=program_id, address=address, comment=comment)

    if write_policy in {"read_only", "review"}:
        for name in DIRECT_EDIT_TOOLS:
            mcp.remove_tool(name)

    return mcp
