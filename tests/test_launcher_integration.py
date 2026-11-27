"""Run the checkout launcher over MCP stdio and reopen managed projects."""

import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from fixtures.two_builds import BRANCH, ENTRY, INDIRECT, MIXED_WIDTH, generate
from integration_support import INSTALL, ROOT, checkout_env, mcp_call, mcp_session

pytestmark = pytest.mark.ghidra


def test_legacy_launcher_lifecycle():
    run = subprocess.run([sys.executable, str(ROOT / "launcher" / "test_launcher.py")],
                         cwd=ROOT, env=checkout_env(), text=True, capture_output=True, timeout=360)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "MCP disconnect saves and releases the project" in run.stdout


async def _ready(session, program_id):
    async def poll():
        while True:
            status = await mcp_call(session, "get_binary_status", program_id=program_id)
            if status["status"] == "ready":
                return status
            assert status["status"] == "loading", status
            await asyncio.sleep(0.3)

    return await asyncio.wait_for(poll(), timeout=120)


async def _assert_error(session, tool, code, **args):
    result = await session.call_tool(tool, args)
    assert result.isError and code in result.model_dump_json(), result


def test_two_builds_compare_transfer_and_reopen(tmp_path):
    left, right, export_file = generate(tmp_path / "builds")
    export = json.loads(export_file.read_text(encoding="utf-8"))

    async def verify():
        arguments = [
            str(ROOT / "launcher" / "ghidra_launcher.py"),
            "--state-dir", str(tmp_path / "projects"), "--ghidra-server", "http://127.0.0.1:1/",
            "--ghidra-install-dir", str(INSTALL), "--java-home", str(Path(os.environ["JAVA_HOME"])),
        ]
        async with mcp_session(arguments, tmp_path / "launcher.log",
                               GHIDRA_MCP_WRITE_POLICY="review",
                               GHIDRA_MCP_FINDINGS_DB=str(tmp_path / "findings.sqlite")) as session:
            a = await mcp_call(session, "open_binary", path=str(left))
            b = await mcp_call(session, "open_binary", path=str(right), keep_open=True)
            reference_id, target_id = a["program_id"], b["program_id"]
            await asyncio.gather(_ready(session, reference_id), _ready(session, target_id))

            catalog = await mcp_call(session, "list_programs")
            live = {program["program_id"]: program for program in catalog["programs"]}
            assert set(live) == {reference_id, target_id}
            assert live[reference_id]["name"] == live[target_id]["name"] == "arithmetic.elf"
            assert catalog["default_program_id"] == target_id
            assert (await mcp_call(session, "get_program_info"))["sha256"] == export["target_sha256"]
            assert (await mcp_call(session, "get_program_info",
                                   program_id=reference_id))["sha256"] == export["reference_sha256"]

            pair = {"reference_program_id": reference_id, "target_program_id": target_id}
            match_rows = {"export": export, **pair}
            matches = await mcp_call(session, "import_function_matches", **match_rows)
            assert matches["provenance"] == export["provenance"]
            assert [row["status"] for row in matches["matches"]] == ["valid"] * len(export["matches"])
            assert matches["matches"][1]["evidence"] == export["matches"][1]["evidence"]
            invalid = {**export, "matches": [
                *export["matches"],
                {"reference_address": BRANCH, "target_address": MIXED_WIDTH},
                {"reference_address": f"{int(BRANCH, 16) + 1:08x}", "target_address": BRANCH},
            ]}
            result = await mcp_call(session, "import_function_matches", **pair, export=invalid)
            assert [row["status"] for row in result["matches"]] == [
                "valid", "ambiguous", "ambiguous", "valid", "ambiguous", "stale",
            ]
            await _assert_error(session, "import_function_matches", "BINARY_MISMATCH", **pair,
                                export={**export, "target_sha256": "0" * 64})

            function_pair = {**pair, "reference_address": BRANCH, "target_address": BRANCH}
            diff = await mcp_call(session, "compare_functions", **function_pair)
            change, = diff["constants"]["changes"]
            assert change["kind"] == "changed"
            assert change["reference"]["value"].endswith(":0x7")
            assert change["target"]["value"].endswith(":0xb")
            assert change["reference"]["address"] == change["target"]["address"]
            assert diff["cfg"]["changes"] == []
            assert all(diff[side]["function"]["address"] == BRANCH for side in ("reference", "target"))

            await _assert_unresolved_flow(session, reference_id)
            await _assert_field_conflict(session, reference_id)
            before_transfer = await mcp_call(session, "get_function_by_address", program_id=target_id,
                                             address=BRANCH)
            edits = [
                {"operation": "set_function_prototype", "function_address": BRANCH,
                 "prototype": "uint reviewed_branch(uint selector)"},
                {"operation": "set_disassembly_comment", "address": BRANCH, "comment": "reference evidence"},
            ]
            preview = await mcp_call(session, "preview_edits", program_id=reference_id, operations=edits)
            await _assert_error(session, "apply_edits", "NOT_FOUND",
                                program_id=target_id, preview_id=preview["preview_id"])
            await mcp_call(session, "apply_edits", program_id=reference_id, preview_id=preview["preview_id"])
            transfer = await mcp_call(session, "preview_annotation_transfer", **function_pair,
                                      reference_sha256=export["reference_sha256"],
                                      target_sha256=export["target_sha256"],
                                      names=False, types=True, comments=True)
            assert len(transfer["preview"]["changes"]) == 2
            applied = await mcp_call(session, "apply_edits", program_id=target_id,
                                     preview_id=transfer["preview"]["preview_id"])
            assert applied["needs_save"]

            finding = await mcp_call(session, "create_finding", program_id=target_id, address=BRANCH,
                                     title="arithmetic comparison", body="Compared return value",
                                     author="analyst", evidence=[{"address": ENTRY, "label": "entry call"}])
            await mcp_call(session, "review_finding", program_id=target_id, id=finding["id"],
                           status="reviewed", reviewer="reviewer")
            await _assert_error(session, "get_finding", "NOT_FOUND",
                                program_id=reference_id, id=finding["id"])
            closed = await mcp_call(session, "close_binary", program_id=target_id)
            assert closed["saved"]
            await _assert_error(session, "get_program_info", "PROGRAM_NOT_FOUND", program_id=target_id)
            b = await mcp_call(session, "open_binary", path=str(right), keep_open=True)
            target_id = b["program_id"]
            await _ready(session, target_id)

            typed = await mcp_call(session, "get_function_by_address", program_id=target_id, address=BRANCH)
            assert typed["name"] == before_transfer["name"]
            assert "uint selector" in typed["signature"]
            code = await mcp_call(session, "disassemble_function", program_id=target_id, address=BRANCH, limit=1)
            assert code["items"][0]["comment"] == "reference evidence"
            found = await mcp_call(session, "search_findings", program_id=target_id,
                                   query="arithmetic comparison", address=BRANCH, status="reviewed")
            assert [item["id"] for item in found["items"]] == [finding["id"]]
            exported = await mcp_call(session, "export_findings", program_id=target_id)
            evidence = json.loads(exported["jsonl"])
            assert evidence["status"] == "reviewed" and evidence["reviewer"] == "reviewer"
            assert evidence["evidence"][0]["address"] == ENTRY
            assert evidence["binary"]["sha256"] == export["target_sha256"]

            assert (await mcp_call(session, "close_binary", program_id=target_id))["saved"]
            assert (await mcp_call(session, "close_binary", program_id=reference_id))["saved"]

    asyncio.run(verify())


async def _assert_unresolved_flow(session, program_id):
    graph = await mcp_call(session, "get_function_calls", program_id=program_id, address=INDIRECT,
                           depth=2, node_limit=4)
    assert any(edge["target"] is None and not edge["direct"] for edge in graph["graph"]["edges"]), graph
    cfg = await mcp_call(session, "get_function_cfg", program_id=program_id, address=INDIRECT)
    unresolved = [edge for edge in cfg["edges"] if edge["destination_status"] == "unresolved"]
    assert {edge["kind"] for edge in unresolved} >= {"call", "jump"}, cfg
    assert all(edge["instruction"] and edge["computed"] for edge in unresolved)


async def _assert_field_conflict(session, program_id):
    info = await mcp_call(session, "get_function_by_address", program_id=program_id, address=MIXED_WIDTH)
    response = await mcp_call(session, "get_pcode", program_id=program_id, start=MIXED_WIDTH,
                              end=info["body_end"], view="high")
    loads = [op for op in response["operations"]["items"] if op["opcode"] == "LOAD"]
    assert len(loads) >= 2
    # Start from the base parameter before the offset calculation. The decompiler may emit
    # a distinct effective-address SSA value for each load even when the offset is identical.
    trace = await mcp_call(session, "trace_value", program_id=program_id,
                           function_address=MIXED_WIDTH, operation=loads[0]["id"], operand="1")
    offset = next(node for node in trace["nodes"] if node["opcode"] in {"INT_ADD", "PTRSUB", "PTRADD"})
    inferred = await mcp_call(session, "infer_struct_fields", program_id=program_id,
                              function_address=MIXED_WIDTH, operation=offset["definition"], operand="0")
    assert any(conflict["first_offset"] == conflict["second_offset"] == 4
               and {conflict["first_width"], conflict["second_width"]} == {1, 4}
               for conflict in inferred["conflicts"]), inferred
    assert {site["address"] for field in inferred["fields"] for site in field["sites"]} >= {
        op["address"] for op in loads
    }
