"""Comparison decisions that can be checked without launching a Ghidra JVM."""

import hashlib
import json

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from fixtures.two_builds import generate
from ghidra_mcp.comparison import MATCH_FORMAT, compare_functions, import_matches


def test_two_build_fixture_is_reproducible(tmp_path):
    first = generate(tmp_path / "one")
    second = generate(tmp_path / "two")
    assert [path.read_bytes() for path in first] == [path.read_bytes() for path in second]
    manifest = json.loads(first[2].read_bytes())
    assert manifest["reference_sha256"] == hashlib.sha256(first[0].read_bytes()).hexdigest()
    assert manifest["target_sha256"] == hashlib.sha256(first[1].read_bytes()).hexdigest()


def _snapshot(base, constant, *, ambiguous=False):
    blocks = [
        {"id": f"{base:x}", "start": f"{base:x}", "end": f"{base + 1:x}",
         "instructions": [f"{base:x}"], "mnemonics": ["CMP", "JZ"]},
        {"id": f"{base + 8:x}", "start": f"{base + 8:x}", "end": f"{base + 8:x}",
         "instructions": [f"{base + 8:x}"], "mnemonics": ["RET"]},
    ]
    if ambiguous:
        blocks.extend(
            {"id": f"{base + index:x}", "start": f"{base + index:x}", "end": f"{base + index:x}",
             "instructions": [f"{base + index:x}"], "mnemonics": ["RET"]}
            for index in (16, 24)
        )
    edges = [
        {"from_block": f"{base:x}", "instruction": f"{base + 2:x}", "destination": f"{base + 8:x}",
         "kind": "conditional", "destination_status": "inside", "flow_type": "CONDITIONAL_JUMP"},
    ]
    return {
        "binary": {"sha256": f"{base:064x}"}, "function": {"address": f"{base:x}"},
        "constants": [{"address": f"{base:x}", "site": "0:0:0", "value": constant, "target": None}],
        "strings": [], "calls": [], "constants_truncated": False, "strings_truncated": True,
        "calls_truncated": False,
        "cfg": {"blocks": blocks, "edges": edges, "blocks_truncated": False,
                "instructions_truncated": False, "edges_truncated": False},
    }


def test_compare_handles_relocation_and_returns_both_constant_sites():
    snapshots = {"reference": _snapshot(0x401000, "32:0x7"), "target": _snapshot(0x501000, "32:0xb")}
    result = compare_functions(lambda _, **p: snapshots[p["program_id"]],
                               "reference", "00401000", "target", "00501000", 1)
    change, = result["constants"]["changes"]
    assert change["kind"] == "changed"
    assert change["reference"]["address"] == "401000"
    assert change["target"]["address"] == "501000"
    assert result["cfg"]["changes"] == []
    assert len(result["cfg"]["alignment"]) == 2
    assert result["strings"]["input_truncated"]


def test_compare_reports_ambiguous_blocks_with_addresses():
    snapshots = {"reference": _snapshot(0x401000, "32:0x7"),
                 "target": _snapshot(0x501000, "32:0x7", ambiguous=True)}
    result = compare_functions(lambda _, **p: snapshots[p["program_id"]],
                               "reference", "00401000", "target", "00501000", 2)
    ambiguous, = result["cfg"]["ambiguous_alignment"]
    assert ambiguous["reference"] == "401008"
    assert set(ambiguous["targets"]) == {"501008", "501010", "501018"}
    assert result["cfg"]["unmatched_blocks_truncated"]
    assert result["cfg"]["changes"] == []
    old_edge, = result["cfg"]["undetermined_reference_edges"]
    new_edge, = result["cfg"]["undetermined_target_edges"]
    assert old_edge["instruction"] == "401002" and new_edge["instruction"] == "501002"


def test_compare_reports_a_branch_change_between_aligned_blocks():
    snapshots = {"reference": _snapshot(0x401000, "32:0x7"), "target": _snapshot(0x501000, "32:0x7")}
    for snapshot, address in zip(snapshots.values(), ("401010", "501010"), strict=True):
        snapshot["cfg"]["blocks"].append({
            "id": address, "start": address, "end": address,
            "instructions": [address], "mnemonics": ["XOR", "RET"],
        })
    snapshots["target"]["cfg"]["edges"][0]["destination"] = "501010"

    comparison = compare_functions(lambda _, **p: snapshots[p["program_id"]],
                                   "reference", "00401000", "target", "00501000", 5)
    change, = comparison["cfg"]["changes"]
    assert change["kind"] == "changed"
    assert change["reference"]["edge"]["destination"] == "401008"
    assert change["target"]["edge"]["destination"] == "501010"
    assert comparison["cfg"]["undetermined_target_edges"] == []


@pytest.mark.parametrize("confidence", [-1, 1.01, True, "0.8"])
def test_match_import_rejects_invalid_confidence_before_routing(confidence):
    def unexpected(*args, **kwargs):
        pytest.fail("Invalid export reached a backend")
    export = {
        "format": MATCH_FORMAT, "reference_sha256": "a" * 64, "target_sha256": "b" * 64,
        "matches": [{"reference_address": "0x401000", "target_address": "0x401000",
                     "confidence": confidence}],
    }
    with pytest.raises(ToolError, match="confidence"):
        import_matches(unexpected, unexpected, "left", "right", export)
