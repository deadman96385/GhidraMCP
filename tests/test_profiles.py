import asyncio
import os

import pytest
from ghidra_mcp import profiles
from fixtures.two_builds import generate
from integration_support import INSTALL, ROOT, mcp_call, mcp_session
from test_launcher_integration import _ready


def test_reject_overlap_and_identify_elf(tmp_path):
    left, _, _ = generate(tmp_path / "builds")
    assert profiles.inspect(left)["classification"] == "native"
    partial = tmp_path / "truncated.elf"
    partial.write_bytes(left.read_bytes()[:8])
    assert profiles.inspect(partial)["classification"] == "unknown"
    r = {"name": "text", "kind": "code", "address": 0x2000, "offset": 0, "length": 8}
    with pytest.raises(ValueError, match="Overlapping"):
        profiles.canonical({"loader": "raw", "language": "x86:LE:64:default", "ranges": [r, {**r, "name": "two"}]},
                           16, "0" * 64)


@pytest.mark.ghidra
def test_profile_projects_and_findings(tmp_path):
    raw = tmp_path / "ranges.bin"
    raw.write_bytes(bytes(range(32)))
    args = [str(ROOT / "launcher/ghidra_launcher.py"), "--state-dir", str(tmp_path / "state"),
            "--ghidra-server", "http://127.0.0.1:1/", "--ghidra-install-dir", str(INSTALL),
            "--java-home", os.environ["JAVA_HOME"]]
    def spec(base):
        return {"loader": "raw", "language": "x86:LE:64:default", "image_base": base,
                "ranges": [{"name": "code", "kind": "code", "offset": 0, "length": 16, "address": base},
                           {"name": "table", "kind": "data", "offset": 16, "length": 16, "address": base+64}]}
    async def run():
        async with mcp_session(args, tmp_path / "profile.log", GHIDRA_MCP_FINDINGS_DB=str(tmp_path / "db")) as s:
            manifests = []
            for base in (0x2000, 0x3000):
                opened = await mcp_call(s, "open_binary", path=str(raw), keep_open=True, import_profile=spec(base))
                pid = opened["program_id"]
                await _ready(s, pid)
                assert (await mcp_call(s, "search_findings", program_id=pid))["items"] == []
                note = await mcp_call(s, "create_finding", program_id=pid, address=hex(base), title=hex(base),
                                      body="base-specific", author="A")
                assert note["profile_id"]
                manifest = await mcp_call(s, "create_handoff", program_id=pid, finding_ids=[note["id"]],
                                          observation="Mapped", open_question="Table?", next_check="Inspect data")
                manifests.append((pid, manifest))
            for pid, _ in manifests:
                assert (await mcp_call(s, "close_binary", program_id=pid))["saved"]
            for _, manifest in reversed(manifests):
                reopened = await mcp_call(s, "resume_handoff", manifest=manifest)
                pid = reopened["program_id"]
                await _ready(s, pid)
                assert (await mcp_call(s, "resume_handoff", manifest=manifest, program_id=pid))["status"] == "verified"
                assert len((await mcp_call(s, "search_findings", program_id=pid))["items"]) == 1
    asyncio.run(run())
