"""Exercise a portable handoff through two independent launcher processes."""
import asyncio
import os
import pytest
from fixtures.two_builds import ENTRY, generate
from integration_support import INSTALL, ROOT, mcp_call, mcp_session
from test_launcher_integration import _ready

pytestmark = pytest.mark.ghidra


def test_fresh_client_verifies_handoff(tmp_path):
    ref, target, _ = generate(tmp_path / "fixture")
    args = [str(ROOT / "launcher/ghidra_launcher.py"), "--state-dir", str(tmp_path / "state"),
            "--ghidra-server", "http://127.0.0.1:1/", "--ghidra-install-dir", str(INSTALL),
            "--java-home", os.environ["JAVA_HOME"]]
    def client(label):
        return mcp_session(args, tmp_path / label, GHIDRA_MCP_FINDINGS_DB=str(tmp_path / "notes.sqlite"))

    async def run():
        async with client("a.log") as a:
            pid = (await mcp_call(a, "open_binary", path=str(target)))["program_id"]
            await _ready(a, pid)
            caps = await mcp_call(a, "get_session_capabilities", program_id=pid)
            assert caps["mode"] == "headless" and caps["program_id"] == pid
            note = await mcp_call(a, "create_finding", address=ENTRY, title="Entry", body="Fixture",
                                  author="A", program_id=pid)
            manifest = await mcp_call(a, "create_handoff", program_id=pid, finding_ids=[note["id"]],
                                      observation="Verified entry", open_question="Which build?", next_check="Read header")
            assert (await mcp_call(a, "close_binary", program_id=pid))["saved"]
        async with client("b.log") as b:
            other = (await mcp_call(b, "open_binary", path=str(ref)))["program_id"]
            await _ready(b, other)
            assert (await mcp_call(b, "resume_handoff", manifest=manifest, program_id=other))["status"] == "target_mismatch"
            result = await mcp_call(b, "resume_handoff", manifest=manifest)
            fresh = result["program_id"]
            await _ready(b, fresh)
            verified = await mcp_call(b, "resume_handoff", manifest=manifest, program_id=fresh)
            assert verified["status"] == "verified" and fresh != pid
            assert verified["recorded"]["open_question"] == "Which build?"
            assert (await mcp_call(b, "list_programs"))["default_program_id"] == other
            await mcp_call(b, "set_disassembly_comment", address=ENTRY, comment="Changed", program_id=fresh)
            assert (await mcp_call(b, "resume_handoff", manifest=manifest, program_id=fresh))["status"] == "needs_review"
    asyncio.run(run())
