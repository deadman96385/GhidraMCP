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
            import hashlib
            log = tmp_path / "fixture.log"
            log.write_bytes(b"entry verified\n")
            external = {"name": "log", "kind": "log", "basis": "emulation",
                        "sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
                        "locator": {"type": "lines.v1", "start": 1, "end": 1}}
            linked = await mcp_call(a, "create_finding", address=ENTRY, title="Log", body="Frame",
                                    author="A", program_id=pid, artifacts=[external])
            assert linked["artifacts"] == [external]
            assert (await mcp_call(a, "verify_finding_artifacts", id=linked["id"],
                                   artifact_paths={"log": str(log)}, program_id=pid))["checks"][0]["status"] == "verified"
            run = await mcp_call(a, "start_function_inventory", program_id=pid, addresses=[ENTRY], include_code=True)
            assert run["total"] == 1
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
            page = await mcp_call(b, "continue_function_inventory", inventory_id=run["inventory_id"],
                                  cursor=run["next_cursor"], program_id=fresh)
            assert page["counts"]["complete"] == 1 and page["next_cursor"] is None
            assert (await mcp_call(b, "list_programs"))["default_program_id"] == other
            await mcp_call(b, "set_disassembly_comment", address=ENTRY, comment="Changed", program_id=fresh)
            assert (await mcp_call(b, "resume_handoff", manifest=manifest, program_id=fresh))["status"] == "needs_review"
    asyncio.run(run())
