"""Integration checks against the actual installed Ghidra and MCP stdio protocol."""
import asyncio
from contextlib import asynccontextmanager
from datetime import timedelta
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import threading
from unittest.mock import patch

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from ghidra_mcp.backend import BackendError, GhidraBackend
from ghidra_mcp.server import create_server
import ghidra_launcher as launcher

SCRIPT = Path(os.environ.get("GHIDRA_LAUNCHER_TEST_SCRIPT", Path(__file__).with_name("ghidra_launcher.py")))
RUN = Path(tempfile.mkdtemp(prefix="ghidramcp-launcher-"))
GHIDRA = Path(os.environ["GHIDRA_INSTALL_DIR"]).resolve() if os.environ.get("GHIDRA_INSTALL_DIR") else launcher.GHIDRA
JAVA = Path(os.environ["JAVA_HOME"]).resolve() if os.environ.get("JAVA_HOME") else launcher.JAVA
STATE = RUN / "projects"
BINARY = RUN / "binary with spaces.elf"
CHECKS = []


def fixture():
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    data = bytearray(0x1040)
    data[:64] = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 62, 1, 0x401000, 64,
                            0, 0, 64, 56, 1, 0, 0, 0)
    data[64:120] = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 0x1040, 0x1040, 0x1000)
    data[0x1000:0x100b] = bytes.fromhex("bf07000000e816000000c3")
    data[0x1020:0x1026] = bytes.fromhex("89f883c005c3")
    return bytes(data)


class GUI(BaseHTTPRequestHandler):
    def do_GET(self):
        value = {"name": "GUI_TARGET"}
        if self.path.startswith("/health"):
            value = {"version": "2.0.0", "mode": "gui", "program": value}
        body = json.dumps({"success": True, "data": value}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@asynccontextmanager
async def client(label, url):
    args = [str(SCRIPT), "--state-dir", str(STATE), "--ghidra-server", url]
    if GHIDRA is not None:
        args.extend(["--ghidra-install-dir", str(GHIDRA)])
    if JAVA is not None:
        args.extend(["--java-home", str(JAVA)])
    params = StdioServerParameters(
        command=sys.executable,
        args=args,
        env={**os.environ, "GHIDRA_MCP_WRITE_POLICY": "direct"},
    )
    with (RUN / f"{label}.log").open("w", encoding="utf-8") as log:
        async with stdio_client(params, errlog=log) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=180)) as session:
                await session.initialize()
                yield session


async def call(session, name, arguments=None, error=None):
    value = await session.call_tool(name, arguments or {})
    if error is not None:
        assert value.isError and error in value.model_dump_json(), value
        return value
    assert not value.isError, value
    return value.structuredContent or json.loads("\n".join(v.text for v in value.content if v.type == "text"))


async def ready(session, expect="ready"):
    last = None
    for _ in range(300):
        status = await call(session, "get_binary_status")
        if status["status"] != last:
            print("state:", status["status"], flush=True)
            last = status["status"]
        if status["status"] == expect:
            return status
        assert status["status"] != "failed", status
        await asyncio.sleep(0.5)
    raise AssertionError(f"Timed out: {status}")


def passed(label):
    CHECKS.append(label)
    print("PASS:", label, flush=True)


async def main():
    original = fixture()
    BINARY.write_bytes(original)
    gui = ThreadingHTTPServer(("127.0.0.1", 0), GUI)
    threading.Thread(target=gui.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{gui.server_port}/"
    try:
        # An OS launch failure must not silently redirect the next call to the GUI.
        router = launcher.SwitchingBackend(url, RUN / "launch-failure", GHIDRA, JAVA)
        with patch.object(launcher.subprocess, "Popen", side_effect=OSError("test launch failure")):
            try:
                router.open(str(BINARY))
                raise AssertionError("Expected start failure")
            except BackendError as exc:
                assert exc.code == "START_FAILED"
        try:
            router.request("GET", "program_info")
            raise AssertionError("Expected analysis to remain blocked")
        except BackendError as exc:
            assert exc.code == "HEADLESS_FAILED"
        router.close()
        passed("launch failure blocks analysis until explicitly cleared")

        async with client("main", url) as session:
            catalog = (await session.list_tools()).tools
            expected = {t.name: t.model_dump() for t in await create_server(GhidraBackend(url)).list_tools()}
            actual = {t.name: t.model_dump() for t in catalog}
            assert {k: actual[k] for k in expected} == expected
            assert set(actual) - set(expected) == {"open_binary", "get_binary_status", "close_binary", "inspect_binary"}
            assert (await call(session, "get_program_info"))["name"] == "GUI_TARGET"
            passed("analysis schemas plus launcher lifecycle and inspection tools; GUI passthrough")

            opened = await call(session, "open_binary", {"path": str(BINARY)})
            assert opened["status"] == "loading", opened
            current = await call(session, "get_binary_status")
            if current["status"] == "loading":
                result = await session.call_tool("get_program_info")
                if result.isError:
                    assert "BINARY_LOADING" in result.model_dump_json()
            status = await ready(session)
            assert status["sha256"] == hashlib.sha256(original).hexdigest()
            info = await call(session, "get_program_info")
            assert info["name"] == BINARY.name
            assert (await call(session, "decompile_function_by_address", {"address": "00401000"}))["code"]
            assert (await call(session, "get_function_calls", {"address": "00401000"}))["callees"]["items"]
            await call(session, "read_memory", {"address": "00401000", "length": 11})
            await call(session, "get_current_address", error="GUI_ONLY")
            await call(session, "open_binary", {"path": str(RUN / "missing.exe")}, error="INVALID_PATH")
            await call(session, "open_binary", {"path": "relative.exe"}, error="INVALID_PATH")
            assert (await call(session, "get_program_info"))["name"] == BINARY.name
            reused = await call(session, "open_binary", {"path": str(BINARY)})
            assert reused["reused"] and reused["pid"] == status["pid"]
            passed("headless open, loading guard, analysis, paths with spaces, invalid paths preserve target, reuse")

            await call(session, "rename_function_by_address", {"function_address": "00401020", "new_name": "launcher_saved_name"})
            await call(session, "set_disassembly_comment", {"address": "00401020", "comment": "launcher persistence proof"})
            async with client("lock-contender", url) as contender:
                await call(contender, "open_binary", {"path": str(BINARY)})
                failed = await ready(contender, "failed")
                assert "locked" in failed["error"].lower(), failed
                await call(contender, "get_program_info", error="BINARY_FAILED")
                await call(contender, "close_binary")
            passed("second client receives project-lock error without taking over first client")

            BINARY.write_bytes(original[:-1] + b"\x01")
            await call(session, "open_binary", {"path": str(BINARY)})
            changed = await ready(session)
            assert changed["project_dir"] != status["project_dir"]
            assert (await call(session, "get_function_by_address", {"address": "00401020"}))["name"] != "launcher_saved_name"
            BINARY.write_bytes(original)
            await call(session, "open_binary", {"path": str(BINARY)})
            restored = await ready(session)
            assert restored["project_dir"] == status["project_dir"]
            assert (await call(session, "get_function_by_address", {"address": "00401020"}))["name"] == "launcher_saved_name"
            assert "launcher persistence proof" in json.dumps(await call(session, "disassemble_function", {"address": "00401020"}))
            passed("switch saves annotations; changed bytes get a separate project; original hash reopens annotations")

            closed = await call(session, "close_binary")
            assert closed["saved"] is True and closed["mode"] == "gui"
            assert (await call(session, "get_program_info"))["name"] == "GUI_TARGET"
            passed("explicit close confirms save and restores GUI routing")

            await call(session, "open_binary", {"path": str(BINARY)})
            closed_early = await call(session, "close_binary")
            assert closed_early["saved"] is True, closed_early
            passed("close during startup releases the worker cleanly")

            await call(session, "open_binary", {"path": str(BINARY)})
            await ready(session)
            await call(session, "rename_function_by_address", {"function_address": "00401020", "new_name": "launcher_disconnect_saved"})
            # Leave the binary open: MCP EOF should trigger a clean child shutdown.
        async with client("after-disconnect", url) as session:
            await call(session, "open_binary", {"path": str(BINARY)})
            await ready(session)
            assert (await call(session, "get_function_by_address", {"address": "00401020"}))["name"] == "launcher_disconnect_saved"
            await call(session, "close_binary")
        passed("MCP disconnect saves and releases the project for a later client")
    finally:
        gui.shutdown()
        gui.server_close()
    (RUN / "results.json").write_text(json.dumps({"script": str(SCRIPT), "checks": CHECKS}, indent=2))
    print("RESULTS:", RUN / "results.json", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
