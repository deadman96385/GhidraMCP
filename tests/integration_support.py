"""Helpers for tests that run the checkout against a real Ghidra extension."""

import asyncio
from contextlib import asynccontextmanager, contextmanager
from datetime import timedelta
import json
import os
from pathlib import Path
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
INSTALL = Path(os.environ.get("GHIDRA_INSTALL_DIR", ".")).resolve()
JAR = Path(os.environ.get("GHIDRA_MCP_EXTENSION_JAR", ROOT / "extension/build/libs/GhidraMCP.jar")).resolve()


def checkout_env(**overrides):
    return {**os.environ, "PYTHONPATH": str(ROOT / "src"), "GHIDRA_INSTALL_DIR": str(INSTALL),
            "GHIDRA_MCP_EXTENSION_JAR": str(JAR), **overrides}


def call(mcp, tool, **args):
    result = asyncio.run(mcp.call_tool(tool, args))
    if isinstance(result, tuple):
        return result[1]
    return json.loads(result[0].text)


def functions(mcp):
    return {fn["name"]: fn["address"] for fn in call(mcp, "list_functions", limit=2000)["items"]}


@contextmanager
def transaction(program, label):
    tx = program.startTransaction(label)
    commit = False
    try:
        yield
        commit = True
    finally:
        program.endTransaction(tx, commit)


@asynccontextmanager
async def mcp_session(arguments, log, **environment):
    params = StdioServerParameters(command=sys.executable, args=arguments, env=checkout_env(**environment))
    with log.open("w", encoding="utf-8") as error_stream:
        async with stdio_client(params, errlog=error_stream) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=150)) as session:
                await session.initialize()
                yield session


async def mcp_call(session, tool, **args):
    response = await session.call_tool(tool, args)
    assert not response.isError, response
    return response.structuredContent or json.loads(response.content[0].text)
