"""Generate or verify the client skill reference using negotiated MCP discovery."""
import argparse
import hashlib
import json
import asyncio
from pathlib import Path
import os
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def render():
    root = Path(__file__).resolve().parents[1]
    env = dict(os.environ, PYTHONPATH=str(root / "src"), GHIDRA_MCP_WRITE_POLICY="direct")
    params = StdioServerParameters(command=sys.executable, env=env,
                                  args=[str(root / "launcher/ghidra_launcher.py")])
    async with stdio_client(params) as (reader, writer), ClientSession(reader, writer) as client:
        await client.initialize()
        page = await client.list_tools()
        tools = list(page.tools)
        while page.nextCursor:
            page = await client.list_tools(cursor=page.nextCursor)
            tools.extend(page.tools)
    lines = ["# GhidraMCP launcher tools", "", "Generated from MCP discovery with direct write policy. "
             "Use `get_session_capabilities` for the selected target.", ""]
    schemas = {tool.name: tool.inputSchema for tool in tools}
    checksum = hashlib.sha256(json.dumps(schemas, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    lines.extend([f"Input schema SHA-256: `{checksum}`", ""])
    for tool in sorted(tools, key=lambda item: item.name):
        props = tool.inputSchema.get("properties", {})
        required = tool.inputSchema.get("required", [])
        args = ", ".join(key if key in required else key + "?" for key in props)
        lines.append(f"- `{tool.name}({args})`")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    catalog = asyncio.run(render())
    if args.check:
        if args.output.read_text(encoding="utf-8") != catalog:
            raise SystemExit("Capability reference differs from MCP discovery")
    else:
        args.output.write_text(catalog, encoding="utf-8")
