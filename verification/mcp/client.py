# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Independent MCP client for a running local Ragnaröx node."""

import argparse
import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

TOOLS = {"chain_" + name for name in ("heads", "block", "ancestry", "state", "changes")}


@asynccontextmanager
async def connect(binary, directory):
    """Launch only the native stdio command with no tools on PATH."""
    server = StdioServerParameters(command=str(binary.resolve()),
                                   args=["mcp", str(directory.resolve())],
                                   cwd=str(directory.resolve()), env={"PATH": ""})
    async with stdio_client(server) as streams:
        async with ClientSession(*streams) as client:
            info = await client.initialize()
            assert info.protocolVersion == "2025-11-25"
            await client.send_ping()
            tools = (await client.list_tools()).tools
            assert len(tools) == len(TOOLS) and {t.name for t in tools} == TOOLS
            assert all(t.annotations.readOnlyHint for t in tools)
            yield client


async def query(client, name, arguments, error=None):
    """Verify both MCP result representations and any expected tool error."""
    reply = await client.call_tool("chain_" + name, arguments)
    data = reply.structuredContent
    assert len(reply.content) == 1 and json.loads(reply.content[0].text) == data
    assert bool(reply.isError) == bool(error), data
    # Tool errors must never expose an incomplete chain page.
    if error:
        assert data == {"error": error}
    # Each successful read must identify the local chain and revision.
    else:
        assert data["source"] == "local" and len(data["genesis"]) == 64
        assert int(data["revision"]) > 0
    return data


async def inspect(args):
    """Print one reproducible structured result with explicit selectors."""
    async with connect(args.binary, args.directory) as client:
        value = await query(client, args.tool, json.loads(args.arguments))
        print(json.dumps(value, sort_keys=True))


# Keep discovery and query routines reusable by the six-process harness.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("tool", nargs="?", default="heads")
    parser.add_argument("arguments", nargs="?", default="{}")
    asyncio.run(asyncio.wait_for(inspect(parser.parse_args()), 15))
