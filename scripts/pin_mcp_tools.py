"""Print the hash of each MCP tool, to paste into security/mcp-policy.yaml.

Read the tool descriptions before you accept new hashes: the model will read them.
"""

from __future__ import annotations

import asyncio
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from shipgate.mcp_broker import tool_hash


async def main() -> None:
    server = StdioServerParameters(command=sys.executable, args=["-m", "agents.repo_server"])
    async with stdio_client(server) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        for tool in (await session.list_tools()).tools:
            wire = tool.model_dump(mode="json", by_alias=True, exclude_none=True)
            print(f"# {tool.description}\n{tool.name}: {tool_hash(wire)}")


asyncio.run(main())
