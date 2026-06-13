"""Stomped MCP server (Pattern B) — typed, read-only forensic functions.

This package is the architectural heart of Stomped: a custom Model Context
Protocol server that exposes exactly seven typed, read-only NTFS-metadata
functions and *nothing else*. There is no ``execute_shell``, no write sink, no
function that opens evidence ``O_RDWR``. The dangerous verb is not in the
surface, so the agent cannot call, hallucinate, or be injected into it.

See ``mcp_server/safety.py`` for the read-only enforcement boundary and
``mcp_server/tools.py`` for the seven functions.
"""

__version__ = "0.9.0"
