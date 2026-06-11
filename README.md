# Stomped

Autonomous timestomp / anti-forensics triage agent for the SANS SIFT Workstation.

> TODO: write the real README once the engine settles.

## Status

Early prototype. The plan:

- Pattern B custom MCP server, read-only forensic tools.
- Driven by Claude Code, extends Protocol SIFT.
- $SI-vs-$FN stamp check, then distrust the clean result and read $UsnJrnl.

## Layout

- `stomped/` — CLI + engine
- `mcp_server/` — the MCP server and NTFS tools
- `sample-evidence/` — a synthetic timestomped image
