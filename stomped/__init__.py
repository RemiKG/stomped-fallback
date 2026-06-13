"""Stomped — autonomous timestomp / anti-forensics triage on read-only evidence.

Pattern B (custom MCP server) extending Protocol SIFT on the SANS SIFT
Workstation, driven by Claude Code. This package is the orchestrator: it mounts
evidence read-only, hashes it, drives the agent loop, merges the model's token
stream with the MCP receipts into the graded execution log, and renders the
cream-paper report. The forensic surface itself lives in `mcp_server/`.
"""

__version__ = "0.9.0"
