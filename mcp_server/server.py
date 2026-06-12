#!/usr/bin/env python3
"""Stomped MCP server — stdlib JSON-RPC over stdio (no third-party deps).

Implements just enough of the Model Context Protocol for Claude Code / OpenClaw
to discover and call the seven typed read-only functions. Writing the transport
by hand (rather than pulling in an SDK) keeps the forensic tool dependency-free
and auditable — there is no hidden surface a reviewer has to trust.

Every `tools/call` is timed and appended to `STOMPED_WORK/mcp-receipts.jsonl`
(ts, call index, function, args, the underlying read-only tool, latency, a short
artifact summary, isError). The orchestrator merges those receipts with the
model's token stream to build the graded execution log, so every finding traces
to the exact tool execution that produced it.

Protocol: newline-delimited JSON-RPC 2.0 messages on stdin/stdout. Nothing but
protocol JSON is ever written to stdout; diagnostics go to stderr.
"""

from __future__ import annotations

import json
import sys
import time
import traceback
from datetime import datetime, timezone

from . import __version__
from .config import CFG
from . import safety
from .tools import REGISTRY

PROTOCOL_VERSION = "2024-11-05"
_call_index = 0


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _send(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def _log_receipt(rec: dict) -> None:
    try:
        with open(CFG.work_path("mcp-receipts.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
    except OSError:
        pass


def _tool_list() -> list[dict]:
    tools = []
    for name, (_fn, schema) in REGISTRY.items():
        tools.append({
            "name": name,
            "description": _DESCRIPTIONS.get(name, name),
            "inputSchema": schema,
        })
    return tools


_DESCRIPTIONS = {
    "enumerate_mft": "Score 'clean-but-active' candidate inodes worth triaging (read-only $MFT scan). A high score is a reason to triage, never a verdict.",
    "mft_si_fn": "Run the textbook $STANDARD_INFORMATION vs $FILE_NAME MACB check for one inode (live istat). $SI==$FN is a hypothesis to break, not innocence.",
    "usn_events": "Return one inode's $UsnJrnl:$J change-journal records ordered by USN (the attacker-independent clock). Surfaces FileCreate/BasicInfoChange/Rename contradictions.",
    "logfile_attr_changes": "Second journal layer: scan $LogFile for the redo record carrying the suspect $SI FILETIME (independent corroboration).",
    "reconstruct_timeline": "Rebuild the true timeline ordered by USN for an inode set and emit the deterministic tri-state verdict. Pass supersedes_step to mark a self-correction.",
    "vol_mft_memory": "Volatility 3 disk-vs-RAM MFT cross-check (windows.mftscan.MFTScan). Confirms the on-disk record was not altered post-capture. Never load-bearing.",
    "carve_residual_usn": "Carve residual USN_RECORD_V2 structures from a region (rotated-$J fallback / independent recovery).",
}


def _artifact_summary(name: str, result: dict) -> str:
    if not isinstance(result, dict):
        return ""
    for key in ("verdict", "naive_check", "journal_first_create", "corroborates_backdate",
                "candidates_returned", "records_recovered", "found", "available"):
        if key in result:
            return f"{key}={result[key]}"
    if "findings" in result and result["findings"]:
        f0 = result["findings"][0]
        return f"verdict={f0.get('assessment', {}).get('verdict')} conf={f0.get('assessment', {}).get('confidence')}"
    return "ok"


def _dispatch(name: str, args: dict):
    global _call_index
    _call_index += 1
    idx = _call_index
    t0 = time.time()
    started = _now()
    is_error = False
    receipt_str = ""
    try:
        fn, _schema = REGISTRY[name]
        result = fn(**args)
        receipt_str = result.get("receipt", "") if isinstance(result, dict) else ""
        payload = json.dumps(result, default=str, indent=2)
        content = [{"type": "text", "text": payload}]
    except safety.SafetyViolation as exc:
        is_error = True
        result = {"refused": True, "reason": str(exc)}
        content = [{"type": "text", "text": json.dumps(result)}]
    except KeyError:
        is_error = True
        content = [{"type": "text", "text": json.dumps({"error": f"no such function: {name}"})}]
    except Exception as exc:  # surface real tool failures honestly
        is_error = True
        sys.stderr.write(traceback.format_exc())
        content = [{"type": "text", "text": json.dumps({"error": str(exc), "function": name})}]
        result = {"error": str(exc)}
    latency_ms = int((time.time() - t0) * 1000)
    _log_receipt({
        "ts": started,
        "call_index": idx,
        "mcp_fn": name,
        "args": args,
        "tool": receipt_str,
        "artifact": _artifact_summary(name, result if isinstance(result, dict) else {}),
        "latency_ms": latency_ms,
        "isError": is_error,
    })
    return content, is_error


def main() -> None:
    sys.stderr.write(f"[stomped-mcp {__version__}] read-only surface up: "
                     f"{', '.join(sorted(REGISTRY))}\n")
    sys.stderr.flush()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        method = msg.get("method")
        mid = msg.get("id")

        if method == "initialize":
            _send({"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "stomped", "version": __version__},
            }})
        elif method == "notifications/initialized":
            continue
        elif method == "ping":
            _send({"jsonrpc": "2.0", "id": mid, "result": {}})
        elif method == "tools/list":
            _send({"jsonrpc": "2.0", "id": mid, "result": {"tools": _tool_list()}})
        elif method == "tools/call":
            params = msg.get("params", {})
            name = params.get("name", "")
            args = params.get("arguments", {}) or {}
            if name not in REGISTRY:
                _send({"jsonrpc": "2.0", "id": mid, "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": f"no such function: {name}"})}],
                    "isError": True}})
                continue
            content, is_error = _dispatch(name, args)
            _send({"jsonrpc": "2.0", "id": mid, "result": {"content": content, "isError": is_error}})
        elif method and method.startswith("notifications/"):
            continue
        elif mid is not None:
            _send({"jsonrpc": "2.0", "id": mid,
                   "error": {"code": -32601, "message": f"method not found: {method}"}})


if __name__ == "__main__":
    main()
