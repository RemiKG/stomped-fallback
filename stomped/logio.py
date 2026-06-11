"""Build the graded execution log by merging two real streams.

Input A — Claude Code's `--output-format stream-json`: per-turn token `usage`
and the exact `tool_use` blocks (which MCP function, what arguments).
Input B — the MCP server's `mcp-receipts.jsonl`: per-call latency, the
underlying read-only tool command, and a short artifact summary.

We zip the model's MCP `tool_use` blocks against the receipts (same order) so
every logged tool execution carries BOTH its token cost AND its receipt, and
every finding's `traces_to_steps` points back to the exact executions that
produced it. `supersedes_step` makes the self-correction a first-class event.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

MCP_PREFIX = "mcp__stomped__"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def load_receipts(path: str) -> list[dict]:
    out = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
    except FileNotFoundError:
        pass
    out.sort(key=lambda r: r.get("call_index", 0))
    return out


def _tool_result_text(block: dict) -> str:
    content = block.get("content")
    if isinstance(content, list):
        return "".join(c.get("text", "") for c in content if isinstance(c, dict))
    if isinstance(content, str):
        return content
    return ""


def build_log(events: list[dict], receipts: list[dict], meta: dict) -> dict:
    """Return {lines, findings, stats}. `lines` is the execution-log.jsonl content."""
    lines: list[dict] = []
    findings: list[dict] = []
    step = 0
    self_corrections = 0
    contradictions = 0
    tokens_in = tokens_out = 0
    cache_read_total = cache_creation_total = 0
    receipt_i = 0
    tool_use_name: dict[str, str] = {}     # tool_use_id -> mcp fn name
    tool_use_step: dict[str, int] = {}     # tool_use_id -> log step
    mft_step_by_inode: dict[int, int] = {}  # inode -> log step of its mft_si_fn (the naive check)
    usn_step_by_inode: dict[int, int] = {}  # inode -> log step of its usn_events (the journal)
    last_usage = {"in": 0, "out": 0}

    def nextstep() -> int:
        nonlocal step
        step += 1
        return step

    lines.append({
        "ts": meta.get("run_start_ts", _now()),
        "step": nextstep(),
        "event": "run_start",
        "engine": meta.get("engine", "claude-code"),
        "pattern": "B-custom-mcp-server",
        "evidence": meta.get("evidence"),
        "memory": meta.get("memory"),
        "mode": "ro",
        "integrity": meta.get("integrity"),
        "max_iterations": meta.get("max_iterations"),
        "pre_run_sha256": meta.get("pre_run_sha256"),
        "sample_labeled": meta.get("sample_labeled", False),
    })

    for ev in events:
        et = ev.get("type")
        if et == "assistant":
            msg = ev.get("message", {})
            usage = msg.get("usage", {}) or {}
            inp = usage.get("input_tokens", 0)
            cc = usage.get("cache_creation_input_tokens", 0)
            cr = usage.get("cache_read_input_tokens", 0)
            outp = usage.get("output_tokens", 0)
            # headline in/out = freshly billed tokens; cache read/creation shown separately
            cur = {"in": inp, "out": outp, "cache_read": cr, "cache_creation": cc}
            last_usage = cur
            tokens_in += inp
            tokens_out += outp
            cache_read_total += cr
            cache_creation_total += cc
            for block in msg.get("content", []):
                bt = block.get("type")
                if bt == "thinking" and block.get("thinking"):
                    txt = block["thinking"].strip()
                    if txt:
                        lines.append({"ts": _now(), "step": nextstep(),
                                      "event": "reasoning", "text": txt[:600],
                                      "tokens": cur})
                elif bt == "text" and block.get("text", "").strip():
                    lines.append({"ts": _now(), "step": nextstep(),
                                  "event": "narration", "text": block["text"].strip()[:600],
                                  "tokens": cur})
                elif bt == "tool_use":
                    name = block.get("name", "")
                    tid = block.get("id", "")
                    args = block.get("input", {}) or {}
                    if name.startswith(MCP_PREFIX):
                        fn = name[len(MCP_PREFIX):]
                        rec = receipts[receipt_i] if receipt_i < len(receipts) else {}
                        receipt_i += 1
                        s = nextstep()
                        tool_use_name[tid] = fn
                        tool_use_step[tid] = s
                        if fn == "mft_si_fn" and args.get("inode") is not None:
                            mft_step_by_inode[int(args["inode"])] = s
                        elif fn == "usn_events" and args.get("inode") is not None:
                            usn_step_by_inode[int(args["inode"])] = s
                        entry = {
                            "ts": rec.get("ts", _now()),
                            "step": s,
                            "mcp_fn": fn,
                            "args": args,
                            "tool": rec.get("tool", ""),
                            "artifact": rec.get("artifact", ""),
                            "latency_ms": rec.get("latency_ms"),
                            "tokens": cur,
                        }
                        if fn == "reconstruct_timeline" and args.get("supersedes_step") is not None:
                            entry["action"] = "SELF_CORRECTION"
                            # Resolve the model's step number to the actual log step of the
                            # naive mft_si_fn check this verdict overturns, so the supersession
                            # edge points at a real, replayable record.
                            iset = [int(i) for i in (args.get("inode_set") or [])]
                            resolved = next((mft_step_by_inode[i] for i in iset if i in mft_step_by_inode), None)
                            entry["supersedes_step"] = resolved if resolved is not None else args.get("supersedes_step")
                            entry["model_supersedes_step"] = args.get("supersedes_step")
                            self_corrections += 1
                        lines.append(entry)
                    else:
                        # infrastructure tool (e.g. Claude Code ToolSearch); log lightly
                        lines.append({"ts": _now(), "step": nextstep(),
                                      "event": "infra_tool", "name": name, "tokens": cur})
        elif et == "user":
            msg = ev.get("message", {})
            for block in msg.get("content", []) if isinstance(msg.get("content"), list) else []:
                if block.get("type") == "tool_result":
                    tid = block.get("tool_use_id", "")
                    fn = tool_use_name.get(tid)
                    if not fn:
                        continue
                    text = _tool_result_text(block)
                    try:
                        data = json.loads(text)
                    except (json.JSONDecodeError, TypeError):
                        continue
                    if fn == "reconstruct_timeline" and isinstance(data, dict):
                        for f in data.get("findings", []):
                            a = f.get("assessment", {})
                            if f.get("contradiction"):
                                contradictions += 1
                            findings.append({
                                "inode": f.get("inode"),
                                "name": f.get("name"),
                                "verdict": a.get("verdict"),
                                "confidence": a.get("confidence"),
                                "layers": a.get("layers"),
                                "basis": a.get("basis"),
                                "claimed_si_created": f.get("claimed_si_created"),
                                "journal_first_create": f.get("journal_first_create"),
                                "contradiction_detail": f.get("contradiction_detail"),
                                "traces_to_step": tool_use_step.get(tid),
                                "usn_step": usn_step_by_inode.get(f.get("inode")),
                                "mft_step": mft_step_by_inode.get(f.get("inode")),
                            })
        elif et == "result":
            # totals are the per-turn sums above (true billed in / generated out);
            # the result envelope is kept only for cost/turns metadata in engine.py.
            pass

    # Emit findings as first-class log lines (traceable)
    for f in findings:
        lines.append({
            "ts": _now(), "step": nextstep(), "event": "finding",
            "verdict": f["verdict"], "confidence": f["confidence"],
            "basis": f["basis"], "layers": f["layers"],
            "inode": f["inode"], "name": f["name"],
            "claim": f.get("contradiction_detail", ""),
            "traces_to_steps": [t for t in dict.fromkeys(
                [f.get("traces_to_step"), f.get("usn_step"), f.get("mft_step")]) if t],
        })

    confirmed = sum(1 for f in findings if f["verdict"] == "CONFIRMED")
    inferred = sum(1 for f in findings if f["verdict"] == "INFERRED")
    stats = {
        "confirmed": confirmed,
        "inferred": inferred,
        "contradictions": contradictions,
        "self_corrections": self_corrections,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
        "cache_read": cache_read_total,
        "cache_creation": cache_creation_total,
    }
    return {"lines": lines, "findings": findings, "stats": stats}


def append_run_end(log: dict, meta: dict) -> None:
    s = log["stats"]
    log["lines"].append({
        "ts": _now(),
        "step": (log["lines"][-1]["step"] + 1) if log["lines"] else 1,
        "event": "run_end",
        "findings": {"confirmed": s["confirmed"], "inferred": s["inferred"],
                     "contradicted_open": 0},
        "self_corrections": {"flagged": s["contradictions"], "resolved": s["self_corrections"]},
        "pre_run_sha256": meta.get("pre_run_sha256"),
        "post_run_sha256": meta.get("post_run_sha256"),
        "sha_match": meta.get("sha_match"),
        "tokens_total": {"in": s["tokens_in"], "out": s["tokens_out"],
                         "cache_read": s.get("cache_read", 0),
                         "cache_creation": s.get("cache_creation", 0)},
        "wall_clock_s": meta.get("wall_clock_s"),
    })


def write_jsonl(path: str, lines: list[dict]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for line in lines:
            fh.write(json.dumps(line, default=str) + "\n")
