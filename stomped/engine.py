"""The agentic engine — drives Claude Code (or OpenClaw) headless.

The agent is given **only** the seven `mcp__stomped__*` functions (plus
ToolSearch, which Claude Code uses to surface deferred MCP tools). Bash, Write,
Edit, Read and friends are disallowed, so the "no execute_shell" guardrail is
real at the agent layer too — the loop's entire capability over evidence is the
typed read-only surface. We parse `--output-format stream-json` for genuine
per-turn token usage and the exact tool calls.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time

from .tools_meta import MCP_TOOLS

DISALLOWED = ["Bash", "Edit", "Write", "NotebookEdit", "Read", "Glob", "Grep",
              "Task", "WebSearch", "WebFetch", "BashOutput", "KillShell",
              "TaskCreate", "TaskUpdate", "Skill"]


def find_claude() -> str:
    for cand in (os.environ.get("STOMPED_CLAUDE"),
                 shutil.which("claude"),
                 os.path.expanduser("~/.local/bin/claude")):
        if cand and os.path.exists(cand):
            return cand
    return "claude"


def build_mcp_config(repo_root: str, server_env: dict) -> dict:
    return {
        "mcpServers": {
            "stomped": {
                "command": "python3",
                "args": ["-m", "mcp_server.server"],
                "cwd": repo_root,
                "env": server_env,
            }
        }
    }


def run_agent(repo_root: str, server_env: dict, system_prompt: str, task: str,
              report_dir: str, engine: str = "claude-code",
              max_seconds: int = 1200, live=None) -> dict:
    """Run the headless agent loop. Returns {events, duration_s, num_turns,
    cost_usd, raw_path}. Streams events to `live.feed` as they arrive."""
    os.makedirs(report_dir, exist_ok=True)
    mcp_path = os.path.join(report_dir, "mcp-config.json")
    with open(mcp_path, "w", encoding="utf-8") as fh:
        json.dump(build_mcp_config(repo_root, server_env), fh, indent=2)

    allowed = ",".join(["mcp__stomped__" + t for t in MCP_TOOLS] + ["ToolSearch"])
    claude = find_claude()
    cmd = [
        claude, "--print",
        "--permission-mode", "default",
        "--mcp-config", mcp_path,
        "--allowedTools", allowed,
        "--disallowedTools", ",".join(DISALLOWED),
        "--append-system-prompt", system_prompt,
        "--output-format", "stream-json",
        "--verbose",
        task,
    ]
    if engine == "openclaw":
        # OpenClaw seam: a comparable agentic framework. We document the exact
        # equivalent invocation; Claude Code is the default/intended engine.
        cmd = _openclaw_cmd(mcp_path, allowed, system_prompt, task)

    env = dict(os.environ)
    raw_path = os.path.join(report_dir, "agent-stream.jsonl")
    events: list[dict] = []
    result_meta: dict = {}
    t0 = time.time()
    with open(raw_path, "w", encoding="utf-8") as raw:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, bufsize=1, cwd=repo_root, env=env)
        try:
            for line in proc.stdout:
                raw.write(line)
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                events.append(ev)
                if live is not None:
                    try:
                        live.feed(ev)
                    except Exception:
                        pass
                if ev.get("type") == "result":
                    result_meta = ev
                if time.time() - t0 > max_seconds:
                    proc.terminate()
                    break
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
        finally:
            stderr = proc.stderr.read() if proc.stderr else ""
    duration = time.time() - t0
    if stderr.strip():
        with open(os.path.join(report_dir, "agent-stderr.log"), "w", encoding="utf-8") as fh:
            fh.write(stderr)
    return {
        "events": events,
        "duration_s": round(duration, 1),
        "num_turns": result_meta.get("num_turns"),
        "cost_usd": result_meta.get("total_cost_usd"),
        "result_text": result_meta.get("result", ""),
        "raw_path": raw_path,
    }


def _openclaw_cmd(mcp_path, allowed, system_prompt, task):
    claw = os.environ.get("STOMPED_OPENCLAW", "openclaw")
    return [claw, "run", "--headless", "--mcp-config", mcp_path,
            "--allow-tools", allowed, "--system", system_prompt, "--", task]
