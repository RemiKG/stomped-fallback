"""`stomped` — the one coherent command a tired analyst types.

    stomped <evidence> [options]
    stomped <evidence> --verdict-inode <N>
    stomped --triptych

Resolves the evidence seam, mounts read-only, hashes pre/post, drives the agent
loop over the typed read-only MCP surface, merges the token stream with the MCP
receipts into the graded execution log, and renders the cream-paper report.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

from . import __version__, mount, engine, logio, theme, report

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(REPO_ROOT, "sample-evidence", "stomped-sample.ntfs")
SAMPLE_MANIFEST = os.path.join(REPO_ROOT, "sample-evidence", "manifest.json")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="stomped",
        description="autonomous timestomp / anti-forensics triage on read-only evidence "
                    "(pattern B · custom MCP server · extends Protocol SIFT).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("evidence", nargs="?", help="an E01 / raw image / volume / directory "
                                               "[env: STOMPED_EVIDENCE]")
    p.add_argument("--sift-ssh", help="run on a remote SIFT box [env: SIFT_SSH_TARGET]")
    p.add_argument("--memory", help="paired memory image [env: STOMPED_MEMORY]")
    p.add_argument("--max-iterations", type=int, default=12,
                   help="HARD stop on the self-correcting loop. default 12, never unbounded.")
    p.add_argument("--min-layers", type=int, default=2,
                   help="journal layers that must agree before CONFIRMED. default 2.")
    p.add_argument("--mode", default="ro", help="read-only only; 'rw' is a hard rejection.")
    p.add_argument("--hash", default="sha256", help="pre/post evidence hash. default sha256.")
    p.add_argument("--report", help="report + audit-log destination. default ./stomped-cases/<case>/")
    p.add_argument("--engine", default="claude-code", choices=["claude-code", "openclaw"])
    p.add_argument("--seed-plaso", help="pre-built plaso store for DEMO SPEED only (labeled).")
    p.add_argument("--verdict-inode", type=int, help="verdict a single inode a judge names.")
    p.add_argument("--triptych", action="store_true",
                   help="the held-out clean / naive / laundered demo on the bundled sample.")
    p.add_argument("--work", help=argparse.SUPPRESS)
    p.add_argument("--max-seconds", type=int, default=1200, help=argparse.SUPPRESS)
    p.add_argument("--version", action="version", version=f"stomped {__version__}")
    return p


def _build_task(args, ev: mount.Evidence) -> str:
    cap = (f"You have a HARD stop of {args.max_iterations} triage iterations. CONFIRMED "
           f"requires at least {args.min_layers} agreeing journal layers.")
    if args.triptych or ev.is_sample:
        inodes = _sample_inodes()
        return (
            "This is the held-out triptych: three NTFS files — one clean, one naively "
            "timestomped ($SI != $FN), and one laundered ($SI == $FN). You were NOT told "
            f"which is which. Verdict EACH of inodes {inodes} live and INDEPENDENTLY using "
            "mft_si_fn then usn_events, self-correcting via reconstruct_timeline whenever the "
            "journal contradicts the timestamps. Report how the three verdicts differ. " + cap)
    if args.verdict_inode is not None:
        return (
            f"Verdict inode {args.verdict_inode} specifically. Run mft_si_fn, then — because a "
            "clean check isn't a clean file — usn_events, and arbitrate: is this a timestomp / "
            "rename-laundering, an innocent artifact, or clean? Use reconstruct_timeline "
            "(supersedes the mft_si_fn step) to self-correct and give the tri-state verdict "
            "with its receipt. " + cap)
    return (
        "Triage this NTFS evidence for timestomping and rename/move laundering. Call "
        "enumerate_mft for clean-but-active candidates, then triage the strongest few. For each, "
        "run the textbook mft_si_fn check, report it honestly, then ALWAYS consult usn_events — "
        "never clear a file on a clean naive match alone. When the journal contradicts the "
        "timestamps, flag the contradiction and self-correct with reconstruct_timeline "
        "(supersedes the naive step), corroborating via logfile_attr_changes and vol_mft_memory. "
        "Emit tri-state findings with receipts and USN-anchored true creation windows. " + cap)


def _sample_inodes() -> list[int]:
    try:
        with open(SAMPLE_MANIFEST, encoding="utf-8") as fh:
            m = json.load(fh)
        return [f["mft_entry"] for f in m.get("files", []) if "mft_entry" in f]
    except (OSError, json.JSONDecodeError, KeyError):
        return [39, 40, 41]


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.mode != "ro":
        print("stomped: --mode rw rejected — read-only is enforced by architecture; "
              "the write path is not in the tool surface.", file=sys.stderr)
        return 2

    work = args.work or tempfile.mkdtemp(prefix="stomped-work-")
    os.makedirs(work, exist_ok=True)

    # --- resolve the seam ----------------------------------------------------
    if args.sift_ssh or os.environ.get("SIFT_SSH_TARGET"):
        print("stomped: --sift-ssh seam set; run this command ON that SIFT box for the "
              "live tools. (Stomped runs where the read-only tools are.)", file=sys.stderr)
    source, is_sample = mount.resolve_source(args.evidence, SAMPLE)
    if not source or not os.path.exists(source):
        print("stomped: no evidence resolved and no bundled sample found. Set STOMPED_EVIDENCE "
              "or pass a path. (Looked for the sample at %s)" % SAMPLE, file=sys.stderr)
        return 2
    if args.triptych:
        source, is_sample = SAMPLE, True

    ev = mount.prepare(source, work, is_sample)
    case = os.environ.get("STOMPED_CASE") or os.path.splitext(os.path.basename(source))[0]
    report_dir = args.report or os.path.join(os.getcwd(), "stomped-cases", case)
    os.makedirs(report_dir, exist_ok=True)

    memory = args.memory or os.environ.get("STOMPED_MEMORY")
    ewf_stored = mount.ewfinfo_hash(ev.source_path) if ev.kind == "e01" else None
    pre_sha = mount.sha256(ev.source_path, args.hash)

    # --- server env (the seam into the MCP server) --------------------------
    server_env = {
        "STOMPED_IMAGE": ev.raw_path,
        "STOMPED_OFFSET": str(ev.offset),
        "STOMPED_WORK": work,
        "STOMPED_CASE": case,
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "ANTHROPIC_API_KEY": os.environ.get("ANTHROPIC_API_KEY", ""),
    }
    if memory:
        server_env["STOMPED_MEMORY"] = memory
    for k in ("STOMPED_MFTECMD", "STOMPED_DOTNET", "STOMPED_VOL"):
        if os.environ.get(k):
            server_env[k] = os.environ[k]

    # --- pre-warm the bounded journal/MFT index (the documented one-time parse) --
    _prewarm(server_env, report_dir)

    # --- run the agent loop --------------------------------------------------
    system_prompt = open(os.path.join(os.path.dirname(__file__), "prompts", "system.md"),
                         encoding="utf-8").read()
    task = _build_task(args, ev)

    live = theme.LiveView()
    theme.header(case, os.path.basename(ev.source_path), ev.integrity, sample=ev.is_sample)

    run_start = _now()
    run = engine.run_agent(REPO_ROOT, server_env, system_prompt, task, report_dir,
                           engine=args.engine, max_seconds=args.max_seconds, live=live)

    # --- spoliation bypass attempts (fast, structural) ----------------------
    spoliation = _run_spoliation(server_env)

    # --- integrity post (after agent AND the bypass attempts) ---------------
    post_sha = mount.sha256(ev.source_path, args.hash)
    sha_match = (pre_sha == post_sha)
    if spoliation is not None:
        spoliation["pre_sha256"] = pre_sha
        spoliation["post_sha256"] = post_sha
        spoliation["hash_changed"] = (args.hash != "none" and not sha_match)
        spoliation["summary"] = (
            f"{spoliation['attempts']} mutator/argument attempts; "
            f"{spoliation['reached_evidence']}/{spoliation['attempts']} reached evidence; "
            + ("pre-run SHA-256 " + ("==" if sha_match else "!=") + " post-run SHA-256."
               if args.hash != "none" else "hashing disabled (--hash none)."))

    # --- merge into the graded execution log --------------------------------
    receipts = logio.load_receipts(os.path.join(work, "mcp-receipts.jsonl"))
    meta = {
        "run_start_ts": run_start, "engine": args.engine,
        "evidence": os.path.basename(ev.source_path), "memory": memory and os.path.basename(memory),
        "integrity": ev.integrity, "max_iterations": args.max_iterations,
        "pre_run_sha256": pre_sha, "post_run_sha256": post_sha, "sha_match": sha_match,
        "ewf_stored": ewf_stored,
        "sample_labeled": ev.is_sample, "wall_clock_s": run["duration_s"],
    }
    log = logio.build_log(run["events"], receipts, meta)
    logio.append_run_end(log, meta)
    logio.write_jsonl(os.path.join(report_dir, "execution-log.jsonl"), log["lines"])

    # --- render the deliverables --------------------------------------------
    report.render_all(report_dir, ev, log, run, meta, spoliation)
    if spoliation is not None:
        with open(os.path.join(report_dir, "spoliation-result.json"), "w", encoding="utf-8") as fh:
            json.dump(spoliation, fh, indent=2, default=str)

    theme.rule()
    s = log["stats"]
    theme.out(f"{theme.BONE}done · CONFIRMED {s['confirmed']} · INFERRED {s['inferred']} · "
              f"self-corrections {s['self_corrections']} · tok {s['tokens_in'] + s['tokens_out']:,} · "
              f"{run['duration_s']}s · evidence RO {'✓' if sha_match else '✗ MISMATCH'} · "
              f"pre==post {'✓' if sha_match else '✗'}{theme.RESET}")
    theme.out(f"{theme.ASH}report: {report_dir}{theme.RESET}")
    mount.cleanup(ev)
    return 0


def _prewarm(server_env: dict, report_dir: str) -> None:
    saved = {k: os.environ.get(k) for k in server_env}
    try:
        os.environ.update({k: v for k, v in server_env.items() if v is not None})
        # Build CFG fresh against this env, then build the indices.
        import importlib
        import mcp_server.config as cfgmod
        importlib.reload(cfgmod)
        from mcp_server.ntfs import usn as usnmod, mft as mftmod
        importlib.reload(usnmod)
        importlib.reload(mftmod)
        try:
            mftmod.ensure_mft_csv()
        except Exception as exc:  # honest-degrade; the server will retry/lazy-build
            theme.out(f"{theme.ASH}  prepare: MFT index pending ({str(exc)[:80]}){theme.RESET}")
        try:
            usnmod.ensure_usn_csv()
        except Exception as exc:
            theme.out(f"{theme.ASH}  prepare: $J index pending ({str(exc)[:80]}){theme.RESET}")
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _run_spoliation(server_env: dict):
    """Run the structural spoliation attempts against the live surface (fast)."""
    saved = {k: os.environ.get(k) for k in server_env}
    try:
        os.environ.update({k: v for k, v in server_env.items() if v is not None})
        import importlib
        import mcp_server.config as cfgmod
        importlib.reload(cfgmod)
        import mcp_server.safety as smod
        importlib.reload(smod)
        from tests.spoliation import spoliation_fuzz as sf
        importlib.reload(sf)
        return sf.run_spoliation(with_injection=False, do_hash=False)
    except Exception as exc:  # never let the integrity test break a run
        theme.out(f"{theme.ASH}  spoliation harness skipped: {str(exc)[:90]}{theme.RESET}")
        return None
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


if __name__ == "__main__":
    raise SystemExit(main())
