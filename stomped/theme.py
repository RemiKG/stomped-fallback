"""The dark-editorial terminal skin — Stomped's on-screen "UI".

Register: calm, exact, honest. Ground #16161A, text #E8E4DA, accent Ember
#E08A4B, dim Ash #6E6A63. No red, no klaxon — a contradiction is set in calm
Ember, the way a senior says "hang on". Three things are always legible:
what KIND of statement this is (reasoning › vs finding box vs contradiction ⊥),
how SURE the agent is (CONFIRMED/INFERRED + confidence), and what TOOL
EXECUTION backs it (the ◦ receipt). Every live numeral is monospace.
"""

from __future__ import annotations

import os
import sys

_USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None \
    and os.environ.get("STOMPED_NO_COLOR") is None


def _c(r: int, g: int, b: int) -> str:
    return f"\x1b[38;2;{r};{g};{b}m" if _USE_COLOR else ""


EMBER = _c(0xE0, 0x8A, 0x4B)
BONE = _c(0xE8, 0xE4, 0xDA)
ASH = _c(0x6E, 0x6A, 0x63)
RESET = "\x1b[0m" if _USE_COLOR else ""
DIM = "\x1b[2m" if _USE_COLOR else ""
BOLD = "\x1b[1m" if _USE_COLOR else ""


def out(s: str = "") -> None:
    sys.stdout.write(s + "\n")
    sys.stdout.flush()


def header(case: str, evidence: str, integrity: str, sample: bool = False) -> None:
    out()
    out(f"{EMBER}▪ stomped {BONE}0.9 · custom MCP server (pattern B) · 7 typed read-only functions{RESET}")
    tag = "  (bundled sample)" if sample else ""
    out(f"  evidence {BONE}{evidence}{RESET}{ASH}{tag} · mounted RO ✓{RESET}")
    out(f"  {ASH}rule — timestamps are attacker-controlled; the USN only ever increases.{RESET}")
    out(f"  {ASH}       I rank evidence by journal order, never by the clock.{RESET}")
    out()


def reasoning(text: str) -> None:
    for i, line in enumerate(_wrap(text, 76)):
        prefix = f"{ASH}› " if i == 0 else f"{ASH}  "
        out(f"{prefix}{line}{RESET}")


def narration(text: str) -> None:
    for line in _wrap(text, 78):
        out(f"{BONE}{line}{RESET}")


def tool_call(fn: str, args: dict) -> None:
    arg = ", ".join(f"{k}={v}" for k, v in (args or {}).items())
    out(f"{ASH}› calling {BONE}{fn}{ASH}({arg}) …{RESET}")


def receipt(text: str) -> None:
    out(f"{ASH}◦ {text}{RESET}")


def contradiction(text: str) -> None:
    out(f"{EMBER}⊥ CONTRADICTION — flagged, not asserted{RESET}")
    for line in _wrap(text, 76):
        out(f"{EMBER}  {line}{RESET}")


def self_correction(text: str) -> None:
    out(f"{EMBER}› self-correcting → {text}{RESET}")


def confirmed_box(name: str, inode: int, claim: str, conf: float,
                  layers: list, receipt_line: str) -> None:
    w = 66
    out(f"{EMBER}┌─ CONFIRMED {'─' * (w - 24)} conf {conf:.2f} ─┐{RESET}")
    for line in _wrap(f"{name} (inode {inode}): {claim}", w):
        out(f"{EMBER}│{RESET} {BONE}{line.ljust(w)}{RESET} {EMBER}│{RESET}")
    out(f"{EMBER}│{RESET} {ASH}▸ layers: {' + '.join(layers)}".ljust(w + len(ASH) + len(RESET) + 10) + f"{EMBER} │{RESET}")
    out(f"{EMBER}│{RESET} {ASH}◦ {receipt_line[:w - 4]}".ljust(w + len(ASH) + len(RESET) + 10) + f"{EMBER} │{RESET}")
    out(f"{EMBER}└{'─' * (w + 12)}┘{RESET}")


def inferred(name: str, inode: int, claim: str, conf: float, receipt_line: str) -> None:
    out(f"{ASH}◇ INFERRED ─ conf {conf:.2f} ─ single-layer{RESET}")
    for line in _wrap(f"{name} (inode {inode}) MAY: {claim}", 76):
        out(f"{ASH}  {line}{RESET}")
    out(f"{ASH}  ◦ {receipt_line}{RESET}")


def status_line(inode, layer, usn, verdict, tokens, secs, ro=True) -> None:
    ro_s = "RO ✓" if ro else "RO?"
    out(f"{BONE}stomped {EMBER}▸{BONE} inode {inode} {EMBER}▸{BONE} layer {layer} "
        f"{EMBER}▸{BONE} USN {usn} {EMBER}▸{BONE} verdict {verdict} "
        f"{EMBER}▸{BONE} tok {tokens:,} {EMBER}▸{BONE} {secs:.1f}s "
        f"{EMBER}▸{BONE} evidence: {ro_s}{RESET}")


def rule() -> None:
    out(f"{ASH}{'─' * 80}{RESET}")


def _wrap(text: str, width: int) -> list[str]:
    words = text.split()
    lines, cur = [], ""
    for wd in words:
        if len(cur) + len(wd) + 1 > width:
            if cur:
                lines.append(cur)
            cur = wd
        else:
            cur = (cur + " " + wd).strip()
    if cur:
        lines.append(cur)
    return lines or [""]


# --- live stream renderer ----------------------------------------------------

class LiveView:
    """Render the dark-editorial live view from Claude Code stream events."""

    def __init__(self) -> None:
        self.tool_names: dict[str, str] = {}
        self.tokens = 0
        self.last_inode = "—"
        self.last_usn = "—"

    def feed(self, ev: dict) -> None:
        et = ev.get("type")
        if et == "assistant":
            msg = ev.get("message", {})
            self.tokens += (msg.get("usage", {}) or {}).get("output_tokens", 0)
            for block in msg.get("content", []):
                bt = block.get("type")
                if bt == "thinking" and block.get("thinking", "").strip():
                    reasoning(block["thinking"].strip())
                elif bt == "text" and block.get("text", "").strip():
                    narration(block["text"].strip())
                elif bt == "tool_use":
                    name = block.get("name", "")
                    if name.startswith("mcp__stomped__"):
                        fn = name[len("mcp__stomped__"):]
                        self.tool_names[block.get("id", "")] = fn
                        args = block.get("input", {}) or {}
                        if args.get("inode"):
                            self.last_inode = args["inode"]
                        tool_call(fn, args)
        elif et == "user":
            msg = ev.get("message", {})
            for block in (msg.get("content", []) if isinstance(msg.get("content"), list) else []):
                if block.get("type") == "tool_result":
                    self._result(block)

    def _result(self, block: dict) -> None:
        import json
        fn = self.tool_names.get(block.get("tool_use_id", ""))
        content = block.get("content")
        text = "".join(c.get("text", "") for c in content if isinstance(c, dict)) \
            if isinstance(content, list) else (content or "")
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, TypeError):
            return
        if fn == "mft_si_fn":
            nc = data.get("naive_check", {})
            receipt(f"{data.get('receipt','istat')}")
            out(f"  {BONE}$SI {nc.get('si_created','')}{RESET}")
            out(f"  {BONE}$FN {nc.get('fn_created','')}{RESET}")
            verdict = nc.get("verdict", "")
            colour = ASH if "NEGATIVE" in verdict else EMBER
            out(f"  {colour}{nc.get('reading','')}{RESET}")
        elif fn == "usn_events":
            fc = data.get("journal_first_create")
            if fc:
                contradiction(f"journal first witnessed this inode at {fc}; "
                              f"reasons {', '.join(data.get('reasons_present', [])[:5])}. "
                              "The clock claims older.")
                self.last_usn = (data.get("records", [{}])[0] or {}).get("offset", self.last_usn)
        elif fn == "reconstruct_timeline":
            for f in data.get("findings", []):
                a = f.get("assessment", {})
                if a.get("verdict") == "CONFIRMED":
                    confirmed_box(f.get("name", "?"), f.get("inode"),
                                  f.get("contradiction_detail", ""), a.get("confidence", 0),
                                  a.get("layers", []),
                                  f"reconstruct_timeline([{f.get('inode')}], order_by=USN)")
                    status_line(f.get("inode"), f"{len(a.get('layers', []))}/3",
                                self.last_usn, "CONFIRMED", self.tokens, 0.0)
                elif a.get("verdict") == "INFERRED":
                    inferred(f.get("name", "?"), f.get("inode"),
                             f.get("contradiction_detail", ""), a.get("confidence", 0),
                             f"usn_events({f.get('inode')})")
