"""The seven typed, read-only forensic functions — Stomped's entire surface.

    enumerate_mft         score clean-but-active candidate inodes
    mft_si_fn             the $SI vs $FN MACB check (the textbook hypothesis)
    usn_events            the $UsnJrnl:$J records for an inode, USN-ordered
    logfile_attr_changes  $LogFile second-layer corroboration
    reconstruct_timeline  USN-ordered timeline + the deterministic verdict
    vol_mft_memory        disk-vs-RAM MFT cross-check (Volatility 3)
    carve_residual_usn    residual USN signature carve (rotated-$J fallback)

None takes a free-form command. There is no eighth function that writes,
mounts, deletes, or shells out. That absence is the architectural guardrail.
"""

from __future__ import annotations

from datetime import datetime

from . import confidence
from .ntfs import mft, usn, logfile, mftscan, carve


def _parse_dt(s: str | None):
    if not s:
        return None
    import re
    m = re.search(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})", s)
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1).replace("T", " "), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


# --- the four primitives -----------------------------------------------------

def enumerate_mft(filter: str = "clean-but-active", limit: int = 40) -> dict:
    return mft.enumerate_candidates(filter, limit)


def mft_si_fn(inode: int) -> dict:
    return mft.mft_si_fn(int(inode))


def usn_events(inode: int, limit: int = 64) -> dict:
    return usn.usn_events(int(inode), limit)


def logfile_attr_changes(inode: int) -> dict:
    return logfile.logfile_attr_changes(int(inode))


def vol_mft_memory(inode: int | None = None, name: str | None = None) -> dict:
    return mftscan.vol_mft_memory(inode if inode is None else int(inode), name)


def carve_residual_usn(region: str = "auto", max_records: int = 64) -> dict:
    return carve.carve_residual_usn(region, max_records)


# --- the assembler / verdict-maker ------------------------------------------

def _journal_contradicts(si_created: str, usn_block: dict) -> tuple[bool, str]:
    """Does the journal witness real activity that contradicts the claimed $SI?"""
    si_dt = _parse_dt(si_created)
    first_create = _parse_dt(usn_block.get("journal_first_create"))
    window = usn_block.get("journal_activity_window")
    win0 = _parse_dt(window[0]) if window else None
    real = first_create or win0
    if not usn_block.get("record_count"):
        return False, ("journal is silent for this inode (no $UsnJrnl records) — "
                       "nothing contradicts the timestamps")
    if not si_dt or not real:
        return False, "journal present but timestamps incomparable; treated as no contradiction"
    gap_days = (real - si_dt).days
    if gap_days > 2:
        return True, (f"journal first witnessed this inode on {real.date()} — "
                      f"{gap_days} days AFTER its claimed $SI creation {si_dt.date()}. "
                      f"The file is newer than it claims: the $SI is backdated.")
    if gap_days < -2:
        return True, (f"journal activity precedes the claimed creation by {-gap_days} days "
                      "— timestamps are inconsistent with the journal order.")
    return False, "journal order is consistent with the claimed creation"


def reconstruct_timeline(inode_set, order_by: str = "USN", supersedes_step: int | None = None) -> dict:
    """Rebuild the true timeline ordered by USN and emit the deterministic verdict.

    This is the self-correction action: it gathers every available layer for the
    inode(s), orders events by the attacker-independent USN, and asks
    `confidence.assess` for the tri-state verdict. Confidence is computed here,
    server-side, from real layer agreement — never from the model's self-report.
    """
    if isinstance(inode_set, int):
        inode_set = [inode_set]
    inode_set = [int(i) for i in inode_set]

    per_inode = []
    merged_events = []
    for inode in inode_set:
        si = mft_si_fn(inode)
        ub = usn_events(inode)
        lf = logfile_attr_changes(inode)
        mem = vol_mft_memory(inode, si.get("fn_name"))

        si_created = si.get("si", {}).get("created", "")
        contradicts, why = _journal_contradicts(si_created, ub)
        # Layers only count toward a STOMP verdict when there IS a contradiction.
        # A $LogFile/memory hit on a legitimately-created file carries the REAL
        # $SI write — benign, not corroboration of a backdate.
        if not contradicts:
            layer_usn = layer_logfile = layer_memory = False
            a = confidence.clean(bool(ub.get("record_count")))
        else:
            layer_usn = bool(ub.get("record_count"))
            layer_logfile = bool(lf.get("corroborates_backdate"))
            layer_memory = bool(mem.get("available") and mem.get("found"))
            a = confidence.assess(layer_usn, layer_logfile, layer_memory)

        for r in ub.get("records", []):
            merged_events.append({**r, "inode": inode})

        per_inode.append({
            "inode": inode,
            "name": si.get("fn_name", ""),
            "claimed_si_created": si_created,
            "claimed_fn_created": si.get("fn", {}).get("created", ""),
            "naive_check": si.get("naive_check", {}).get("verdict"),
            "journal_first_create": ub.get("journal_first_create"),
            "journal_activity_window": ub.get("journal_activity_window"),
            "basic_info_changes": ub.get("basic_info_changes"),
            "rename_pairs": ub.get("rename_pairs"),
            "contradiction": contradicts,
            "contradiction_detail": why,
            "layers": {"usn": layer_usn, "logfile": layer_logfile, "memory": layer_memory},
            "assessment": a.as_dict(),
        })

    merged_events.sort(key=lambda x: x.get("usn", 0))
    return {
        "order_by": order_by,
        "action": "SELF_CORRECTION" if supersedes_step is not None else "timeline",
        "supersedes_step": supersedes_step,
        "inodes": inode_set,
        "true_timeline_usn_ordered": merged_events[:80],
        "findings": per_inode,
        "receipt": "usn_events + mft_si_fn + logfile_attr_changes + vol_mft_memory, re-ranked by USN",
        "confidence_rule": ("1 journal layer -> INFERRED 0.55 | 2 journal layers -> "
                            "CONFIRMED 0.80 | + memory -> 0.94 (deterministic, server-side)"),
    }


# Registry consumed by server.py (name -> (callable, json-schema)).
REGISTRY = {
    "enumerate_mft": (enumerate_mft, {
        "type": "object",
        "properties": {
            "filter": {"type": "string", "default": "clean-but-active",
                       "description": "candidate filter; 'clean-but-active' is the default heuristic"},
            "limit": {"type": "integer", "default": 40},
        },
    }),
    "mft_si_fn": (mft_si_fn, {
        "type": "object",
        "properties": {"inode": {"type": "integer", "description": "MFT entry number"}},
        "required": ["inode"],
    }),
    "usn_events": (usn_events, {
        "type": "object",
        "properties": {"inode": {"type": "integer"}, "limit": {"type": "integer", "default": 64}},
        "required": ["inode"],
    }),
    "logfile_attr_changes": (logfile_attr_changes, {
        "type": "object",
        "properties": {"inode": {"type": "integer"}},
        "required": ["inode"],
    }),
    "reconstruct_timeline": (reconstruct_timeline, {
        "type": "object",
        "properties": {
            "inode_set": {"type": "array", "items": {"type": "integer"},
                          "description": "inodes to place on the USN-ordered timeline"},
            "order_by": {"type": "string", "enum": ["USN", "MACB"], "default": "USN"},
            "supersedes_step": {"type": "integer",
                                "description": "the earlier step this verdict overturns (self-correction)"},
        },
        "required": ["inode_set"],
    }),
    "vol_mft_memory": (vol_mft_memory, {
        "type": "object",
        "properties": {"inode": {"type": "integer"}, "name": {"type": "string"}},
    }),
    "carve_residual_usn": (carve_residual_usn, {
        "type": "object",
        "properties": {"region": {"type": "string", "default": "auto"},
                       "max_records": {"type": "integer", "default": 64}},
    }),
}
