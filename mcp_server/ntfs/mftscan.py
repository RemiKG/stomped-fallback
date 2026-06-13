"""Volatility 3 disk-vs-RAM cross-check (`windows.mftscan.MFTScan`).

A second, independent axis: does the MFT record cached in memory agree with the
record on disk? Agreement confirms the on-disk record was *not altered after
acquisition* — it raises confidence but is never the load-bearing witness for a
backdate (which is gated on the two journal layers).

Invoked as `vol` (`/usr/local/bin/vol`). The output is parsed and cached once;
per-inode queries filter the cache.
"""

from __future__ import annotations

import csv
import os

from ..config import CFG
from .. import safety

csv.field_size_limit(10 ** 8)
_cache: list[dict] | None = None


def available() -> bool:
    return bool(CFG.memory and os.path.exists(CFG.memory) and CFG.vol)


def _ensure_csv() -> str | None:
    if not available():
        return None
    out = CFG.work_path("mem_mft.csv")
    if os.path.exists(out) and os.path.getsize(out) > 0:
        return out
    r = safety.run("vol", ["-q", "-r", "csv", "-f", CFG.memory, "windows.mftscan.MFTScan"], timeout=3600)
    if r.stdout.strip():
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(r.stdout)
        return out
    return None


def _load() -> list[dict]:
    global _cache
    if _cache is not None:
        return _cache
    path = _ensure_csv()
    rows: list[dict] = []
    if path:
        with open(path, encoding="utf-8", newline="") as fh:
            for r in csv.DictReader(fh):
                rows.append(r)
    _cache = rows
    return rows


def _get(row: dict, *keys: str) -> str:
    for k in row:
        kl = k.lower()
        for want in keys:
            if want in kl:
                return row[k]
    return ""


def vol_mft_memory(inode: int | None = None, name: str | None = None) -> dict:
    """Find the memory-resident MFT record for an inode (record number) or name."""
    if not available():
        return {
            "available": False,
            "reason": ("memory image not provided/extracted (STOMPED_MEMORY). "
                       "The backdate verdict does not depend on this layer."),
            "receipt": "vol_mft_memory skipped — no memory image (STOMPED_MEMORY unset)",
        }
    rows = _load()
    hits = []
    for r in rows:
        rn = _get(r, "record number", "recordnumber")
        fn = _get(r, "file name", "filename", "name")
        if inode is not None and rn.strip() == str(inode):
            hits.append(r)
        elif name and name.lower() in (fn or "").lower():
            hits.append(r)
    summarized = [{
        "record_number": _get(h, "record number", "recordnumber"),
        "file_name": _get(h, "file name", "filename", "name"),
        "created": _get(h, "created"),
        "modified": _get(h, "modified"),
    } for h in hits[:6]]
    return {
        "available": True,
        "memory_image": os.path.basename(CFG.memory),
        "records_in_memory": len(rows),
        "matches": summarized,
        "found": bool(hits),
        "receipt": f"vol -f {os.path.basename(CFG.memory)} windows.mftscan.MFTScan",
        "interpretation": (
            "Memory-resident MFT record located; compare its $SI/$FN to the on-disk "
            "record. Agreement => disk not altered post-capture (confidence booster)."
            if hits else
            "No matching record cached in memory (the file may have been freed before "
            "capture). Not load-bearing; the journal layers carry the verdict."),
    }
