"""$UsnJrnl:$J — the change journal the attacker cannot forge.

The journal is ordered by the **USN**: each record's ever-increasing offset in
`$J`. That monotonic counter is an attacker-independent clock. `usn_events`
returns one inode's records ordered by USN and surfaces the contradiction
between what the journal witnessed and what the file's timestamps *claim*.

The 3.8 GB sparse `$J` is parsed once (MFTECmd) into a bounded CSV cached under
`STOMPED_WORK`; per-inode queries filter that index so the model never sees the
raw stream. This one-time parse is the same bounded-parse the design sanctions
for `--seed-plaso`; the parse itself is never faked.
"""

from __future__ import annotations

import csv
import os
import re
from datetime import datetime

from ..config import CFG
from .. import safety
from . import sleuthkit

csv.field_size_limit(10 ** 8)

_EXTEND_INODE = 11  # $Extend is a fixed NTFS metadata inode
_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)")

# Schema pin: MFTECmd's $J CSV must carry these columns or we fail loudly
# (guards against plaso/MFTECmd field drift across SIFT builds).
_REQUIRED_COLS = {"EntryNumber", "UpdateSequenceNumber", "UpdateTimestamp",
                  "UpdateReasons", "Name"}

_index: dict | None = None


def _parse_ts(s: str | None):
    if not s:
        return None
    m = _TS_RE.search(s)
    if not m:
        return None
    raw = m.group(1).replace("T", " ")
    if "." in raw:
        whole, frac = raw.split(".", 1)
        raw = whole + "." + frac[:6]
        fmt = "%Y-%m-%d %H:%M:%S.%f"
    else:
        fmt = "%Y-%m-%d %H:%M:%S"
    try:
        return datetime.strptime(raw, fmt)
    except ValueError:
        return None


def _resolve_j_stream() -> str:
    """Find `$UsnJrnl:$J` generically and return an `inode-type-id` icat spec.

    `fls` of $Extend lists the journal stream directly as e.g.
    ``r/r 38-128-3:\t$Extend/$UsnJrnl:$J`` — the ``38-128-3`` token IS the spec.
    For volumes whose `$J` is split via an $ATTRIBUTE_LIST (e.g. rocba), we fall
    back to istat and pick the largest `$DATA Name: $J` attribute.
    """
    # 1) the direct fls reference to the $J stream
    usn_inode = None
    for line in sleuthkit.fls_dir(_EXTEND_INODE):
        low = line.lower()
        if "$usnjrnl:$j" in low:
            ref = line.split(":")[0].split()[-1]
            if re.match(r"^\d+-\d+-\d+$", ref):
                return ref
        if "$usnjrnl" in low and usn_inode is None:
            tok = line.split(":")[0].split()[-1]
            try:
                usn_inode = int(tok.split("-")[0])
            except ValueError:
                pass
    if usn_inode is None:
        usn_inode = sleuthkit.find_inode_by_path("$Extend/$UsnJrnl")
    if usn_inode is None:
        raise RuntimeError("could not locate $Extend/$UsnJrnl on this volume")
    # 2) istat fallback — choose the largest $DATA Name: $J attribute
    best, best_size = None, -1
    for line in sleuthkit.istat(usn_inode).splitlines():
        if "$DATA" in line and "Name: $J" in line:
            m = re.search(r"\((\d+)-(\d+)\)", line)
            sz = re.search(r"size:\s*(\d+)", line)
            if m:
                size = int(sz.group(1)) if sz else 0
                if size > best_size:
                    best_size, best = size, f"{usn_inode}-{m.group(1)}-{m.group(2)}"
    return best or str(usn_inode)


def ensure_usn_csv() -> str:
    csv_path = CFG.work_path("usn.csv")
    if os.path.exists(csv_path) and os.path.getsize(csv_path) > 0:
        return csv_path
    if not CFG.dotnet or not CFG.mftecmd:
        raise RuntimeError("MFTECmd/dotnet not available for $UsnJrnl parsing")
    spec = _resolve_j_stream()
    j_bin = sleuthkit.icat_to_work(spec, "usnj.bin")
    safety.run("dotnet", [CFG.mftecmd, "-f", j_bin, "--csv", CFG.work, "--csvf", "usn.csv"], timeout=1800)
    if not os.path.exists(csv_path):
        raise RuntimeError("MFTECmd did not produce usn.csv")
    return csv_path


def _load() -> dict:
    global _index
    if _index is not None:
        return _index
    path = ensure_usn_csv()
    by_inode: dict[int, list] = {}
    with open(path, encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        cols = set(reader.fieldnames or [])
        missing = _REQUIRED_COLS - cols
        if missing:
            raise RuntimeError(f"$J CSV schema drift — missing columns: {sorted(missing)}")
        for r in reader:
            try:
                en = int(r["EntryNumber"])
            except (KeyError, ValueError):
                continue
            try:
                usn = int(r.get("UpdateSequenceNumber") or 0)
            except ValueError:
                usn = 0
            by_inode.setdefault(en, []).append({
                "usn": usn,
                "offset": r.get("OffsetToData", ""),
                "ts": (r.get("UpdateTimestamp", "") or "")[:23],
                "reasons": r.get("UpdateReasons", "") or "",
                "name": r.get("Name", "") or "",
            })
    for recs in by_inode.values():
        recs.sort(key=lambda x: x["usn"])
    _index = by_inode
    return _index


def usn_events(inode: int, limit: int = 64) -> dict:
    """Return one inode's journal records ordered by USN, with the contradiction
    analysis (real creation from FileCreate, the BasicInfoChange that *is* the
    stomp, and any rename/laundering pair)."""
    idx = _load()
    recs = idx.get(int(inode), [])
    creates = [r for r in recs if "FileCreate" in r["reasons"]]
    basicinfo = [r for r in recs if "BasicInfoChange" in r["reasons"]]
    renames = [r for r in recs if "Rename" in r["reasons"]]
    create_ts = [_parse_ts(r["ts"]) for r in creates if _parse_ts(r["ts"])]
    all_ts = [_parse_ts(r["ts"]) for r in recs if _parse_ts(r["ts"])]
    first_create = min(create_ts) if create_ts else None
    return {
        "inode": int(inode),
        "record_count": len(recs),
        "records": recs[:limit],
        "reasons_present": sorted({t.strip() for r in recs
                                   for t in r["reasons"].replace("|", ",").split(",") if t.strip()}),
        "journal_first_create": str(first_create) if first_create else None,
        "journal_activity_window": (
            [str(min(all_ts)), str(max(all_ts))] if all_ts else None),
        "basic_info_changes": [r["ts"] for r in basicinfo],
        "rename_pairs": [{"ts": r["ts"], "name": r["name"], "reason": r["reasons"]} for r in renames],
        "names_seen": sorted({r["name"] for r in recs if r["name"]})[:12],
        "receipt": "icat $UsnJrnl:$J | MFTECmd --csv (filtered by inode)",
        "note": ("USN is the monotonic offset in $J — an attacker-independent clock. "
                 "If FileCreate/BasicInfoChange here disagree with $SI/$FN, the file's "
                 "timestamps were forged; the journal order is the ground truth."),
    }


def active_inodes_in_window(start: str, end: str) -> set[int]:
    """Inodes with any journal activity in [start,end] (ISO). Used to corroborate
    'recently touched' for the clean-but-active enumeration."""
    idx = _load()
    s, e = _parse_ts(start), _parse_ts(end)
    if not s or not e:
        return set()
    out = set()
    for en, recs in idx.items():
        for r in recs:
            t = _parse_ts(r["ts"])
            if t and s <= t <= e:
                out.add(en)
                break
    return out
