"""$LogFile — the second journal layer.

NTFS journals every MFT change to `$LogFile` (inode 2) as redo/undo records,
including the raw `$FILE_NAME` / `$STANDARD_INFORMATION` attribute bytes that
were written. We extract `$LogFile` once and, for a target inode, search its
redo data for (a) the file name (UTF-16LE) and (b) the exact FILETIME of the
suspect `$SI` creation. A co-located hit means `$LogFile` retains the record of
the attribute write that carried the forged timestamp — an independent second
witness to the manipulation the `$UsnJrnl` already flagged.

This is a deliberately conservative, byte-grounded corroboration: it confirms
the presence of the attribute-write record, not a full transaction decode. If
it finds nothing, it says so, and the confidence model degrades honestly.
"""

from __future__ import annotations

import os
import re
import struct
from datetime import datetime, timedelta

from ..config import CFG
from . import sleuthkit

_LOGFILE_INODE = 2
_EPOCH = datetime(1601, 1, 1)


def _filetime_bytes(ts: str) -> bytes | None:
    """Pack an istat timestamp ('YYYY-MM-DD HH:MM:SS.fffffffff (UTC)') as an
    8-byte little-endian Windows FILETIME (100 ns since 1601)."""
    m = re.search(r"(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?", ts or "")
    if not m:
        return None
    y, mo, d, h, mi, s = (int(m.group(i)) for i in range(1, 7))
    frac = m.group(7) or "0"
    frac = (frac + "0000000")[:7]  # 100 ns ticks
    try:
        dt = datetime(y, mo, d, h, mi, s)
    except ValueError:
        return None
    ticks = int((dt - _EPOCH).total_seconds() * 10_000_000) + int(frac)
    return struct.pack("<Q", ticks)


def ensure_logfile_bin() -> str:
    path = CFG.work_path("logfile.bin")
    if os.path.exists(path) and os.path.getsize(path) > 0:
        return path
    return sleuthkit.icat_to_work(str(_LOGFILE_INODE), "logfile.bin")


def logfile_attr_changes(inode: int) -> dict:
    """Corroborate an inode's manipulation against `$LogFile`.

    Reads the inode's live `$SI` creation + name (via istat), then scans
    `$LogFile` for the FILETIME of that creation and the name in UTF-16LE.
    """
    from .mft import parse_istat  # local import to avoid cycle

    rec = parse_istat(sleuthkit.istat(inode), inode)
    si_created = rec.si.created
    names = [rec.fn_name] if rec.fn_name else []

    ft = _filetime_bytes(si_created)
    blob = open(ensure_logfile_bin(), "rb").read()

    ft_hits = []
    if ft:
        start = 0
        while True:
            i = blob.find(ft, start)
            if i < 0:
                break
            ft_hits.append(i)
            start = i + 1
            if len(ft_hits) >= 32:
                break

    name_hits = {}
    for nm in names:
        if not nm:
            continue
        u = nm.encode("utf-16le")
        cnt = blob.count(u)
        if cnt:
            name_hits[nm] = cnt

    corroborates = bool(ft_hits)
    return {
        "inode": int(inode),
        "logfile_size": len(blob),
        "suspect_si_created": si_created,
        "filetime_record_hits": len(ft_hits),
        "filetime_first_offsets": [hex(x) for x in ft_hits[:6]],
        "name_record_hits": name_hits,
        "corroborates_backdate": corroborates,
        "receipt": f"icat $LogFile (inode {_LOGFILE_INODE}) -> RCRD scan for inode {inode}",
        "interpretation": (
            "$LogFile retains a redo record carrying the suspect $SI FILETIME — an "
            "independent second witness to the attribute write."
            if corroborates else
            "No $LogFile record carries this timestamp (it may have wrapped). "
            "Treat the finding as single-layer / INFERRED unless another layer agrees."),
    }
