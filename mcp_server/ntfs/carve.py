"""Residual USN carving — the fallback witness when `$UsnJrnl:$J` has rotated.

`$J` is a circular journal; the deciding record can age out. This module
recovers USN records *independently of the MFTECmd parse* by scanning a region
for the `USN_RECORD_V2` binary signature (MajorVersion 2, MinorVersion 0). It is
a real, second-path recovery: if it finds the same records, that is independent
corroboration; if `$J` is empty/rotated, it is the last witness before a finding
must degrade to INFERRED.

Default region is the extracted `$J` blob (real USN bytes); a caller may point
it at an unallocated/slack export instead.
"""

from __future__ import annotations

import os
import struct
from datetime import datetime, timedelta

from ..config import CFG

_EPOCH = datetime(1601, 1, 1)
_REASONS = {
    0x00000100: "FileCreate", 0x00000200: "FileDelete", 0x00008000: "BasicInfoChange",
    0x00001000: "RenameNewName", 0x00002000: "RenameOldName", 0x00000002: "DataExtend",
    0x00000001: "DataOverwrite", 0x80000000: "Close", 0x00000004: "DataTruncation",
}


def _ft(ticks: int):
    try:
        return _EPOCH + timedelta(microseconds=ticks / 10)
    except (OverflowError, ValueError):
        return None


def _reasons(mask: int) -> list[str]:
    return [name for bit, name in _REASONS.items() if mask & bit]


def carve_residual_usn(region: str = "auto", max_records: int = 64) -> dict:
    """Scan a region for USN_RECORD_V2 structures. Returns recovered records."""
    if region in ("auto", "", None):
        path = CFG.work_path("usnj.bin")
        if not os.path.exists(path):
            return {"available": False, "reason": "no $J blob extracted yet; nothing to carve",
                    "receipt": "carve_residual_usn skipped — no $J blob in WORK"}
    else:
        # Always scope the region to WORK by basename — the model cannot point the
        # carver at an arbitrary absolute path (closes a read-only info-leak nit).
        path = CFG.work_path(os.path.basename(region))
    if not os.path.exists(path):
        return {"available": False, "reason": f"region not found in WORK: {os.path.basename(str(region))}",
                "receipt": "carve_residual_usn — region not present in WORK"}

    # Bounded read — scan at most CAP bytes (the tail, where the most recent
    # residual records live) so a multi-GB $J never exhausts memory.
    cap = 512 * 1024 * 1024
    fsize = os.path.getsize(path)
    with open(path, "rb") as fh:
        if fsize > cap:
            fh.seek(fsize - cap)
            data = fh.read(cap)
        else:
            data = fh.read()
    n = len(data)
    recovered = []
    i = 0
    scanned = 0
    # USN_RECORD_V2: u32 RecordLength, u16 Major(=2), u16 Minor(=0), u64 FRN,
    # u64 ParentFRN, u64 Usn, u64 TimeStamp, u32 Reason, ...
    while i < n - 60 and len(recovered) < max_records:
        # signature: Major=2, Minor=0 at offset+4
        if data[i + 4:i + 8] == b"\x02\x00\x00\x00":
            rec_len = struct.unpack_from("<I", data, i)[0]
            if 60 <= rec_len <= 1024 and i + rec_len <= n:
                frn = struct.unpack_from("<Q", data, i + 8)[0] & 0xFFFFFFFFFFFF
                usn = struct.unpack_from("<Q", data, i + 32)[0]
                ts = struct.unpack_from("<Q", data, i + 40)[0]
                reason = struct.unpack_from("<I", data, i + 48)[0]
                dt = _ft(ts)
                if dt and 2000 <= dt.year <= 2100:
                    recovered.append({
                        "entry": frn, "usn": usn, "ts": str(dt)[:23],
                        "reasons": _reasons(reason),
                    })
                    scanned += 1
                    i += rec_len
                    continue
        i += 8
    return {
        "available": True,
        "region": os.path.basename(path),
        "region_bytes": n,
        "region_total_bytes": fsize,
        "scanned_tail": fsize > n,
        "records_recovered": len(recovered),
        "sample": recovered[:max_records],
        "receipt": f"USN_RECORD_V2 signature carve over {os.path.basename(path)}",
        "note": ("Independent of the MFTECmd parse. Same records => corroboration; "
                 "empty $J but carved residuals => the last witness before INFERRED."),
    }
