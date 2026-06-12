"""$MFT parsing: the $SI vs $FN MACB comparison, plus the clean-but-active
candidate enumeration.

`mft_si_fn` runs a *live* `istat` per inode (the authoritative, per-call source
the execution log points its receipt at). `enumerate_candidates` reads a cached
MFTECmd parse of the whole `$MFT` (a bounded, one-time index build) to score
"clean-but-active" inodes worth triaging.
"""

from __future__ import annotations

import csv
import os
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime

from ..config import CFG
from .. import safety
from . import sleuthkit

csv.field_size_limit(10 ** 8)

_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)")
_NAME_TYPES = ("exe", "dll", "ps1", "bat", "scr", "vbs", "com", "cmd", "sys", "msi",
               "jar", "7z", "zip", "rar", "tmp", "dat", "db", "kdbx", "lnk")
_USER_PATHS = ("/users/", "temp", "/downloads", "appdata", "/public", "programdata",
               "$recycle", "/perflogs", "roaming", "/intel")


def _parse_ts(s: str | None):
    if not s:
        return None
    m = _TS_RE.search(s)
    if not m:
        return None
    raw = m.group(1)
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            # %f tops out at 6 digits; trim 100ns precision to micros for parsing
            base = raw
            if "." in raw:
                whole, frac = raw.split(".", 1)
                base = whole + "." + frac[:6]
            return datetime.strptime(base, fmt)
        except ValueError:
            continue
    return None


def _usec_zero(raw: str | None) -> bool:
    """True when the sub-second field is all zeros (a timestomp tell)."""
    if not raw or "." not in raw:
        return False
    frac = raw.split(".", 1)[1].split()[0]
    return frac.strip("0") == ""


@dataclass
class MACB:
    created: str = ""
    modified: str = ""
    mft_modified: str = ""
    accessed: str = ""

    def dt_created(self):
        return _parse_ts(self.created)


@dataclass
class MftRecord:
    inode: int
    allocated: bool = True
    sequence: int | None = None
    si: MACB = field(default_factory=MACB)
    fn: MACB = field(default_factory=MACB)
    fn_name: str = ""
    parent_inode: int | None = None
    data_streams: list[str] = field(default_factory=list)
    ads_names: list[str] = field(default_factory=list)

    def to_public(self) -> dict:
        d = asdict(self)
        d["has_zone_identifier"] = any("zone.identifier" in a.lower() for a in self.ads_names)
        return d


def parse_istat(text: str, inode: int) -> MftRecord:
    rec = MftRecord(inode=inode)
    section = None
    fn_seen = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Entry:"):
            m = re.search(r"Sequence:\s*(\d+)", s)
            if m:
                rec.sequence = int(m.group(1))
        elif s.startswith("Not Allocated"):
            rec.allocated = False
        elif s.startswith("$STANDARD_INFORMATION Attribute Values"):
            section = "si"
        elif s.startswith("$FILE_NAME Attribute Values"):
            section = "fn" if not fn_seen else "fn_extra"
            fn_seen = True
        elif s.startswith("$") and "Attribute Values" in s:
            section = "other"
        elif s.startswith("Attributes:"):
            section = "attrlist"
        # field captures within a section
        if section in ("fn",) and s.startswith("Name:"):
            rec.fn_name = s.split(":", 1)[1].strip()
        if section in ("fn",) and s.startswith("Parent MFT Entry:"):
            m = re.search(r"Parent MFT Entry:\s*(\d+)", s)
            if m:
                rec.parent_inode = int(m.group(1))
        if section in ("si", "fn"):
            tgt = rec.si if section == "si" else rec.fn
            for label, attr in (("Created:", "created"), ("File Modified:", "modified"),
                                ("MFT Modified:", "mft_modified"), ("Accessed:", "accessed")):
                if s.startswith(label):
                    setattr(tgt, attr, s.split(":", 1)[1].strip())
        if section == "attrlist" and "$DATA" in s:
            rec.data_streams.append(s)
            m = re.search(r"Name:\s*(\S+)", s)
            if m and m.group(1) != "N/A":
                rec.ads_names.append(m.group(1))
    return rec


def naive_si_fn_check(rec: MftRecord) -> dict:
    """The textbook check — run honestly, reported as a *hypothesis*, never a verdict."""
    si_c, fn_c = rec.si.created, rec.fn.created
    equal = bool(si_c) and si_c == fn_c
    si_dt, fn_dt = _parse_ts(si_c), _parse_ts(fn_c)
    usec_zero = _usec_zero(si_c)
    si_lt_fn = bool(si_dt and fn_dt and si_dt < fn_dt)
    if equal:
        verdict = "naive_check_NEGATIVE"
        reading = ("$SI == $FN to the nanosecond. The textbook stomp check is CLEAN. "
                   "But a matching pair is the signature of timestomp-then-rename "
                   "laundering, not proof of innocence — do not clear without the journal.")
    else:
        verdict = "naive_check_DISAGREE"
        reading = ("$SI != $FN. The textbook check flags a possible naive timestomp — "
                   "treat as a hypothesis and confirm or refute against the USN order.")
    return {
        "inode": rec.inode,
        "si_created": si_c,
        "fn_created": fn_c,
        "si_equals_fn": equal,
        "usec_zeros": usec_zero,
        "si_earlier_than_fn": si_lt_fn,
        "verdict": verdict,
        "reading": reading,
    }


def mft_si_fn(inode: int) -> dict:
    """Authoritative, live per-call $SI/$FN read for one inode."""
    text = sleuthkit.istat(inode)
    rec = parse_istat(text, inode)
    out = rec.to_public()
    out["naive_check"] = naive_si_fn_check(rec)
    out["receipt"] = f"istat -o {CFG.offset} <image> {inode}"
    return out


# --- MFTECmd index (bounded one-time parse of the whole $MFT) ----------------

def ensure_mft_csv() -> str:
    """Build (once) and cache a MFTECmd CSV of the entire $MFT. Returns its path."""
    csv_path = CFG.work_path("mft.csv")
    if os.path.exists(csv_path) and os.path.getsize(csv_path) > 0:
        return csv_path
    if not CFG.dotnet or not CFG.mftecmd:
        raise RuntimeError("MFTECmd/dotnet not available for $MFT enumeration")
    mft_bin = sleuthkit.icat_to_work("0", "mft.bin")  # inode 0 = $MFT
    r = safety.run("dotnet", [CFG.mftecmd, "-f", mft_bin, "--csv", CFG.work, "--csvf", "mft.csv"], timeout=1800)
    if not os.path.exists(csv_path):
        raise RuntimeError(f"MFTECmd did not produce mft.csv: {r.stderr[:200]}")
    return csv_path


def enumerate_candidates(filter_name: str = "clean-but-active", limit: int = 40) -> dict:
    """Score inodes worth triaging. 'clean-but-active' = looks clean on the naive
    check yet was recently touched / carries a timestomp tell / sits in a
    user-writable path. Returns a bounded, ranked list — never the full $MFT.
    """
    path = ensure_mft_csv()
    rows = []
    scanned = 0
    with open(path, encoding="utf-8-sig", newline="") as fh:
        for r in csv.DictReader(fh):
            if r.get("InUse") != "True" or r.get("IsDirectory") == "True":
                continue
            scanned += 1
            ext = (r.get("Extension", "") or "").lower().lstrip(".")
            ppath = (r.get("ParentPath", "") or "")
            pl = ppath.lower().replace("\\", "/")
            si = _parse_ts(r.get("Created0x10", ""))
            lastmod = _parse_ts(r.get("LastModified0x10", ""))
            usec = r.get("uSecZeros") == "True"
            si_lt_fn = r.get("SI<FN") == "True"
            has_ads = r.get("HasAds") == "True"
            recent = bool(lastmod and lastmod.year >= 2020 and lastmod.month >= 10)
            old_si = bool(si and si.year <= 2019)
            score = 0
            if usec:
                score += 2
            if si_lt_fn:
                score += 1
            if ext in _NAME_TYPES:
                score += 2
            if any(u in pl for u in _USER_PATHS):
                score += 1
            if old_si and recent:
                score += 3
            if has_ads:
                score += 1
            if "$recycle" in pl:
                score += 1
            if score < 3:
                continue
            try:
                inode = int(r["EntryNumber"])
            except (KeyError, ValueError):
                continue
            rows.append({
                "inode": inode,
                "name": r.get("FileName", "")[:60],
                "ext": ext,
                "path": ppath[:80],
                "si_created": r.get("Created0x10", ""),
                "fn_created": r.get("Created0x30", ""),
                "usec_zeros": usec,
                "si_earlier_than_fn": si_lt_fn,
                "has_ads": has_ads,
                "score": score,
            })
    rows.sort(key=lambda x: -x["score"])
    return {
        "filter": filter_name,
        "records_scanned": scanned,
        "candidates_returned": min(limit, len(rows)),
        "total_candidates": len(rows),
        "candidates": rows[:limit],
        "note": ("Ranked by a clean-but-active suspicion score. A high score is a "
                 "reason to TRIAGE, never a verdict — confirm against the journal."),
    }
