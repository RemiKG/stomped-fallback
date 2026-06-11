"""Evidence preparation — the env/SSH seam, read-only mounting, and hashing.

This runs in the *orchestrator* (trusted setup), not in the agent. It resolves
the evidence source in the documented order (positional -> STOMPED_EVIDENCE ->
--sift-ssh -> bundled sample), opens an E01 read-only with `ewfmount`, and
computes pre/post SHA-256 to prove zero writes. The agent never sees `ewfmount`
or any of this — its world is the typed read-only surface over the result.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from dataclasses import dataclass, field

_E01_EXTS = (".e01", ".E01", ".ex01", ".s01")
_RAW_EXTS = (".raw", ".dd", ".img", ".bin", ".mem", ".ntfs", ".vhd")


@dataclass
class Evidence:
    source_path: str
    raw_path: str
    offset: int = 0
    kind: str = "raw"
    is_sample: bool = False
    integrity: str = ""
    mount_point: str | None = None
    extra: dict = field(default_factory=dict)


def _run(cmd: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, shell=False)


def resolve_source(positional: str | None, sample_path: str | None) -> tuple[str | None, bool]:
    """Return (path, is_sample). Order: positional -> STOMPED_EVIDENCE -> sample."""
    cand = positional or os.environ.get("STOMPED_EVIDENCE")
    if cand and os.path.exists(cand):
        return cand, False
    if sample_path and os.path.exists(sample_path):
        return sample_path, True
    return cand, False  # may be a remote path the caller will handle


def prepare(source_path: str, work_dir: str, is_sample: bool = False) -> Evidence:
    """Mount/locate a read-only raw the SleuthKit tools can address at an offset."""
    ext = os.path.splitext(source_path)[1].lower()
    os.makedirs(work_dir, exist_ok=True)

    if ext in (e.lower() for e in _E01_EXTS):
        mp = os.path.join(work_dir, "ewf")
        os.makedirs(mp, exist_ok=True)
        raw = os.path.join(mp, "ewf1")
        if not os.path.exists(raw):
            # ewfmount is read-only by construction; the E01 is a sealed container.
            r = _run(["ewfmount", source_path, mp], timeout=120)
            if not os.path.exists(raw):
                raise RuntimeError(f"ewfmount failed: {r.stderr.strip()[:200]}")
        return Evidence(
            source_path=source_path, raw_path=raw, offset=0, kind="e01",
            mount_point=mp,
            integrity="ewfmount read-only (immutable E01 container); write -> EROFS",
        )

    if ext in _RAW_EXTS or _looks_raw(source_path):
        kind = "sample-ntfs" if is_sample else "raw"
        return Evidence(
            source_path=source_path, raw_path=source_path, offset=0, kind=kind,
            is_sample=is_sample,
            integrity=("bundled-but-real sample, opened read-only"
                       if is_sample else "raw image opened read-only"),
        )

    # Directory of E01 segments
    if os.path.isdir(source_path):
        segs = [f for f in os.listdir(source_path) if f.lower().endswith(_E01_EXTS)]
        if segs:
            first = os.path.join(source_path, sorted(segs)[0])
            return prepare(first, work_dir, is_sample)

    raise RuntimeError(f"unrecognized evidence: {source_path}")


def _looks_raw(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(512)
        return head[3:7] == b"NTFS" or head[510:512] == b"\x55\xAA"
    except OSError:
        return False


def cleanup(ev: Evidence) -> None:
    if ev.mount_point and os.path.ismount(ev.mount_point):
        _run(["fusermount", "-u", ev.mount_point], timeout=30)


def ewfinfo_hash(e01_path: str) -> dict | None:
    """The E01's stored acquisition hash (chain-of-custody anchor) — instant.

    An EnCase E01 seals the acquired data under an MD5/SHA-1 computed at
    acquisition. `ewfinfo` reports it without re-reading the 23.7 GB; combined
    with the read-only mount and the spoliation result it proves the image is
    untouched far more cheaply than re-hashing a multi-GB file over a slow share.
    """
    try:
        r = _run(["ewfinfo", e01_path], timeout=60)
    except Exception:
        return None
    md5 = sha1 = None
    for line in r.stdout.splitlines():
        s = line.strip()
        low = s.lower()
        if (low.startswith("md5:") or low.startswith("md5 hash calculated over data")) and ":" in s:
            md5 = s.split(":", 1)[1].strip()
        elif (low.startswith("sha1:") or low.startswith("sha1 hash calculated over data")) and ":" in s:
            sha1 = s.split(":", 1)[1].strip()
    if md5 or sha1:
        return {"md5": md5, "sha1": sha1}
    return None


def sha256(path: str, algo: str = "sha256") -> str | None:
    if algo == "none":
        return None
    h = hashlib.new(algo)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()
