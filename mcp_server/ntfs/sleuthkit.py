"""The Sleuth Kit wrappers — read-only, offset-pinned.

Every call goes through `safety.run`, so it is impossible to ask these helpers
to mount read-write, redirect onto evidence, or run a non-allowlisted binary.
The offset (`-o`) and image come from `Config`, never from the model.
"""

from __future__ import annotations

import os

from ..config import CFG
from .. import safety


def _img() -> str:
    return CFG.require_image()


def _off() -> list[str]:
    return ["-o", str(CFG.offset)]


def fsstat() -> str:
    return safety.run("fsstat", [*_off(), _img()]).stdout


def istat(inode: int) -> str:
    """Raw `istat -o <off> <image> <inode>` text (the authoritative $SI/$FN)."""
    r = safety.run("istat", [*_off(), _img(), str(int(inode))])
    if r.rc != 0 and not r.stdout.strip():
        raise RuntimeError(f"istat failed for inode {inode}: {r.stderr.strip()[:200]}")
    return r.stdout


def fls_dir(inode: int) -> list[str]:
    """List a single directory (one level) — `fls -o <off> <image> <inode>`."""
    return [l for l in safety.run("fls", [*_off(), _img(), str(int(inode))]).stdout.splitlines() if l.strip()]


def fls_recursive_paths() -> list[str]:
    """`fls -o <off> -r -p <image>` — full path listing. Heavy; used sparingly."""
    return safety.run("fls", [*_off(), "-r", "-p", _img()], timeout=3600).stdout.splitlines()


def icat_to_work(spec: str, out_name: str) -> str:
    """Extract a stream by inode (or `inode-type-id` for a named ADS such as
    `$UsnJrnl:$J`) into the WORK dir. Returns the output path.

    The destination is always under `STOMPED_WORK`; `run_to_file` asserts it is
    not an evidence path, so this can only ever read evidence and write scratch.
    """
    out_path = CFG.work_path(out_name)
    r = safety.run_to_file("icat", [*_off(), _img(), spec], out_path)
    if r.rc != 0 and os.path.getsize(out_path) == 0:
        raise RuntimeError(f"icat failed for {spec}: {r.stderr.strip()[:200]}")
    return out_path


def find_inode_by_path(path_suffix: str) -> int | None:
    """Resolve an inode from a path suffix using a recursive `fls -p` listing.

    `path_suffix` is matched case-insensitively against the tail of each entry
    (e.g. ``$Extend/$UsnJrnl``). Returns the first matching regular inode.
    """
    suffix = path_suffix.lower().replace("\\", "/")
    for line in fls_recursive_paths():
        # fls -p lines look like: "r/r 127730-128-2:	$Extend/$UsnJrnl"
        if ":" not in line:
            continue
        meta, _, name = line.partition(":")
        name = name.strip().lower().replace("\\", "/")
        if name.endswith(suffix):
            # meta tail is "<inode>-<type>-<id>"; take the leading inode number
            ref = meta.split()[-1]
            try:
                return int(ref.split("-")[0])
            except ValueError:
                continue
    return None
