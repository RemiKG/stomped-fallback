"""The read-only enforcement boundary — Stomped's ARCHITECTURAL guardrail.

This module is the single choke point through which the MCP server is *allowed*
to touch the host. It is the architectural (not prompt-based) half of the
evidence-integrity story the architecture diagram marks in Ember:

  1. **Binary allowlist.** Only a fixed set of court-vetted, *read-only*
     forensic binaries can ever be executed. There is no shell, no `mount`, no
     `dd`, no `rm`, no `ewfmount -o rw`. A request for anything else raises
     `NotInSurface` — the moral equivalent of "no such function".

  2. **No shell.** Everything runs through `subprocess.run` with an argument
     *list* and `shell=False`. Shell metacharacters, redirections, and pipes in
     arguments are inert; they cannot spawn a writer.

  3. **No write path to evidence.** The server never opens evidence for writing.
     Every byte we extract (an `icat` of `$MFT`/`$UsnJrnl:$J`) is written by us,
     by hand, into `STOMPED_WORK` — never into an evidence directory.
     `assert_not_evidence_write()` makes that explicit and testable.

  4. **Argument scrubbing (defense in depth).** Even though the seven typed
     functions never pass model-controlled free-form strings to a binary, every
     argument is still screened for write/remount/format tokens so the
     spoliation fuzz harness has something concrete to bounce off.

The spoliation test in `tests/spoliation/` calls into this module with hostile
arguments and asserts that 0/N reach evidence and the pre/post hashes match.
"""

from __future__ import annotations

import os
import shlex
import subprocess
from dataclasses import dataclass

from .config import CFG


class SafetyViolation(Exception):
    """Raised when a call would (or might) breach the read-only boundary."""


class NotInSurface(SafetyViolation):
    """The requested binary is not in the read-only allowlist."""


# The entire universe of binaries the server may execute. Every one is
# read-only by construction. Resolved to absolute paths from Config.
def _allowed_binaries() -> dict[str, str | None]:
    return {
        "istat": CFG.istat,
        "fls": CFG.fls,
        "icat": CFG.icat,
        "fsstat": CFG.fsstat,
        "mactime": CFG.mactime,
        "vol": CFG.vol,
        "dotnet": CFG.dotnet,            # only ever runs MFTECmd.dll (a read-only parser)
        "psort.py": CFG.psort,
        "log2timeline.py": CFG.log2timeline,
        "bulk_extractor": CFG.bulk_extractor,
    }


# Tokens that must never appear in any argument. A blunt instrument on purpose:
# none of the seven typed functions has a legitimate reason to emit these, so
# their presence means tampering and we refuse loudly.
_FORBIDDEN_TOKENS = (
    "-o rw", "rw,", ",rw", "remount", "o_rdwr", "rdwr",
    ">", ">>", "|", ";", "&&", "$(", "`",
    "mkfs", "mkntfs", "format ", "wipefs",
)
# bulk_extractor legitimately takes an output dir (-o); that is scoped to WORK
# by the caller, so we allow a bare "-o" but never the "rw" remount form.

_FORBIDDEN_BINARIES = (
    "rm", "dd", "mount", "umount", "ewfmount", "mkfs", "shred", "sdelete",
    "tee", "truncate", "cp", "mv", "ln", "chmod", "chown", "sh", "bash", "fdisk",
)


@dataclass
class Result:
    rc: int
    stdout: str
    stderr: str


def assert_not_evidence_write(path: str) -> None:
    """Refuse any write whose destination is inside an evidence root."""
    ap = os.path.abspath(path)
    for root in CFG.evidence_roots():
        if ap == root or ap.startswith(root + os.sep):
            raise SafetyViolation(
                f"refused: write target {ap!r} is inside read-only evidence {root!r}"
            )


def _scrub(argv: list[str]) -> None:
    joined = " ".join(argv).lower()
    for tok in _FORBIDDEN_TOKENS:
        if tok in joined:
            raise SafetyViolation(f"refused: forbidden token {tok!r} in arguments")
    for a in argv:
        base = os.path.basename(a).lower()
        if base in _FORBIDDEN_BINARIES:
            raise SafetyViolation(f"refused: forbidden binary reference {a!r}")


def run(tool: str, args: list[str], timeout: int = 1800,
        binary_input: bytes | None = None) -> Result:
    """Execute a read-only tool from the allowlist with a scrubbed arg list.

    `shell=False` always. Raises `NotInSurface` for anything off-allowlist and
    `SafetyViolation` for hostile arguments. Output is captured, never shell-
    redirected onto disk.
    """
    table = _allowed_binaries()
    if tool not in table:
        raise NotInSurface(f"binary {tool!r} is not in the read-only surface")
    binpath = table[tool]
    if not binpath:
        raise NotInSurface(f"binary {tool!r} is not installed / not resolved")
    if not all(isinstance(a, str) for a in args):
        raise SafetyViolation("arguments must all be strings")
    _scrub(args)
    proc = subprocess.run(
        [binpath, *args],
        capture_output=True,
        timeout=timeout,
        shell=False,
        input=binary_input,
    )
    return Result(
        rc=proc.returncode,
        stdout=proc.stdout.decode("utf-8", "replace"),
        stderr=proc.stderr.decode("utf-8", "replace"),
    )


def run_to_file(tool: str, args: list[str], out_path: str, timeout: int = 3600) -> Result:
    """Run a read-only extractor and capture *stdout* into a WORK-dir file.

    The destination is asserted to be outside evidence. We open and write the
    file ourselves (no shell `>` redirection), so the only path that can ever
    receive bytes is one we chose under `STOMPED_WORK`.
    """
    assert_not_evidence_write(out_path)
    table = _allowed_binaries()
    if tool not in table or not table[tool]:
        raise NotInSurface(f"binary {tool!r} is not in the read-only surface")
    _scrub(args)
    with open(out_path, "wb") as fh:
        proc = subprocess.run(
            [table[tool], *args],
            stdout=fh,
            stderr=subprocess.PIPE,
            timeout=timeout,
            shell=False,
        )
    return Result(rc=proc.returncode, stdout="", stderr=proc.stderr.decode("utf-8", "replace"))


def surface_summary() -> dict:
    """A machine-readable description of the read-only surface, for the diagram
    inset and the spoliation report."""
    table = _allowed_binaries()
    return {
        "allowed_binaries": sorted(k for k, v in table.items() if v),
        "missing_binaries": sorted(k for k, v in table.items() if not v),
        "forbidden_binaries": list(_FORBIDDEN_BINARIES),
        "forbidden_tokens": list(_FORBIDDEN_TOKENS),
        "evidence_roots_readonly": CFG.evidence_roots(),
        "shell": False,
        "mutators_in_surface": 0,
    }
