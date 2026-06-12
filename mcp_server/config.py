"""Environment-driven configuration for the Stomped MCP server.

Every path the server touches arrives through an environment variable or
auto-discovery — there are **no hardcoded evidence paths, ports, SSH targets,
or secrets** baked into the code (a published-repo requirement). The
orchestrator (`stomped/engine.py`) sets these when it spawns the server; the
server can also be launched standalone for testing by exporting them by hand.

Seam variables
--------------
STOMPED_IMAGE     absolute path to the raw image/volume under analysis (e.g. the
                  ewfmount raw `/tmp/ewf/ewf1`, a raw `dd`, or the bundled
                  sample `.ntfs`). REQUIRED for live analysis.
STOMPED_OFFSET    partition offset in *sectors* for The Sleuth Kit (`-o`). Default 0.
STOMPED_MEMORY    optional raw memory image for the Volatility disk-vs-RAM cross-check.
STOMPED_WORK      writable scratch dir for extractions + the journal index. NEVER
                  the evidence volume. Defaults to a fresh temp dir.
STOMPED_CASE      human case id used in logs/reports. Default "case".

Tool discovery (all read-only; override any with the matching STOMPED_* var):
STOMPED_ISTAT / _FLS / _ICAT / _FSSTAT / _MACTIME / _VOL / _DOTNET /
STOMPED_MFTECMD (the MFTECmd .dll) / _PSORT / _LOG2TIMELINE / _BULK_EXTRACTOR
"""

from __future__ import annotations

import os
import shutil
import tempfile

_MFTECMD_CANDIDATES = (
    "/opt/zimmermantools/MFTECmd.dll",
    "/opt/EZTools/MFTECmd.dll",
)


def _env(key: str, default: str | None = None) -> str | None:
    val = os.environ.get(key)
    return val if val else default


def _discover(name: str, override_env: str) -> str | None:
    return _env(override_env) or shutil.which(name)


def _discover_mftecmd() -> str | None:
    explicit = _env("STOMPED_MFTECMD")
    if explicit and os.path.exists(explicit):
        return explicit
    for cand in _MFTECMD_CANDIDATES:
        if os.path.exists(cand):
            return cand
    return None


class Config:
    """Resolved, validated runtime configuration."""

    def __init__(self) -> None:
        self.image = _env("STOMPED_IMAGE")
        self.offset = int(_env("STOMPED_OFFSET", "0") or "0")
        self.memory = _env("STOMPED_MEMORY")
        self.case = _env("STOMPED_CASE", "case")
        self.work = _env("STOMPED_WORK") or tempfile.mkdtemp(prefix="stomped-work-")
        os.makedirs(self.work, exist_ok=True)

        # Read-only tool surface. Each is a court-vetted, read-only CLI.
        self.istat = _discover("istat", "STOMPED_ISTAT")
        self.fls = _discover("fls", "STOMPED_FLS")
        self.icat = _discover("icat", "STOMPED_ICAT")
        self.fsstat = _discover("fsstat", "STOMPED_FSSTAT")
        self.mactime = _discover("mactime", "STOMPED_MACTIME")
        self.vol = _discover("vol", "STOMPED_VOL")
        self.dotnet = _discover("dotnet", "STOMPED_DOTNET")
        self.mftecmd = _discover_mftecmd()
        self.psort = _discover("psort.py", "STOMPED_PSORT")
        self.log2timeline = _discover("log2timeline.py", "STOMPED_LOG2TIMELINE")
        self.bulk_extractor = _discover("bulk_extractor", "STOMPED_BULK_EXTRACTOR")

    # Convenience -----------------------------------------------------------
    def work_path(self, *parts: str) -> str:
        p = os.path.join(self.work, *parts)
        os.makedirs(os.path.dirname(p) or self.work, exist_ok=True)
        return p

    def require_image(self) -> str:
        if not self.image:
            raise RuntimeError(
                "STOMPED_IMAGE is not set — no evidence to analyze. "
                "Point it at a raw image/volume (the env/SSH seam)."
            )
        if not os.path.exists(self.image):
            raise RuntimeError(f"STOMPED_IMAGE does not exist: {self.image}")
        return self.image

    def evidence_roots(self) -> list[str]:
        """Directories that must never be written to (chain of custody)."""
        roots = ["/mnt/evidence"]
        if self.image:
            roots.append(os.path.dirname(os.path.abspath(self.image)))
        return [os.path.abspath(r) for r in roots]


# Singleton, resolved once per process.
CFG = Config()
