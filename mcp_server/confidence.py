"""Deterministic confidence — a fixed function of corroboration, not model mood.

The rule is printed everywhere so it can never be mistaken for a vibe:

    1 journal layer            -> INFERRED  (0.55)
    2 journal layers agree     -> CONFIRMED (0.80)   [$UsnJrnl + $LogFile]
    + memory MFT corroborates  -> CONFIRMED (0.94)

The backdate verdict is gated on the two journal layers that actually witness
it. Memory only raises confidence once the journal layers already agree — it is
never the load-bearing witness. A finding cannot be emitted without at least one
real tool receipt behind it.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict

LAYER_USN = "$UsnJrnl"
LAYER_LOGFILE = "$LogFile"
LAYER_MEMORY = "memory_MFT"

INFERRED = "INFERRED"
CONFIRMED = "CONFIRMED"
UNSUPPORTED = "UNSUPPORTED"
CLEAN = "CLEAN"


@dataclass
class Assessment:
    verdict: str
    confidence: float
    layers: list
    basis: str

    def as_dict(self) -> dict:
        return asdict(self)


def clean(journal_present: bool) -> Assessment:
    """No contradiction — the journal order corroborates the clock. A positive
    CLEAN verdict, not an absence of evidence."""
    if journal_present:
        return Assessment(CLEAN, 0.90, [LAYER_USN],
                          "journal order corroborates the timestamps; no stomp")
    return Assessment(CLEAN, 0.50, [],
                      "no journal contradiction observed (journal absent for this inode)")


def assess(usn: bool, logfile: bool, memory: bool) -> Assessment:
    """Map layer agreement to a tri-state verdict + scalar confidence."""
    journal = []
    if usn:
        journal.append(LAYER_USN)
    if logfile:
        journal.append(LAYER_LOGFILE)

    if len(journal) >= 2:
        layers = list(journal)
        if memory:
            layers.append(LAYER_MEMORY)
            return Assessment(CONFIRMED, 0.94, layers,
                              "two journal layers agree and memory corroborates")
        return Assessment(CONFIRMED, 0.80, layers,
                          "two journal layers agree ($UsnJrnl + $LogFile)")
    if len(journal) == 1:
        return Assessment(INFERRED, 0.55, list(journal),
                          "single journal layer; uncorroborated")
    return Assessment(UNSUPPORTED, 0.0, [],
                      "no journal receipt — cannot assert a finding")
