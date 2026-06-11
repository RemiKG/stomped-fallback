"""Confidence scoring for backdate findings.

Early version: binary CONFIRMED / INFERRED off a single journal layer.
TODO: corroborate with $LogFile and memory MFT before we trust a CONFIRMED.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict

LAYER_USN = "$UsnJrnl"

INFERRED = "INFERRED"
CONFIRMED = "CONFIRMED"


@dataclass
class Assessment:
    verdict: str
    confidence: float
    layers: list
    basis: str

    def as_dict(self) -> dict:
        return asdict(self)


def assess(usn: bool) -> Assessment:
    if usn:
        return Assessment(CONFIRMED, 0.75, [LAYER_USN], "usn journal contradicts the clock")
    return Assessment(INFERRED, 0.40, [], "no journal receipt")
