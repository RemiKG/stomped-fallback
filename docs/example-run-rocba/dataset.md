# Stomped — Dataset Documentation
*generated 2026-06-16T01:10Z*

## Source
The **ROCBA Standard Forensic Case** (SANS / Protocol SIFT starter share): `rocba-cdrive.e01` (NTFS disk image, EnCase E01). Scenario: Fred Rocba, a Stark Research Labs engineer, is the victim of a home break-in and IP theft on the night of 2020-11-13 (EDT) while on vacation; the intruder used his logged-in SRL laptop. Ground truth: `ROCBA-BACKGROUND.pptx`.

## What the agent was tested for
Timestomping and rename/move laundering on NTFS metadata, reconciled across four independent layers: `$SI`/`$FN` MACB, `$UsnJrnl:$J`, `$LogFile`, and the memory-resident MFT (Volatility 3).

## What it found

- **INFERRED** `$R9531FE.exe` (inode 472521): journal first witnessed this inode on 2020-11-14 — 729 days AFTER its claimed $SI creation 2018-11-15. The file is newer than it claims: the $SI is backdated.

## Reproduce
```
# mount the E01 read-only and run Stomped against it (live SIFT tools):
export ANTHROPIC_API_KEY=$(cat ~/.anthropic_key)
stomped <evidence.e01> --memory <memory.raw> --max-iterations 12 --report ./cases/<id>
# or verdict a single inode a judge names:
stomped <evidence.e01> --verdict-inode <N>
```
The journal index ($MFT + $UsnJrnl:$J via MFTECmd) is a bounded one-time parse; the analysis and self-correction are never faked.
