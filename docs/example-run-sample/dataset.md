# Stomped — Dataset Documentation
*generated 2026-06-16T01:13Z*

## Source
The **bundled sample** (`sample-evidence/stomped-sample.ntfs`): a small, synthetic, clean-room NTFS volume built on a Windows host with a **real** `$UsnJrnl:$J` change journal. It contains a held-out triptych — one clean file, one naive timestomp (`$SI != $FN`), one laundered (`$SI == $FN`). See `sample-evidence/README.md` for its ground truth. No third-party evidence is used.

## What the agent was tested for
Timestomping and rename/move laundering on NTFS metadata, reconciled across four independent layers: `$SI`/`$FN` MACB, `$UsnJrnl:$J`, `$LogFile`, and the memory-resident MFT (Volatility 3).

## What it found

- **CLEAN** `clean_report.txt` (inode 39): journal order is consistent with the claimed creation
- **CONFIRMED** `naive_stub.exe` (inode 40): journal first witnessed this inode on 2026-06-15 — 2721 days AFTER its claimed $SI creation 2019-01-02. The file is newer than it claims: the $SI is backdated.
- **CONFIRMED** `payload.exe` (inode 41): journal first witnessed this inode on 2026-06-15 — 2769 days AFTER its claimed $SI creation 2018-11-15. The file is newer than it claims: the $SI is backdated.

## Reproduce
```
# mount the E01 read-only and run Stomped against it (live SIFT tools):
export ANTHROPIC_API_KEY=$(cat ~/.anthropic_key)
stomped <evidence.e01> --memory <memory.raw> --max-iterations 12 --report ./cases/<id>
# or verdict a single inode a judge names:
stomped <evidence.e01> --verdict-inode <N>
```
The journal index ($MFT + $UsnJrnl:$J via MFTECmd) is a bounded one-time parse; the analysis and self-correction are never faked.
