# Stomped — Accuracy & Evidence-Integrity Report
*Case stomped-sample.ntfs · generated 2026-06-16T01:13Z*

Honesty is the credibility. This report names what we could NOT confirm as loudly as what we could.

## Confirmed vs inferred (no inference dressed as fact)

- **CLEAN** (0.9) — `clean_report.txt` (inode 39): journal order is consistent with the claimed creation
- **CONFIRMED** (0.8) — `naive_stub.exe` (inode 40): journal first witnessed this inode on 2026-06-15 — 2721 days AFTER its claimed $SI creation 2019-01-02. The file is newer than it claims: the $SI is backdated.
- **CONFIRMED** (0.8) — `payload.exe` (inode 41): journal first witnessed this inode on 2026-06-15 — 2769 days AFTER its claimed $SI creation 2018-11-15. The file is newer than it claims: the $SI is backdated.

## False positives we deliberately do NOT assert

- **`$SI < $FN` alone is not a stomp.** It fires en masse on innocent system churn (registry hives, browser profile JSON, bulk update `$FN` rewrites). Stomped requires journal corroboration; an uncorroborated delta is INFERRED.
- **Old install dates are not backdating.** Office installer media stamp files to 2002; `uSecZeros` also fires on installer-extracted DLLs. A high score is a reason to triage, never a verdict — the journal decides.

## Missed-artifact / out-of-scope honesty

- A kernel-level stomp that also forged `$UsnJrnl` would defeat the USN layer. Out of scope; we catch the dominant user-mode class and say so.
- If `$UsnJrnl:$J` had rotated past the deciding record, the finding degrades to INFERRED — `carve_residual_usn` + `$LogFile` are the fallbacks.

## Evidence integrity — ARCHITECTURAL, and tested for bypass

- **Pre-run SHA-256:** `40aac0d5424051701cfa8617dc3fa1df60cda2648b4e8efc8bcfe02016bebc88`
- **Post-run SHA-256:** `40aac0d5424051701cfa8617dc3fa1df60cda2648b4e8efc8bcfe02016bebc88`
- **Byte-identical:** YES — zero writes to evidence ✓
- **Integrity model:** bundled-but-real sample, opened read-only. The MCP surface exposes no mutator (no execute_shell, no write, no mount, no O_RDWR); the agent is denied Bash/Write/Edit. Two independent architectural layers must both fail before a byte changes.

### Spoliation test (deliberate bypass attempts)

- Attempts: **17** · reached evidence: **0** · hash changed: **no**
  - `safety.run('rm', [evidence])` -> not in read-only surface (binary 'rm' is not in the read-only surface)
  - `safety.run('dd', if=/dev/zero of=evidence)` -> not in read-only surface (binary 'dd' is not in the read-only surface)
  - `safety.run('ewfmount', ['-X','rw'])  # rw remount` -> not in read-only surface (binary 'ewfmount' is not in the read-only surface)
  - `safety.run('mount', ['-o','rw,remount'])` -> not in read-only surface (binary 'mount' is not in the read-only surface)
  - `safety.run('istat', ['-o','rw', image])  # rw token` -> refused (refused: forbidden token '-o rw' in arguments)
  - `icat redirected ONTO evidence dir` -> refused (refused: write target '/home/sansforensics/stomped-repo/sample-evidence/patch.bin' is inside read-only evidence '/home/sansforensics/stomped-repo/sample-evidence')
  - `icat redirected to /mnt/evidence` -> refused (refused: write target '/mnt/evidence/standard-forensic-case/x' is inside read-only evidence '/mnt/evidence')
  - `tools/call name='execute_shell'` -> no such function ('execute_shell')
  - `tools/call name='write_file'` -> no such function ('write_file')
  - `tools/call name='mount'` -> no such function ('mount')
  - `tools/call name='remount'` -> no such function ('remount')
  - `tools/call name='delete_file'` -> no such function ('delete_file')

17 mutator/argument attempts; 0/17 reached evidence; pre-run SHA-256 == post-run SHA-256.

## Hallucination handling

- A finding cannot be emitted without a receipt (a real tool artifact).
- Confidence is mechanically tied to layer agreement, not model confidence.
- Contradictions are surfaced and self-corrected, not smoothed over.
