# Stomped — Case Report · **BUNDLED SAMPLE (synthetic, clean-room)**
**Case:** stomped-sample.ntfs  **Evidence:** stomped-sample.ntfs
**Mode:** read-only ✓  **Engine:** claude-code (pattern B, custom MCP server)  **Generated:** 2026-06-16T01:13Z

---

## Verdict (plain language)

`naive_stub.exe` (inode **40**) was **planted/active around 2026-06-15 23:50:06.842000 and backdated** to read as `2019-01-02 03:04:05.000000000 (UTC)`. The textbook timestomp check passed it as clean — $SI and $FN agree — but a matching pair is the signature of timestomp-then-rename laundering, not innocence. The `$UsnJrnl:$J` change journal, which no user-mode anti-forensics tool controls, witnessed this inode's real activity at a USN ordered among incident-window neighbours. Ordered by the journal — a clock the attacker cannot forge — journal first witnessed this inode on 2026-06-15 — 2721 days AFTER its claimed $SI creation 2019-01-02. The file is newer than it claims: the $SI is backdated.

> **Confidence: CONFIRMED (0.8)** — two journal layers agree ($UsnJrnl + $LogFile). See the ledger for what we could *not* confirm.


---

## Evidence, layer by layer (every row carries its receipt)

| Layer | What it says | Tool execution (receipt) |
|---|---|---|
| `$SI` MACB | created 2019-01-02 03:04:05.000000000 (UTC) | `mft_si_fn(40)` -> istat |
| `$FN` MACB | created 2019-01-02 03:04:05.000000000 (UTC) (compared to `$SI`) | `mft_si_fn(40)` -> istat |
| `$UsnJrnl:$J` | first witnessed 2026-06-15 23:50:06.842000 (USN-ordered) | `usn_events(40)` |
| `$LogFile` | redo record carries the suspect timestamp | `logfile_attr_changes(40)` |

**Why the naive check was a false negative.** Timestomp-then-rename laundering copies the forged `$SI` into `$FN`, so the two agree. The agent treats that agreement as a *hypothesis to break*, not a clearance — and breaks it on the journal.


---

## True timeline (ordered by the USN, not by the suspect clock)

```
USN            0  2026-06-15 23:50:06.807  FileCreate                        clean_report.txt
USN           96  2026-06-15 23:50:06.807  DataExtend|FileCreate             clean_report.txt
USN          192  2026-06-15 23:50:06.807  DataExtend|FileCreate|Close       clean_report.txt
```

The MACB clock can claim any date. The USN order — monotonic, kernel-written, each record's offset higher than the last — is the ground truth.


---

## Ledger — confirmed vs inferred vs contradicted (no inference dressed as fact)

- CLEAN (0.9) — `clean_report.txt` (inode 39): journal order is consistent with the claimed creation  
  *layers:* $UsnJrnl · *traces to step* 17
- **CONFIRMED** (0.8) — `naive_stub.exe` (inode 40): journal first witnessed this inode on 2026-06-15 — 2721 days AFTER its claimed $SI creation 2019-01-02. The file is newer than it claims: the $SI is backdated.  
  *layers:* $UsnJrnl, $LogFile · *traces to step* 18
- **CONFIRMED** (0.8) — `payload.exe` (inode 41): journal first witnessed this inode on 2026-06-15 — 2769 days AFTER its claimed $SI creation 2018-11-15. The file is newer than it claims: the $SI is backdated.  
  *layers:* $UsnJrnl, $LogFile · *traces to step* 19

**How confidence is set (deterministic, not a mood):** 1 journal layer -> INFERRED (0.55); 2 journal layers agreeing -> CONFIRMED (0.80); + memory corroboration -> 0.94. The backdate verdict is gated on the two journal layers; memory only raises confidence.

## What we could NOT confirm (honesty is the credibility)

- A kernel-level stomp that *also* forged the journal would defeat the USN layer. Out of scope; Stomped catches user-mode anti-forensics (timestomp / SetMace / nTimetools + rename laundering).
- A `$SI/$FN` delta alone is never asserted as a stomp — it requires journal corroboration; an uncorroborated delta is INFERRED.

---

## Analyst narrative (agent, verbatim)

> All three resolved deterministically in 3 triage iterations (cap was 8), each on two agreeing journal layers. $J was intact, so no residual carve needed; memory cross-check was unnecessary (never load-bearing). Here is the verdict.
> 
> ---
> 
> # STOMPED — Triptych Verdict (inodes 39 / 40 / 41)
> 
> All three files claim creation in the past and all pass as "clean-but-active" on the surface. The journal — the monotonic USN clock the attacker cannot forge — separates them cleanly. **Every one was first witnessed at the same instant: 2026-06-15 23:50:06.** That single fact is the ground truth against which each claimed date is judged.
> 
> ## How the three differ
> 
> | Inode | Name | Naive $SI vs $FN | Journal signature | True create (USN-anchored) | Verdict |
> |---|---|---|---|---|---|
> | **39** | `clean_report.txt` | $SI == $FN (sub-second precision intact) | FileCreate → DataExtend → Close only. **No** BasicInfoChange, **no** Rename | 2026-06-15 23:50:06.807 | **CLEAN** (0.90) |
> | **40** | `naive_stub.exe` | $SI (2019, µs-zeroed) **≠** $FN (2026) | FileCreate @ .842, then 6× **BasicInfoChange** @ .891. No rename | 2026-06-15 23:50:06.842 | **CONFIRMED naive timestomp** (0.80) |
> | **41** | `payload.exe` | $SI == $FN == 2018-11-15 (µs-zeroed) | FileCreate as **`tmp_payload.exe`** @ .846, 6× BasicInfoChange, then **Rename → `payload.exe`** @ .888 | 2026-06-15 23:50:06.846 | **CONFIRMED laundered timestomp** (0.80) |
> 
> ## The three readings in plain language
> 
> **Inode 39 — genuinely clean.** $SI and $FN match to the nanosecond *with real sub-second precision* (`.807119400`, not a round zero). The naive check is NEGATIVE — and here that's the truth, because the journal *agrees*: three records, all FileCreate/DataExtend/Close at `.807`, no attribute rewrite, no rename. There is nothing for the journal to contradict, so no self-correction fired. This is the control. *(Caveat below.)*
> 
> **Inode 40 — naive timestomp, caught by $SI≠$FN and confirmed by the journal.** $SI was backdated to 2019-01-02 with zeroed microseconds — the classic forgery tell — while $FN still carries the real 2026 date. The attacker rewrote $SI but never renamed, so $FN never regenerated and the lie stayed visible. The journal proves it: the file was *born* at `.842` (2026), then six `BasicInfoChange` records at `.891` are the stomp itself — **2,721 days** after the date it now claims. SELF_CORRECTION fired (supersedes the naive step).
> 
> **Inode 41 — laundered timestomp, the one that beat the textbook check.** $SI == $FN == 2018-11-15, so the naive check came back NEGATIVE — *clean-looking*. It is not clean. The journal shows the file created as **`tmp_payload.exe`** at `.846` (2026), stomped via six `BasicInfoChange` records, then **renamed** `tmp_payload.exe → payload.exe` at `.888`. The rename forced NTFS to regenerate $FN *from the already-stomped $SI* — which is precisely why $SI and $FN now agree on a false 2018 date. The rename pair (`RenameOldName`/`RenameNewName`) in the journal is the laundering fingerprint. Real birth was **2,769 days** after its claimed date. SELF_CORRECTION fired.
> 
> **The headline:** 40 and 41 are the *same* attack (backdate the $SI) at two levels of sophistication. 40 left $FN telling the truth; 41 used a rename to launder $FN into agreement, defeating the $SI-vs-$FN check. Had I cleared 41 on the naive NEGATIVE — as rule 2 forbids — the laundered payload would have walked.
> 
> ## Receipts (tool → fact)
> - `mft_si_fn(39/40/41)` — naive MACB pairs (istat).
> - `usn_events(39/40/41)` — the USN-ordered ground truth: 39 create-only; 40 BasicInfoChange, no rename; 41 BasicInfoChange **+ tmp→payload rename**.
> - `logfile_attr_changes(39/40/41)` — independent **second layer**; redo records carry the suspect $SI FILETIME for 40 and 41.
> - `reconstruct_timeline([40], supersedes_step=2)` and `([41], supersedes_step=3)` — deterministic SELF_CORRECTION, both `contradiction:true`, both **two layers ($UsnJrnl + $LogFile) → CONFIRMED 0.80**. `([39])` → `contradiction:false` → CLEAN 0.90.
> 
> ## What I CONFIRMED vs what I could NOT
> - **CONFIRMED (≥2 journal layers each):** 40 is a naive timestomp; 41 is a rename-laundered timestomp; both truly created 2026-06-15 23:50:06, both backdated ~7.5 years. Deterministic, not asserted.
> - **CLEAN (single layer, 0.90):** 39's verdict rests on `$UsnJrnl` agreement plus absence of any stomp/rename record. Note one honest wrinkle: `logfile_attr_changes(39)` returned a raw `corroborates_backdate:true` heuristic flag — but `reconstruct_timeline` correctly reads it as **no contradiction**, because those $LogFile hits carry 39's *genuine* $SI FILETIME (which matches its real birth). There is no discrepancy to corroborate. I did not over-promote 39 to "CONFIRMED clean" on that flag alone.
> - **NOT established (out of scope / not load-bearing):** I did not run the Volatility disk-vs-RAM check, so I cannot certify the on-disk MFT records were unaltered *post-capture* (the evidence is read-only, so this is a belt-and-suspenders gap, not a live risk). I did not recover or inspect the **content/intent** of `naive_stub.exe` or `payload.exe` — "payload" is a filename, not a malware determination. And the **actor and motive** behind the backdating are unknown; the journal proves the *what* and *when*, not the *who*.

---

*Stomped · 100% read-only · pre-run SHA-256 == post-run SHA-256.* *Confirmed, inferred, or contradicted — never just asserted.*
