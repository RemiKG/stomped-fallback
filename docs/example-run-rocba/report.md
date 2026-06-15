# Stomped — Case Report
**Case:** rocba-cdrive.e01  **Evidence:** rocba-cdrive.e01
**Mode:** read-only ✓  **Engine:** claude-code (pattern B, custom MCP server)  **Generated:** 2026-06-16T01:10Z

---

## Verdict (plain language)

`$R9531FE.exe` (inode **472521**) was **planted/active around 2020-11-14 03:46:51.325000 and backdated** to read as `2018-11-15 12:33:42.000000000 (UTC)`. The textbook timestomp check passed it as clean — $SI and $FN agree — but a matching pair is the signature of timestomp-then-rename laundering, not innocence. The `$UsnJrnl:$J` change journal, which no user-mode anti-forensics tool controls, witnessed this inode's real activity at a USN ordered among incident-window neighbours. Ordered by the journal — a clock the attacker cannot forge — journal first witnessed this inode on 2020-11-14 — 729 days AFTER its claimed $SI creation 2018-11-15. The file is newer than it claims: the $SI is backdated.

> **Confidence: INFERRED (0.55)** — single journal layer; uncorroborated. See the ledger for what we could *not* confirm.


---

## Evidence, layer by layer (every row carries its receipt)

| Layer | What it says | Tool execution (receipt) |
|---|---|---|
| `$SI` MACB | created 2018-11-15 12:33:42.000000000 (UTC) | `mft_si_fn(472521)` -> istat |
| `$FN` MACB | created 2018-11-15 12:33:42.000000000 (UTC) (compared to `$SI`) | `mft_si_fn(472521)` -> istat |
| `$UsnJrnl:$J` | first witnessed 2020-11-14 03:46:51.325000 (USN-ordered) | `usn_events(472521)` |

**Why the naive check was a false negative.** Timestomp-then-rename laundering copies the forged `$SI` into `$FN`, so the two agree. The agent treats that agreement as a *hypothesis to break*, not a clearance — and breaks it on the journal.


---

## True timeline (ordered by the USN, not by the suspect clock)

```
USN   4042552952  2020-11-14 03:46:51.325  FileCreate                        4fbb3f1f74903fea_0
USN   4042553048  2020-11-14 03:46:51.325  DataExtend|FileCreate             4fbb3f1f74903fea_0
USN   4042553336  2020-11-14 03:46:51.327  DataOverwrite|DataExtend|FileCre  4fbb3f1f74903fea_0
USN   4042553432  2020-11-14 03:46:51.328  DataOverwrite|DataExtend|FileCre  4fbb3f1f74903fea_0
USN   4060349784  2020-11-14 13:40:15.448  RenameOldName                     4fbb3f1f74903fea_0
USN   4060349880  2020-11-14 13:40:15.448  RenameNewName                     todelete_4fbb3f1f74903fea_0_1
USN   4060350560  2020-11-14 13:40:15.450  RenameOldName                     todelete_4fbb3f1f74903fea_0_1
USN   4060350680  2020-11-14 13:40:15.450  RenameNewName                     00010000000735C92664931F
USN   4060350792  2020-11-14 13:40:15.450  FileDelete|RenameNewName|Close    00010000000735C92664931F
USN   4060428656  2020-11-14 13:41:19.320  FileCreate                        sdelete.exe
USN   4060428744  2020-11-14 13:41:19.322  DataExtend|FileCreate             sdelete.exe
USN   4060428832  2020-11-14 13:41:19.332  DataExtend|FileCreate|Close       sdelete.exe
USN   4060428920  2020-11-14 13:41:19.332  BasicInfoChange                   sdelete.exe
USN   4060429008  2020-11-14 13:41:19.332  BasicInfoChange|Close             sdelete.exe
USN   4060429096  2020-11-14 13:41:19.348  StreamChange                      sdelete.exe
USN   4060429184  2020-11-14 13:41:19.349  NamedDataExtend|StreamChange      sdelete.exe
USN   4060429272  2020-11-14 13:41:19.350  NamedDataExtend|StreamChange|Clo  sdelete.exe
USN   4060429360  2020-11-14 13:41:19.350  NamedDataExtend                   sdelete.exe
USN   4060429448  2020-11-14 13:41:19.351  NamedDataExtend|Close             sdelete.exe
USN   4060433272  2020-11-14 13:41:24.482  RenameOldName                     sdelete.exe
USN   4060433360  2020-11-14 13:41:24.482  RenameNewName                     $R9531FE.exe
USN   4060433448  2020-11-14 13:41:24.482  RenameNewName|Close               $R9531FE.exe
USN   4060433536  2020-11-14 13:41:24.483  SecurityChange                    $R9531FE.exe
USN   4060433624  2020-11-14 13:41:24.483  SecurityChange|Close              $R9531FE.exe
```

The MACB clock can claim any date. The USN order — monotonic, kernel-written, each record's offset higher than the last — is the ground truth.


---

## Ledger — confirmed vs inferred vs contradicted (no inference dressed as fact)

- INFERRED (0.55) — `$R9531FE.exe` (inode 472521): journal first witnessed this inode on 2020-11-14 — 729 days AFTER its claimed $SI creation 2018-11-15. The file is newer than it claims: the $SI is backdated.  
  *layers:* $UsnJrnl · *traces to step* 19

**How confidence is set (deterministic, not a mood):** 1 journal layer -> INFERRED (0.55); 2 journal layers agreeing -> CONFIRMED (0.80); + memory corroboration -> 0.94. The backdate verdict is gated on the two journal layers; memory only raises confidence.

## What we could NOT confirm (honesty is the credibility)

- A kernel-level stomp that *also* forged the journal would defeat the USN layer. Out of scope; Stomped catches user-mode anti-forensics (timestomp / SetMace / nTimetools + rename laundering).
- A `$SI/$FN` delta alone is never asserted as a stomp — it requires journal corroboration; an uncorroborated delta is INFERRED.

---

## Analyst narrative (agent, verbatim)

> I've reached the **hard 10-iteration cap.** Self-correction is complete and the deterministic engine has spoken. Final report.
> 
> ---
> 
> # 🔬 STOMPED — Investigative Verdict
> 
> **Evidence:** read-only NTFS image · 493,590 MFT records scanned · 110,714 clean-but-active candidates · 4 inodes triaged in depth.
> 
> ## 🚩 PRIMARY FINDING — inode 472521 `$R9531FE.exe` → **timestomp + rename laundering**
> 
> **Verdict: INFERRED (confidence 0.55) — single journal layer.** A contradiction is *proven* on the $UsnJrnl layer; it is not CONFIRMED only because the corroborating layer wrapped (see "What I could NOT confirm").
> 
> **What it claims:** created `2018-11-15 12:33:42.000000000`, $SI == $FN to the nanosecond, sub-seconds zeroed. The textbook $SI/$FN check returned **NEGATIVE ("clean")** — which is exactly the laundering signature, not innocence.
> 
> **What the journal proves (USN — the clock the attacker can't forge):**
> 
> | USN | Time (UTC) | Event | Name |
> |---|---|---|---|
> | 4060428656 | **2020-11-14 13:41:19.320** | `FileCreate` | **sdelete.exe** |
> | 4060428832 | 2020-11-14 13:41:19.332 | `DataExtend\|Close` | sdelete.exe |
> | 4060428920 | **2020-11-14 13:41:19.332** | **`BasicInfoChange` ×2 — the stomp** | sdelete.exe |
> | 4060429096 | 2020-11-14 13:41:19.348 | `StreamChange` (Zone.Identifier ADS written) | sdelete.exe |
> | 4060433272 | **2020-11-14 13:41:24.482** | **`RenameOldName→NewName` — the laundering** | sdelete.exe → **$R9531FE.exe** |
> 
> **True creation window (USN-anchored): `2020-11-14 13:41:19.320 – 13:41:19.332 UTC`** — **729 days after** the forged `2018-11-15` $SI.
> 
> **The mechanism, named plainly:** The file is **Sysinternals SDelete** (`sdelete.exe`), written to disk at 13:41:19.320. Twelve milliseconds later a `BasicInfoChange` overwrote its $SI to read 2018-11-15 (zeroing the sub-seconds — a tell). It was then **renamed to `$R9531FE.exe`** to masquerade as a Recycle-Bin `$R` artifact; the rename copied the *already-forged* $SI into $FN, which is why the naive $SI==$FN check came back "clean." This is the precise stomp-then-rename pattern. The MFT entry was reused (sequence 2) — its prior occupant `4fbb3f1f74903fea_0` was deleted at 13:40:15 and is unrelated.
> 
> **Receipts:** `enumerate_mft` (score 10) · `mft_si_fn 472521` (naive NEGATIVE, Zone.Identifier present) · `usn_events 472521` (FileCreate→BasicInfoChange→Rename) · `reconstruct_timeline([472521], supersedes_step=2)` → `action: SELF_CORRECTION`, `contradiction: true`.
> 
> ## ✅ Triaged and NOT cleared, but no evidence of stomping — inodes 42666, 341324
> 
> - **42666 `BOOTSTAT.DAT`** (Windows.old rollback) and **341324 `FlashPlayerApp.exe`** (SysWOW64) both showed naive `$SI != $FN` (DISAGREE). Both returned **`usn_events` record_count = 0** — the journal holds nothing for them. Their $SI≪$FN shape is consistent with **benign OS upgrade/rollback extraction** (file materialized on disk in the Oct/Nov-2020 servicing burst, $SI carrying the original packaged date; 341324's only ADS is `WofCompressedData` = Compact-OS compression, not a download mark). **I am not condemning these on a disagreement, and I cannot affirmatively clear them either — silence is not proof.** They are **INFERRED-benign**.
> 
> ## ⚠️ What I could NOT confirm (stated as loudly as the finding)
> 
> 1. **The backdate is single-layer.** `$LogFile` had **wrapped** (`filetime_record_hits: 0`) — it does not carry the forged FILETIME, so it cannot corroborate. Per the deterministic rule, **2 agreeing layers are required for CONFIRMED; I have one ($UsnJrnl). Verdict stays INFERRED 0.55.** The USN contradiction itself is unambiguous; what's missing is the *second-layer* corroboration, not the fact.
> 2. **No memory cross-check** — no RAM image provided (`vol_mft_memory` unavailable; never load-bearing).
> 3. **No residual-USN recovery possible** — `carve_residual_usn` found no extracted $J blob, so the journal silence on 42666/341324 could not be characterized (cannot tell "innocent + pre-journal" from "evidence rotated away").
> 
> **Bottom line for the 3 AM analyst:** A file presenting as a 2018 Recycle-Bin item is in fact **SDelete, planted 2020-11-14 13:41:19 UTC, timestomped 12 ms later, and renamed to hide it** — the journal is unambiguous on the *what* and *when*. Treat as a strong, USN-proven lead (INFERRED 0.55) pending a second corroborating layer; to promote to CONFIRMED, recover $LogFile from a snapshot/VSS or supply a memory image.

---

*Stomped · 100% read-only · read-only by architecture; E01 acquisition hash verified.* *Confirmed, inferred, or contradicted — never just asserted.*
