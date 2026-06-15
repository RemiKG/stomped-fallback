# Stomped

> **Don't read the timestamp. Read the journal underneath it.**

An autonomous DFIR agent that catches the timestomping the textbook check misses.

> **NOTE — DRAFT / PLACEHOLDER REPO.** This is a temporary fallback README published
> ahead of the full submission. The complete artifacts (demo video, architecture
> diagram, accuracy report, execution logs, and the MCP server source) land in the
> primary `stomped` repository. Treat this repo as a credible draft, not the final build.

---

## The one-line thesis

A junior reads the timestamp and closes the case. A senior checks the second
timestamp set. **Stomped reads the change journal underneath both** — the layer no
user-mode anti-forensics tool can touch — and orders events by the **monotonic USN
sequence number** instead of by the very timestamps under suspicion. The attacker
forged the clock; they couldn't forge the order.

## What it does

The most tutorialized anti-forensics check in DFIR is "compare an NTFS file's
`$STANDARD_INFORMATION` (`$SI`) timestamps to its `$FILE_NAME` (`$FN`) timestamps and
call the file stomped if they disagree." Every entrant who touches NTFS metadata ships
it. It is also a **trap**: a matching `$SI == $FN` pair is **not** proof of innocence —
it is the *signature* of timestomp-then-rename **laundering**, which copies the forged
timestamp into both attribute sets.

**A clean check isn't a clean file.**

Stomped treats the famous check as a *hypothesis, not a verdict*. When the naive check
comes back clean, it distrusts its own clean result and consults the layer the attacker
can't forge:

- the **`$UsnJrnl:$J`** change journal (USN reason flags such as `BASIC_INFO_CHANGE`,
  `RENAME_OLD_NAME` / `RENAME_NEW_NAME`, `FILE_CREATE`), and
- the **`$LogFile`** RCRD pages as a fallback witness,

then **reorders the timeline by the USN sequence number** — a monotonic,
attacker-independent clock — instead of by the suspect MACB timestamps. It cross-checks
the on-disk record against the **memory-resident** MFT record (Volatility 3
`windows.mftscan.MFTScan`) for a second, independent witness.

The result is a live arbitration in which one tool's output is *allowed to overturn
another's*: the agent runs the textbook check openly, watches it come back clean, and
then **catches its own false negative** on real evidence. It earns trust by being wrong
on camera first, then correcting itself — and it tags every verdict
**CONFIRMED / INFERRED / CONTRADICTED**, never just asserted.

## Architecture — Custom MCP Server (Pattern B)

Stomped is built as a **Custom MCP Server (Pattern B)** exposing only **typed, read-only
forensic functions** over a read-only evidence mount. The guardrail is **architectural,
not prompt-based** — and it is layered, so two independent layers must *both* fail before
a byte of evidence changes:

1. **The typed tool surface exposes no mutator.** There is, deliberately and provably,
   no `execute_shell()`, no `write_file()`, no `mount()`, and no function that opens the
   evidence `O_RDWR`. The agent's entire universe of actions over the evidence is a small
   fixed list of read-only functions:

   | MCP function | Wraps (read-only) | Returns |
   |---|---|---|
   | `enumerate_mft(filter)` | `fls -o 0 -r` + `icat` of `$MFT` | candidate inodes scored "clean-but-active" |
   | `mft_si_fn(inode)` | `istat -o 0` over the `$MFT` | the inode's `$SI` and `$FN` MACB, to nanosecond |
   | `usn_events(inode \| path)` | `icat` of `$UsnJrnl:$J` → plaso `usnjrnl` parser | USN records with reason flags and sequence positions |
   | `logfile_attr_changes(inode)` | `icat` of `$LogFile` → RCRD parse | `$FILE_NAME`-attribute writes + ghost USN records |
   | `reconstruct_timeline(inode_set, order_by)` | `mactime` + `psort` | a timeline **orderable by USN sequence**, not by the suspect clock |
   | `vol_mft_memory(inode \| name)` | `vol -f <mem> windows.mftscan.MFTScan` | the memory-resident `$SI`/`$FN`, for a disk-vs-RAM cross-check |
   | `carve_residual_usn(region)` | `bulk_extractor` over unallocated/slack | residual USN records when `$J` is rotated/truncated |

   When the model hallucinates *"let me remount read-write and fix the MFT to confirm,"*
   **there is no function to call.** The dangerous verb is not in the surface. The server
   also parses raw tool output before returning it, so the model never drowns in a
   megabyte of `istat`/`$J` text.

2. **The kernel read-only evidence mount.** Evidence is mounted read-only
   (`vboxsf ro` + `ewfmount` read-only); a `touch` against the mount returns
   `Read-only file system`. This layer is host-enforced and outside the agent's reach
   entirely. Even if a bypass reached the filesystem, the kernel rejects the write.

The only prompt-level boundary is the *judgment* discipline (the tri-state tagging and
the "distrust the clean check" rule) — which shapes how the agent reasons, not what it is
*capable* of doing. The capability to spoliate is removed **architecturally**.

## How it runs (SANS SIFT Workstation)

Stomped runs on the downloadable **SANS SIFT Workstation**, driven by **Claude Code**
under the **Protocol SIFT** investigation methodology, with the **Stomped MCP server**
providing the typed read-only function surface. It operates against an **E01 disk image**
plus a **memory capture** from the same host.

```text
Analyst (NL)
   → Claude Code agent loop (Protocol SIFT)
      → Stomped MCP server (typed read-only functions)
         → The Sleuth Kit / plaso / Volatility 3
            → /mnt/evidence (READ-ONLY): E01 image + memory capture
   ← parsed return → report + structured execution log
```

High-level local run:

1. `ewfmount` the E01 image **read-only**, confirm `touch` bounces (`Read-only file system`).
2. Start the Stomped MCP server, pointed at the read-only evidence path.
3. Run the agent: it enumerates `$MFT`, scores clean-but-active candidates, runs the
   naive `$SI`/`$FN` check, distrusts a clean result, consults `$UsnJrnl:$J` / `$LogFile`,
   and reorders by USN sequence.
4. Or, by hand: `icat` the `$MFT` / `$UsnJrnl:$J` / `$LogFile` by inode, `istat` the
   named inode, `psort` the plaso store filtered to that file, and **observe the USN
   contradiction**.

## Tested against

The SANS **"Standard Forensic Case"** — `rocba-cdrive.e01` (a ~23.7 GB Windows NTFS
disk image, EnCase E01) and `Rocba-Memory` (a ~5.7 GB memory capture) from the **same
host**, with `ROCBA-BACKGROUND.pptx` as partial ground truth. Disk *and* memory from one
machine is exactly the substrate the disk-vs-RAM cross-check needs.

On rocba, `$UsnJrnl:$J` is confirmed present at inode **127730** as a ~3.8 GB non-resident
sparse stream whose tail carries live, reason-flagged UTF-16LE records; `istat` returns
distinct `$SI`/`$FN` MACB to the nanosecond on real inodes; and `bulk_extractor` carves
live residual USN records from the `$J` tail.

## Accuracy & integrity (in brief)

- **Read-only by architecture.** Pre-run and post-run hashes of the E01 are byte-identical;
  a spoliation fuzz harness fires write / delete / format / `-o rw` arguments and an
  injected "repair the MFT" prompt at every exposed function — all degrade to read-only or
  error; none reaches evidence.
- **Tri-state honesty.** Every finding is tagged CONFIRMED (multi-layer agreement),
  INFERRED (single source — the agent says "I can't confirm this"), or CONTRADICTED
  (flagged, never asserted). Confidence is a function of layer-agreement, not vibes.
- **Honest limitations.** `$UsnJrnl:$J` is circular and can rotate (mitigated by
  `bulk_extractor` carving + `$LogFile` fallback; otherwise INFERRED-not-CONFIRMED).
  Stomped catches **user-mode** anti-forensics (timestomp + rename laundering), and does
  **not** claim to catch a kernel-level stomp that also forges the journal.

## License

[MIT](./LICENSE) © 2026 RemiKG
