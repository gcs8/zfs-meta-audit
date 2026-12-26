# zfs-meta-audit

Added a special vdev to a ZFS pool full of files? New metadata can go to the SSDs, but ZFS leaves existing blocks where they are. Browsing an old directory can still wake up the hard drives.

`metaaudit.py` shows which metadata is still on RAIDZ. It reads an existing snapshot. `metafix.py` can then change the live filesystem, starting with directories and shared metadata blocks that need no file copy. You can stop after the audit.

```text
                           before adding SSDs       after adding SSDs
Old directory index        HDD RAIDZ                HDD RAIDZ until changed
New directory index        .                        special mirror if it fits
Old file contents          HDD RAIDZ                HDD RAIDZ (normal)

Change one old directory entry, then remove it:
  old snapshot   -->  original index on HDD
  live directory -->  newly allocated index, usually on SSD
```

[Quick start](#quick-start) · [How it works](docs/CONCEPTS.md) · [Audit columns](docs/AUDIT.md) · [Fix and resume](docs/FIX.md) · [Examples](examples/README.md) · [Testing](docs/TESTING.md)

## Before you run it

**Run as root on the storage host. The fixer can replace files.** Read [Safety and recovery limits](docs/SAFETY.md) before writing.

* Check pool health, scrub results, backups you can restore and [space for snapshots and replication](docs/FIX.md#space-snapshots-and-replication). A hold prevents snapshot deletion, not pool loss.
* Close client handles and stop writers before applying. `--quiesced` confirms that you did this. It does not lock out clients. [Live mode](docs/FIX.md#live-smb) accepts a timestamp race.
* The audit reads the snapshot and writes private reports and a temporary index outside the target. Reports contain names. Diagnostics can include attribute values.

## Where it fits

Use a mounted, unlocked filesystem on a pool with normal RAIDZ storage and a special vdev. See [layout limits](docs/AUDIT.md#run-the-audit). The fixer requires `atime=off`, `xattr=sa` and, on TrueNAS CORE, `acltype=nfsv4`, even for precheck.

**The fixer refuses the literal value `xattr=on`.** On OpenZFS 2.1.14 `on` means directory-based attributes, but on 2.3.4 it means `sa`. Don't flip properties to bypass checks. The setting alone doesn't tell you how existing attributes are stored, and changing `acltype` can change access control.

Use Python 3.9 or later with SQLite, `zfs`, `zpool` and matching `zdb`. No pip packages or daemon. Copy [metaaudit.py](metaaudit.py) and [metafix.py](metafix.py) into a root-owned directory (mode `0700`) such as `/root/zfs-meta-audit`. Even with `-IB`, the fixer imports the sibling audit script. Before running either, compare both SHA-256 digests with an independently trusted copy.

```sh
cd /root/zfs-meta-audit
python3 --version
```

Use `sha256 metaaudit.py metafix.py` on CORE or `sha256sum metaaudit.py metafix.py` on Linux.

## Quick start

Substitute your dataset, mountpoints and top-level directory. Run one command at a time. Stop on any error. Check status immediately: `echo $?` in `sh` or `zsh`, `echo $status` in `csh`. Many TrueNAS CORE systems, especially upgraded ones, use `csh` as the root shell; newer installs may use `zsh`. Check with `echo $SHELL`. For read-only output use `2>&1 | less` in `sh`/`zsh` or `|& less` in `csh`. Never pipe a live apply: you can lose its exit status.

**1. Check capacity and prepare the audit.** Inspect `FREE` on the special vdev itself, not just dataset availability.

```sh
zpool status tank
zpool list -v tank
zfs get atime,xattr,acltype,available tank/photos
zpool get cachefile tank
```

The audit works with any of these values. The fixer needs `atime=off`, `xattr=sa` and, on TrueNAS CORE, `acltype=nfsv4`. If `cachefile` is not the default (TrueNAS CORE uses `/data/zfs/zpool.cache`), add `--cachefile` with that path to `metaaudit.py` and to every `metafix.py apply` and `reconcile` command.

Create a private sibling filesystem once, or use an existing one. Verify the actual mountpoint before `chmod`. Check ownership and inherited ACLs for root-only access. Don't use a share or a subdirectory of `tank/photos`.

```sh
zfs create tank/evidence
zfs get mounted,mountpoint tank/evidence
chmod 700 /mnt/tank/evidence
```

Take and hold a snapshot. Keep the hold through verification and any recovery. The scan can be I/O intensive. Time a small dataset first. The audit reports its current stage to stderr every 60 seconds, not an ETA.

```sh
zfs snapshot tank/photos@before
zfs hold meta-audit tank/photos@before
zfs holds tank/photos@before
zpool sync tank
python3 -IB metaaudit.py tank tank/photos --snapshot before --jobs 1 --out /mnt/tank/evidence/before
tail -n 1 /mnt/tank/evidence/before/summary.txt
printf 'scope   top          objects dnodes   ZAP  fat spill files bytes\n'
awk -F '\t' '$2=="dataset" || $2=="top" {printf "%-7s %-12s %7s %6s %5s %4s %5s %5s %s\n",$2,$3,$4,$7,$23,$19,$15,$10,$9}' \
  /mnt/tank/evidence/before/summary.txt
```

Require `COMPLETE` on the last line. Read the `dataset` totals first. `bytes` is `rewrite_bytes`, the logical size of candidate files. Pick a small top-level directory from the `top` rows.

In short: `dnodes` counts distinct object-record (dnode) blocks still on RAIDZ, `ZAP` counts directory index blocks on RAIDZ, `fat` counts multi-block directories and `spill` counts objects with an overflow attribute block. The fixer's operations are `DIR_TOUCH` (add and remove a temporary entry so a directory index is reallocated), `DNODE_TOUCH` (opt-in timestamp touch to move a shared object-record block), `SPILL_TOUCH` (rewrite an existing attribute so its overflow block is reallocated) and `REWRITE` (replace a file so its indirect blocks are reallocated). [How it works](docs/CONCEPTS.md) · [Column guide](docs/AUDIT.md#reading-summarytxt) · [Lab report](examples/README.md)

**2. Plan a capped pilot.** Start with at most ten small, single-block directory candidates under `album` and zero rewrite bytes.

```sh
python3 -IB metafix.py plan /mnt/tank/evidence/before --top album --micro-only --max-ops 10 --max-bytes 0 --out /mnt/tank/evidence/pilot
cat /mnt/tank/evidence/pilot/ops.jsonl
```

**Without `--micro-only` or `--class`, plans include `DIR_TOUCH`, `SPILL_TOUCH` and effectively uncapped `REWRITE` by default.** To expand directory work only, use `--class DIR_TOUCH`. An operation count alone does not bound file sizes.

Review paths, counts and omissions. If empty, choose another pilot and a new output path. Record the printed **manifest SHA256** separately, not the `sha256` field inside the JSON. Substitute those 64 hex digits for `REVIEWED_DIGEST`.

**3. Dry run.** Check every `PRECHECK` result, including skips.

```sh
python3 -IB metafix.py apply /mnt/tank/evidence/pilot --expect-sha256 REVIEWED_DIGEST --jobs 1 --max-bytes 0
```

**4. Optional write.** [Stop writers and close handles](docs/FIX.md#choose-a-maintenance-window). Repeat the dry run. Only if it still matches your intent:

```sh
python3 -IB metafix.py apply /mnt/tank/evidence/pilot --expect-sha256 REVIEWED_DIGEST --jobs 1 --max-bytes 0 --quiesced --apply
```

`FINISHED` can include skips. Review counts, journal and receipts. **To stop, press Ctrl-C once and wait.** Don't force-kill. A clean interruption returns `130`. Restart an audit with a fresh output path. For apply, keep writers stopped and [check the journal before resuming the same plan](docs/FIX.md#interruptions-and-recovery). Never re-plan around an unresolved operation.

**5. Measure again.** A second audit of `before` would show the old blocks.

```sh
zfs snapshot tank/photos@after
zfs hold meta-audit tank/photos@after
zpool sync tank
python3 -IB metaaudit.py tank tank/photos --snapshot after --jobs 1 --out /mnt/tank/evidence/after
tail -n 1 /mnt/tank/evidence/after/summary.txt
```

Require `COMPLETE`, then repeat the `awk` command on `after/summary.txt`. Compare the same top and totals. Check names, dates, pool health and replication. Release the holds with `zfs release meta-audit tank/photos@before` (and `@after`) only when you no longer need [recovery from the snapshot](docs/SAFETY.md#recover-from-the-held-snapshot).

**Next: a byte-limited rewrite pilot.** For a first rewrite, review [copy and native rewrite risks](docs/SAFETY.md#file-replacement). `after` is already held. Plan up to 1 GiB. Replace `NEW_DIGEST` with the newly reviewed manifest SHA256. Keep the same byte cap on both precheck and any write.

```sh
python3 -IB metafix.py plan /mnt/tank/evidence/after --top album --class REWRITE --max-ops 10 --max-bytes 1073741824 --out /mnt/tank/evidence/files
less /mnt/tank/evidence/files/ops.jsonl
```

Review the planned files, then dry run with the printed manifest SHA256 in place of `NEW_DIGEST`:

```sh
python3 -IB metafix.py apply /mnt/tank/evidence/files --expect-sha256 NEW_DIGEST --jobs 1 --max-bytes 1073741824
```

The first output line names the rewrite path. If it says `rewrite: zfs`, stop: that native path has not been tested on a real pool.

Linux copy mode skips rewrites unless you add `--allow-linux-new-birthtime` to accept new creation times ([details](docs/SAFETY.md#times-and-flags)). Files copied that way can't pass `reconcile` or `--verify-done`. Before adding `--quiesced --apply`, check [local snapshot and replication headroom](docs/FIX.md#space-snapshots-and-replication) for the capped bytes. See [rollout](docs/FIX.md#suggested-rollout) for larger directories, overflow attribute blocks (`SPILL_TOUCH`) and file rewrites.

## Tested on

| Platform | Evidence | Limit |
| --- | --- | --- |
| TrueNAS CORE 13 amd64, OpenZFS 2.1.14 | Disposable pools and a large live migration. Copy replacement, numeric NFSv4 ACL checks and post-run verification. | `zdb` hides spill addresses. FreeBSD birth times and flags can prevent a touch or copy. |
| 64-bit Linux, OpenZFS 2.2.2 | File-backed lab pools, snapshot walk, placement and copy tests. | Copy gets a new birth time and requires explicit consent. |
| Other OpenZFS 2.1 through 2.4 builds | Parser targets these output formats. | Not a live compatibility matrix. Test your exact `zdb`. The native `zfs rewrite` path has not been tested on a real pool. |

On a TrueNAS CORE 13 (OpenZFS 2.1.14) pool of seven 6-wide RAIDZ2 groups, about 320 TB allocated, a three-way SSD special mirror was added three months after the pool was created. In December 2026, across the first passes (the two media passes below are separate), the tools:

- touched about 1.7 million small directories (roughly 850,000 in 30 minutes with SMB still serving)
- moved about 26,500 large directories, at about 2.4 per second with `--fat-batch 8`
- rewrote about 740,000 files (4.7 TB) at about 65 MB/s with four workers. Eight workers were no faster.

In the datasets that got file rewrites, metadata on the HDDs dropped from about 58 GiB to under 1 GiB. Each copy was checked against the original before it replaced it. One concurrency bug turned up in production: FreeBSD's ACL-to-text name lookups race across threads. The run stopped safely, and the bug was fixed before it continued.

A fresh audit two days later found no files left needing a rewrite. Two datasets had no directory blocks left on RAIDZ. In the photo datasets, 1,625 large directories still had blocks on RAIDZ because a file rewrite updates only the ZAP leaf where the renamed entry lands. A final large-directory pass moved those directories in about 11 minutes and verified each one live with `zdb`. Four mount-point directories remain on RAIDZ because child datasets hide them from the tools.

The large media datasets got directories only, in two passes: about 25,400 touched, 4,300 of them large, in under 30 minutes. Their file rewrites (about 52 TB) were skipped on purpose. A big media file's leftover RAIDZ metadata costs roughly one extra seek when it is opened, which didn't justify a full copy plus the replication resend. Directories hidden under child-dataset mount points were skipped as changed, as designed.

Between the two media passes, a read-only `reconcile --verify-done` run sampled 10% of every completed plan (100% of the two pilots). It rechecked about 173,700 directory touches and 74,500 rewritten files, hashing about 747 GB across both copies (the sample is by operation, not bytes), and found no mismatches or later changes.

These are observations from one pool, not a guarantee for yours.

## FAQ

**Why not send and receive?** A full receive, even from a raw send (`-w`), allocates under the destination layout. It may be simpler if you can fit another copy and switch clients over. Check that your replication targets still share a compatible base snapshot before counting on incremental sends.

**Why not copy every file?** A single metadata touch can move records for many objects. The tools don't select small file contents for SSD migration. `special_small_blocks` affects new allocations. Existing data blocks need a rewrite or receive to benefit.

**Why not just use `zfs rewrite`?** [OpenZFS 2.3.4](https://github.com/openzfs/zfs/releases/tag/zfs-2.3.4) introduced it. It rewrites file blocks in place, not directory indexes, and doesn't guarantee spill placement. The fixer selects it automatically when advertised, with **no force-copy option**. Omit `REWRITE` on those hosts unless you've tested the native path on a disposable pool.

**Will this move everything or free HDD space?** No. The tools target named objects and judge placement by the first physical address (`DVA[0]`). ZFS can fall back to RAIDZ when special space runs out. Snapshots and clones can keep old blocks allocated even after a successful move.

[Security](SECURITY.md) · [Changes](CHANGELOG.md) · [MIT license](LICENSE)
