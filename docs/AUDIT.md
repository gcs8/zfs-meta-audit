# Reading a metadata audit

[Quick start](../README.md#quick-start) · [Block types](CONCEPTS.md) · [Sample output](../examples/README.md) · [Plan a fix](FIX.md)

## Run the audit

Run as root on the host where the pool is imported. Unlock and mount each filesystem first. Supply full dataset names, not paths or snapshots. A pool root filesystem is valid. Children need separate arguments. The script does not create snapshots, manage holds, load keys or change dataset properties.

Use RAIDZ for all normal top-level vdevs and at least one special vdev. Log and dedup classes are recognized. Normal mirrors, single disks, dRAID and unresolved `missing` or `indirect` top-level entries (for example after device removal) are refused.

```sh
python3 -IB metaaudit.py tank tank/photos tank/video --snapshot before \
  --out /mnt/tank/evidence/scan1 --workdir /mnt/tank/scratch \
  --exclude-name cache --jobs 2
```

| Argument | Meaning |
| --- | --- |
| `pool POOL/DS ...` | One pool and one or more distinct mounted filesystems in it. Both RAIDZ and special top-level vdevs must be present. |
| `--snapshot NAME` | Existing short name without `@`, the same for each target. Default: newest `auto-*` by creation transaction group (TXG) **per dataset**. These can differ. Specify the name for any other naming scheme. |
| `--out PATH` | Required. A new directory under an existing private ZFS parent. Never reuse an earlier run's directory. |
| `--workdir PATH` | Existing private ZFS parent for the temporary SQLite index. Default: inside the new output directory. |
| `--cachefile PATH` | Trusted `zdb` pool cache. Otherwise try the system default, then `/data/zfs/zpool.cache` if present after a failed probe. |
| `--exclude-name COMPONENT` | Repeat for exact, case-sensitive component names. Mark that name and descendants excluded. They still appear in the census and totals, but not in the touch set. The fixer also honors exclusions. Not a glob or a path. |
| `--jobs N` | Snapshot walk threads, 1 to 18. Default: CPU count capped at four, minimum one. |
| `-h`, `--help`, `--version` | Print help or version and exit. |

* Use actual ZFS mounts outside all targets. A sibling filesystem works. Avoid symlinks, mount aliases, shares and non-ZFS scratch space. Mount source, device, dataset and mountpoint must agree.
* Check parent permissions and inherited ACLs. Allow space for the TSVs and index.
* Check `zpool get cachefile tank`. A stale default cache can pass `zdb -C` without triggering fallback. If applicable on TrueNAS CORE, specify `--cachefile /data/zfs/zpool.cache` or your actual trusted file.

### Load on the pool

Start with `--jobs 1`. The walk and `zdb` overlap. A full queue can pause `zdb`. Expect longer runs with more names, blocks and disk contention. Every 60 seconds stderr shows the current phase or latest count. Repeated messages alone don't prove a stall or progress.

A repeat audit can be much faster while metadata is still cached in ARC. One scan took 1 h 45 min cold and 17 min warm on the same datasets. Time a cold run before planning your window.

Watch client latency, pool I/O, memory and scratch. SQLite's 256 MiB cache budget doesn't cap process memory. Very wide directories can need more.

On FreeBSD check `sysctl -n hw.ncpu` and your allowed CPUs first. If CPUs 0 through 3 are available, this limits CPU affinity, not disk I/O:

```sh
cpuset -l 0-3 python3 -IB metaaudit.py tank tank/photos --snapshot before --jobs 1 --out /mnt/tank/evidence/pinned
```

### What counts as complete?

The tool matches `zdb -C` to `zpool status -g`, then streams `zdb -Pdddddbbbbbb` for each snapshot. It walks the read-only snapshot for names, sizes and links. It does not read regular file contents through the walk. It skips `.zfs`, does not follow symlinks and counts entries skipped across devices. The snapshot root can have a synthetic inode, so the join uses the filesystem root object from the ZPL master `ROOT` entry.

An unreadable indirect block can leave a partial dump even when `zdb` exits zero. The parser checks child counts, fill, offsets and block ranges, reconciles the walk, checks snapshot GUIDs and rechecks the vdev configuration. Unknown layouts or inconsistencies can stop a run. The audit is not a scrub. Read stderr even after success.

| Exit | What to do |
| --- | --- |
| `0` | For an audit, also require **`COMPLETE` as the final line of `summary.txt`**. Help and version also return zero. |
| `1` | Runtime, output, pool or parse failure. Check stderr, mounts, cache, health and tool versions. Do not repair a partial report by hand. |
| `2` | Argument error. Check the usage message. |
| `130` | Ctrl-C. The audit normally removes its temporary index. Discard partial reports and use a new output path. |

After any incomplete run, investigate and use a fresh output path. Preserve unexpected diagnostics privately.

## objects.tsv

One row per name, grouped by snapshot and object, then sorted by raw path bytes within an object. Multiple rows can describe one inode. Read UTF-8, split on literal tabs, **disable CSV quoting** and do not evaluate cells as spreadsheet formulas. Relative paths use `.` for the root. Backslash is `\\`, tab `\t`, carriage return `\r`, newline `\n`, and non-UTF-8 bytes `\xNN`. `-` means absent or not applicable in the placement fields. Counts use comma-separated `vdev_id:count` pairs.

| Columns | Meaning |
| --- | --- |
| `snapshot`, `object`, `path` | Full dataset@snapshot, numeric ZFS object ID and escaped name relative to the snapshot root. |
| `type`, `size`, `links` | `file`, `directory` or `other`; snapshot stat size in bytes and link count. Directory size is not the sum of its files. |
| `dnsize`, `lsize` | Dnode size in bytes and logical size reported by `zdb`. Use `size`, not `lsize`, for regular file copy cost. |
| `dnode_offset`, `dnode_block_vdev_class` | Byte offset within the meta-dnode and the class of the leaf's first DVA. Equal offsets in one snapshot share a block. |
| `dnode_vdev`, `dnode_extra_vdevs` | Numeric top-level vdev ID for that first address and the remaining IDs, if any. |
| `zap_kind`, `zap_raidz_blocks`, `zap_special_blocks` | Directory `micro` or `fat` estimate and directory L0 counts by class. Non-directories have no ZAP action. |
| `indirect_raidz_blocks`, `indirect_special_blocks` | L1 and higher pointer block counts by class. For directories these belong to the index, not file contents. |
| `l0_vdev_counts`, `indirect_vdev_counts` | First-address counts per vdev at L0 and above L0 respectively. File L0 on RAIDZ is normal. |
| `extra_vdev_counts`, `gang_blocks` | Additional block addresses per vdev and gang block count (one block split into smaller allocations). Extra copies don't decide the action. |
| `spill`, `spill_vdev` | Spill flag (0 or 1), then first-address class, `embedded`, an inferred label, `unknown` or `-`. |
| `spill_vdev_id`, `spill_extra_vdevs` | First and additional numeric spill vdev IDs only when the addresses are visible. |
| `spill_touch` | 1 for a regular file with a measured RAIDZ, inferred RAIDZ or unknown spill. Can overlap `REWRITE`. |
| `excluded` | 1 when this path matched an exclusion or lies below one. |
| `class`, `rewrite_reason` | Decision below. Reason is `indirect` for `REWRITE`, otherwise `-`. |

| Class | Read it as |
| --- | --- |
| `REWRITE` | File with a RAIDZ indirect block. Takes priority over a possible spill reset. |
| `DIRSPILL`, `OTHERSPILL` | Directory or other non-file with a spill. No automatic spill fix. Directory index and dnode work can still apply. |
| `SPILL_TOUCH` | File with a candidate spill and no RAIDZ indirect block. Try a same-value attribute reset, not a copy. |
| `TOUCH` | RAIDZ dnode leaf, or directory with RAIDZ index leaves or indirect blocks. Not one required operation per row. |
| `OK` | No targeted problem found by these rules. Not proof that all physical copies are on special. |

### Hidden spills

A printed spill address takes precedence. `embedded` needs no separate allocation. TrueNAS CORE with OpenZFS 2.1 can hide the address. In that case a RAIDZ dnode suggests `raidz-inferred`. A special dnode alone does not locate its spill. `special-inferred` requires an object generation (normally its creation TXG) inside the dataset-to-snapshot TXG window and **strictly greater than the newest special creation TXG plus 1000**. This margin is a heuristic. Other hidden cases stay `unknown`.

A receive signal anywhere in pool history, a failed history query, received properties, invalid bounds or a foreign generation can block inference. Check the `# spill_inference` line. A veto makes hidden results `unknown`, not measured RAIDZ. History rolls over. If earlier receives might be missing or special filled up, do not rely on inference. An inferred special result suppresses a reset. Keep successful reset receipts instead of resetting unknowns repeatedly.

## touchset.tsv

`snapshot`, `object`, `path`, `type`, `dnode_offset`, `zap_kind` and `zap_raidz_blocks` have the same meanings as above. `reason` and `touches_needed` describe the proposed work.

* `ZAP` or `SPILL_TOUCH` selects the directory or file itself. `+DNODE` marks the first such operation covering a shared RAIDZ dnode block. A standalone `DNODE` selects a representative when neither operation covers the block.
* Only eligible directories and single-link files can represent a block. Excluded paths, symlinks and rewrite candidates are not representatives. A filtered or skipped representative can leave the block untouched.
* `touches_needed` is one per selected row, except a fat directory with more than one RAIDZ leaf uses that leaf count. It is a weight, not a prediction of how many random names will be needed.

The fixer's default plan is **not** a replay of this file. It reads `objects.tsv` for directory, spill and rewrite work and uses the representatives for opt-in `DNODE_TOUCH`.

## Reading summary.txt

Require exit zero and `COMPLETE` on the last line. For a single snapshot, start with this view of the 27 tab-separated columns:

```sh
tail -n 1 /mnt/tank/evidence/before/summary.txt
printf 'scope   top          objects dnodes   ZAP  fat spill files bytes\n'
awk -F '\t' '$2=="dataset" || $2=="top" {printf "%-7s %-12s %7s %6s %5s %4s %5s %5s %s\n",$2,$3,$4,$7,$23,$19,$15,$10,$9}' \
  /mnt/tank/evidence/before/summary.txt
```

* `objects` counts distinct named objects. `dnodes` counts shared 16 KiB metadata blocks on RAIDZ, not files to copy.
* `ZAP` counts directory index leaves on RAIDZ. `fat` counts multi-leaf directories, including those already on special.
* `spill` counts file candidates for an overflow attribute reset without copying data. `files` and `bytes` count rewrite candidates and their logical sizes, not physical space or send size.

For several datasets, compare totals with full column names (wide terminal, dataset names without spaces):

```sh
awk -F '\t' '$2=="scope" || $2=="dataset" {print $1,$4,$7,$23,$19,$15,$10,$9}' /mnt/tank/evidence/scan1/summary.txt | column -t
```

Read `#` comments for the vdev map, newest special TXG, `zfs rewrite` command availability, snapshot identity and inference limits. A CLI usage response does not prove that native rewrite works. The table starts with `snapshot`, `scope` and `top`. Use the `dataset` row for totals. A `top` row covers one first-level directory. `.` includes the root and files at the root. Hardlinks are charged once to the first path in byte order. A shared dnode leaf can appear in several tops. Do not add top rows to estimate unique blocks.

| Columns | Interpretation |
| --- | --- |
| `objects`, `touch_objects`, `ok_objects` | Named objects counted once, then counts classified `TOUCH` and `OK`. `names` in the comment counts paths. |
| `raidz_dnode_blocks`, `selected_paths`, `touches_needed` | Distinct old dnode leaves, selected touch rows and their total weight. Dataset block counts include pathless blocks. |
| `rewrite_count`, `rewrite_bytes` | Unique rewrite files and logical bytes counted once. Not allocated bytes or measured send size. |
| `rewrite_indirect_only_bytes`, `rewrite_both_bytes` | Rewrite bytes without and with any spill flag. They sum to `rewrite_bytes`. |
| `spill_count`, `spill_bytes` | Objects with spills and associated regular file sizes, not spill allocation. |
| `dirspill_count`, `other_spill_count` | Directories and other non-files with a spill block. |
| `spill_touch_count`, `spill_touch_bytes`, `spill_touch_overlap_count` | Files classified `SPILL_TOUCH`, their sizes, and separately the `REWRITE` files also flagged for a reset. Don't add the sizes to rewrite cost. |
| `spill_unknown_count`, `spill_special_inferred_count` | Unknown spill locations and inferred special locations. Neither is a measured pointer. |
| `fat_zap_dirs`, `zap_raidz_blocks`, `zap_special_blocks` | Multi-leaf directories and directory leaf totals. |
| `indirect_raidz_blocks`, `indirect_special_blocks` | Higher-level blocks across objects, including directories. |

Review `skipped_other_dev`, `pathless`, `pathless_spill`, `raidz_blocks_without_eligible_touch`, `unselected_zap_dirs` and `unselected_spill_files`. Internal objects without a walked path are not files to fix. A complete scan can legitimately have work the fixer cannot select.
