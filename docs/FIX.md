# Planning and applying changes

[Quick start](../README.md#quick-start) · [Safety](SAFETY.md) · [Audit fields](AUDIT.md) · [Worked example](../examples/README.md)

`plan` reads the audit and writes a new plan. `apply` checks the plan without changing the target unless you add `--apply`. `reconcile` checks evidence for an unresolved published copy, or with `--verify-done` spot-checks completed operations. It never repairs the live filesystem. Every `reconcile` run needs `--expect-sha256`, including dry runs.

## Choose a maintenance window

Check `zpool status`, recent scrub results, the special class's free space, quotas, backup restore and replication backlog. Require `ONLINE`, `atime=off`, `xattr=sa` and on TrueNAS CORE `acltype=nfsv4`. This includes dry runs. Use the tested 64-bit platforms in the [compatibility table](../README.md#tested-on). A recent audit is cheaper than investigating a stale plan.

Protect each exact snapshot before the audit. Run this once per snapshot, not once per plan:

```sh
zfs hold meta-audit tank/photos@before
zfs holds tank/photos@before
```

Check that expiry respects holds. Keep mounts, keys, topology, dataset properties and names stable. Stop replication **receives** and avoid rollbacks. Scheduled snapshots and sends can continue if there is capacity. A snapshot taken during a copy can capture staging names or a partially replaced link group.

| Work | What to stop |
| --- | --- |
| Audit and plan | No client outage required. The snapshot stays available. |
| Dry run | Can run while active. Repeat with the intended writer controls before applying. |
| Micro `DIR_TOUCH` and `DNODE_TOUCH` | Prefer stopped writers. An explicit live exception is described below. |
| Fat `DIR_TOUCH`, `SPILL_TOUCH`, `REWRITE` | Stop shares, close open handles, stop sync tools, indexers, applications and local writers. Keep them stopped through verification. |
| `reconcile` including `--verify-done` | Same exclusive window. The command has no `--quiesced` option. You must enforce it. |

On CORE, drain SMB clients and check connections and locks with `smbstatus`. Stop SMB in the web UI under **Services → SMB**. Pause jails, cron jobs, rsync tasks and replication receives that could write to the target. A quiet SMB listing doesn't rule out local writers.

## Space, snapshots and replication

* Touches allocate metadata, usually on special. Check `zpool list -v tank`. A rewrite byte cap doesn't limit metadata allocation.
* Suppose you replace 1 GiB of dense, uncompressed data with a similar copy. Budget roughly 1 GiB extra **plus** metadata, redundancy and headroom. If a daily snapshot references the original for 30 days, that cost can last 30 days or longer with holds or clones. Compression, holes and sharing change the result.
* Budget for about another 1 GiB of payload on the next incremental send in this example. Even native rewrites can appear as changed data: the fixer doesn't pass `zfs rewrite -P`, which would keep the original physical birth time. Size each batch for available local and remote space and the replication link. Check the backlog before continuing.

## Plan

Use a root-only parent on a separate mounted ZFS filesystem. `--out` must be new. These two variable styles are alternatives. Run the remaining commands from the directory containing both scripts.

```sh
# sh or bash
audit=/mnt/tank/evidence/before
plan=/mnt/tank/evidence/pilot
```

```csh
# CORE root csh or tcsh
set audit = /mnt/tank/evidence/before
set plan = /mnt/tank/evidence/pilot
```

```sh
python3 -IB metafix.py plan "$audit" --out "$plan" --dataset tank/photos --top album --micro-only --max-ops 10 --max-bytes 0
cat "$plan/ops.jsonl"
```

* The planner checks `COMPLETE`, snapshot GUIDs, columns, counts and rewrite totals. Review `ops.jsonl` and the filters, counts and omissions in `manifest.json`. An empty plan is not a pilot.
* Save the **printed manifest SHA256** separately. The `sha256` field inside the manifest hashes the operations, not the manifest. Compare `sha256 -q "$plan/manifest.json"` on CORE or `sha256sum "$plan/manifest.json"` on Linux. Never accept a changed digest automatically.

```sh
# sh or bash: replace the placeholder with the reviewed digest
digest='REVIEWED_DIGEST'
```

```csh
# csh or tcsh
set digest = 'REVIEWED_DIGEST'
```

| Plan option | Effect |
| --- | --- |
| `plan AUDIT --out PLAN` | Existing audit directory and new plan directory. Do not edit either. |
| `--dataset POOL/DS` | Repeat to select audited filesystems. Default: all. |
| `--top NAME` | One literal first-level directory name, or `.` for root and root files. Not a path or a wildcard. |
| `--class CLASS` | Repeat to include classes. Without `--micro-only`: `DIR_TOUCH`, `SPILL_TOUCH`, `REWRITE` by default. **Rewrites are effectively uncapped unless you set limits.** |
| `--micro-only` | Alone, selects only micro `DIR_TOUCH`. Can be combined with explicit `DIR_TOUCH` and/or `DNODE_TOUCH`. It filters directory index work, not dnode representative types. |
| `--max-ops N` | Maximum planned objects, not temporary names or bytes. |
| `--max-bytes N` | Maximum logical rewrite bytes in the plan. Only rewrites consume this budget. |

Budgets are nonnegative decimal integers without suffixes. Both plan limits default to 9223372036854775807. An operation that doesn't fit is omitted whole. A later smaller one may fit. All names of a hardlinked file must be in scope, present, unexcluded and outside reserved `.metafix-*` components. The limit is 256 aliases and 4 MiB per record. There is no symlink operation.

### What each operation does

Execution order is dnodes, directories, spills, rewrites. File replacement changes the parent directory's inode change time (`ctime`), so directory work runs first.

* `DNODE_TOUCH` takes the audit's `DNODE`, `ZAP+DNODE` and `SPILL_TOUCH+DNODE` representatives. It sets the same nanosecond access and modification times on the open descriptor and checks the result. No temporary entry, data copy or attribute write. No alternate representative if this one is filtered or skipped.
* `DIR_TOUCH` uses directory `TOUCH` and `DIRSPILL` rows from the inventory, even when only the dnode needs work. A micro touch creates and removes one exclusive temporary entry and restores directory times. It does not repair a directory spill. Fat directories are skipped by default.
* `SPILL_TOUCH` re-sets an existing user attribute to its own value, preferring a short value. Without one, CORE can reapply the existing NFSv4 ACL. Linux skips that case. The fixer re-reads metadata. Never interpret a hidden pointer as a confirmed move.
* `REWRITE` processes a whole regular file and all its aliases once. The fixer uses `zfs rewrite` if the CLI advertises it. Otherwise it stages a verified sparse copy in the first name's directory and replaces each name. See [copy checks and birth times](SAFETY.md#file-replacement). Re-audit spill overlap separately.

`DNODE_TOUCH` is opt-in. Directory, spill and rewrite work can already move shared dnode blocks. Audit again and consider a separate `--class DNODE_TOUCH` plan if `raidz_dnode_blocks` is still high.

Only one operation is planned per object. A selected directory or spill operation takes precedence over an explicit dnode action on the same object, even if it later skips. Use a separate dnode plan if that is the only goal. `DIRSPILL` and `OTHERSPILL` are audit labels, not fixer classes.

## Apply

First do a dry run: the same command without `--quiesced` and `--apply`. Compare `PRECHECK` by dataset, top and result against the plan. `WOULD_DO` checks eligibility, not whether a future allocation, ACL set, copy or sync will work. `WOULD_SKIP` names a refusal. Investigate every `STRAY` before writing. `rewrite: zfs` selects the native path, untested on a real pool. Stop here if your plan includes rewrites and you have not tested that path.

```sh
python3 -IB metafix.py apply "$plan" --expect-sha256 "$digest" --jobs 1 --max-bytes 0
```

After stopping writers and closing handles, repeat the precheck. Only if the result is acceptable:

```sh
python3 -IB metafix.py apply "$plan" --expect-sha256 "$digest" --jobs 1 --max-bytes 0 --quiesced --apply
```

Check status immediately. Never pipe a live apply. Use a fresh private log outside the target.

| Shell | Status | Capture both streams | View both streams (read-only output) |
| --- | --- | --- | --- |
| sh or bash | `echo $?` | `> run.log 2>&1` | `2>&1 \| less` |
| CORE csh or tcsh | `echo $status` | `>& run.log` | `\|& less` |

| Apply option | Effect |
| --- | --- |
| `apply PLAN` | Validate, lock, precheck and report. No live writes by default. Temporary plan-local SQLite space is needed. |
| `--expect-sha256 HEX` | Required for writes, recommended for dry runs. Checks the reviewed manifest. |
| `--apply` | Enable live changes and durable journal and receipt writes. |
| `--quiesced` | Confirms stopped writers for `--apply`. Ignored on dry runs. The program does not stop clients. |
| `--allow-live-micro` | Enables live checks and restrictions even with `--quiesced` or during a dry run. See [Live SMB](#live-smb). |
| `--jobs N` | 1 to 18 workers. Default 1. One bounded batch at a time. |
| `--max-bytes N` | Logical rewrite attempts per invocation. Same default as planning. A skipped attempt can consume budget. `REWRITE:BUDGET` can run on a later invocation. |
| `--fat-zap skip` or `--fat-zap random` | Default `skip`. Opt into random temporary entries and live verification only under writer exclusion. |
| `--fat-batch K` | 1 to 64, default 1. Above one requires random mode and no live mode. |
| `--cachefile PATH` | Trusted `zdb` cache override. Supply again if used for the audit. |
| `--allow-linux-new-birthtime` | Permit a Linux copy to acquire a new creation time. No effect on CORE. |
| `--allow-birthtime-to-mtime` | CORE copy only. Permit an otherwise later birth time to be lowered to mtime. Not a touch override. |

`-h` or `--help` works at the top level or after a subcommand. Use `python3 -IB metafix.py --version` for the release number.

### Suggested rollout

1. Pilot a small, quiet top with micro directories. Check client listings, dates and receipts. Audit a **new** snapshot between phases. Use a new output directory, new plan and newly reviewed digest each time.
2. Expand micro work. Consider separate `--class DNODE_TOUCH` and `--class SPILL_TOUCH` plans where the audit justifies them. Only the former can run live. Keep a record of completed spill resets.
3. In an exclusive window, use `--class DIR_TOUCH` without `--micro-only` for remaining directories. This includes any remaining micro directories. Start fat sampling with a small `--max-ops` and `--fat-batch 1`.
4. Leave expensive files for last. Plan `--class REWRITE` with a small byte budget. Check the selected engine and birth-time policy. Keep writers stopped while verifying each batch.

If you run file rewrites before tackling large (fat ZAP) directories, audit a fresh snapshot before planning the directory pass. In one production run, file rewrites fixed roughly a third of the large directories as a side effect. Planning from the old audit just gives `CHANGED` skips for those directories.

For example, after setting `plan` to a **new** path, a bounded rewrite plan is:

```sh
python3 -IB metafix.py plan "$audit" --out "$plan" --top album --class REWRITE --max-ops 10 --max-bytes 1073741824
```

Review that plan, reset `digest` and precheck with the same 1 GiB cap:

```sh
python3 -IB metafix.py apply "$plan" --expect-sha256 "$digest" --jobs 1 --max-bytes 1073741824
```

The run cap resets on each invocation. After stopping writers and accepting the precheck, add `--quiesced --apply` to the same flags.

Capacity checks require at least 120% of pending logical bytes up to the cap per dataset and pool. That is a minimum, not a reservation. The printed resend estimate covers all pending bytes. The four-week message assumes a retention schedule; it does not read yours.

Measure touches per second and rewrite bytes per second on a small batch. Increase `--jobs` only while throughput improves and client latency and replication remain acceptable.

### Live SMB

`--allow-live-micro` enables live mode. If you pass it together with `--quiesced`, live mode still applies, without a warning, and directory flag restoration is skipped.

Use `--allow-live-micro` on **both** the precheck and write command only if you accept that a racing client's mtime can be rolled back. The entire plan must contain only micro `DIR_TOUCH` and/or `DNODE_TOUCH`. A dnode representative can itself be a file or fat directory because this operation does not sample the index. An active share can see temporary entries and change notifications. `RACED` can leave a changed timestamp. For accurate times, stop the writers instead.

### Fat directories

Use `--fat-zap random --fat-batch 8` on the precheck and apply only after a small serial trial. Batching groups directories from one snapshot, after micro work. Sampling runs serially even with more workers. The tool tries random names in rounds of 16, 32 and 64 times the leaf estimate. It removes the entries, runs `zpool sync`, then parses the live directory with `zdb`. Each verified tree must have zero RAIDZ L0 and indirect pointers to count as done.

Grouped rounds share a sync and dump. The final round verifies remaining directories individually. A malformed shared result fails the group. Smaller groups reduce open descriptor use and stop latency. A leaf can split permanently. `FAT_EXHAUSTED` is not success. Investigate skew and remaining blocks before spending another sampling budget.

## Interruptions and recovery

Before recording `DONE`, `metafix` fsyncs each restored directory. Budget one extra directory fsync per micro `DIR_TOUCH`, which can force a ZFS intent log (ZIL) commit.

During apply, press Ctrl-C once and wait. SIGINT and SIGTERM request a stop. In-flight copies, sampling and cleanup can take time. Do not force-kill the process. Keep the snapshot, plan, `journal.jsonl`, `receipt-*.json` and stderr. Journal events use the manifest hash and **one-based line number in `ops.jsonl`**, not the object ID. Each batch records `BEGIN`, then outcomes, with fsync.

The breaker stops after the active batch on a failed live verification, a stat ABI refusal (unexpected OS layout when reading birth time), serious system errors such as I/O failure or no space, or three consecutive `FAT_EXHAUSTED` results. Already started work may have changed directories. Resolve the cause before retrying. A new plan loses the original completion history.

* `0`: read the counts. `DRY_RUN` made no target changes. `FINISHED` accounts for skips and budget deferrals too. Neither proves placement.
* `130`: interrupted. Check for a complete set of journal outcomes before resuming. `2`: argument error. `1`: failure, including a breaker trip or an unresolved proof. Early failures may have no receipt.
* After a clean stop, recheck the same command without `--apply`. Resume with the **same** manifest, flags and writer controls. `DONE` and `RECONCILED_DONE` become `RESUMED`. Skips are reconsidered. A touched object's new ctime may cause `CHANGED`.

| Result or reason | Next step |
| --- | --- |
| `CHANGED`, `RACED`, `OPEN_*` | Check current names, mounts, links, times and writer activity. Re-audit changed objects after resolving uncertainty. |
| `FLAGS`, `LINUX_FLAGS`, `READONLY_LINKS`, `SYSTEM_EXTATTR`, `SPECIAL_MODE` | Preserve unsupported metadata. Leave the object alone. Don't clear protections to force a pass. |
| `BIRTHTIME`, `FUTURE_BIRTHTIME`, `DIR_BIRTHTIME`, `ARCHIVE_CLEAR`, `DIR_ARCHIVE_CLEAR`, `LINUX_NEW_BIRTHTIME_NOT_ACKNOWLEDGED` | Check [platform limits](SAFETY.md#times-and-flags). There is no general override. |
| `FAT_DISABLED`, `NO_USER_XATTR_OR_NFS4_ACL` | Disabled or unavailable method. Review scope rather than assuming the object moved. |
| `FAT_ABORTED`, `FAT_EXHAUSTED`, `ZDB_UNVERIFIED` | Check sync, pool health, cache and live dump compatibility. Re-measure partial changes. |
| `DATASET_SPACE`, `POOL_SPACE`, `PREPARE_*` | Check quotas, free space, permissions and cleanup. Do not resume under space pressure. |
| `COPY_METADATA`, `SPILL_*`, `DNODE_*`, `DIR_*` | Inspect field and errno details privately. Check readback and parent restoration. A skip can still change ctime or allocation. |
| `ERROR`, unmatched `BEGIN`, torn journal or stray `.metafix-*` entry | **Stop.** Do not delete stages, edit the journal or re-plan around the block. Compare all paths and links with the held snapshot. |

## Reconcile a published copy

Keep writers stopped. Use the original plan, held snapshot and trusted digest. A valid existing journal is required. `--cachefile PATH` is optional. All planned stage directories are checked first, even on a dry run. A missing directory or stray can block unrelated rows.

```sh
python3 -IB metafix.py reconcile "$plan" --expect-sha256 "$digest"
```

Only unresolved `BEGIN` or `ERROR` rows are considered. Only a fully published **copy** can pass. Check the expected row numbers and `WOULD_RECONCILE` count. If the proof succeeds and you accept it, record the result:

```sh
python3 -IB metafix.py reconcile "$plan" --expect-sha256 "$digest" --apply
```

This writes plan evidence only. It does not rename, relink, copy or restore timestamps. Require `RECONCILED_DONE` in the journal and success before resuming. Some rows may have been recorded even if others remain `UNRESOLVED`. A partial hardlink group, native rewrite, touch or changed birth time needs manual investigation. Never bypass a failed proof.

## Spot-check completed operations

Stop writers. Use the original plan, its trusted manifest digest and the reviewed pair of scripts. The original snapshot must still exist with the same GUID. The tool does not test for a hold, create one or release one. Keep holds through recovery and verification to prevent expiry. An already released hold does not prevent a later spot check.

```sh
python3 -IB metafix.py reconcile "$plan" --expect-sha256 "$digest" --verify-done --sample-percent 10 --jobs 4
```

Check the exit status: `echo $?` in `sh` or `zsh`, `echo $status` in `csh`.

Only final journal `DONE` rows participate. Pending, skipped and `RECONCILED_DONE` rows are outside this check. Omit `--sample-percent` for 100%. An operation qualifies when the SHA256 of the canonical JSON line `[seed, class, 1-based op number]` falls below the requested percentage of the hash range. This samples operations, not bytes or individual hardlink names. If no `DONE` row qualifies in a class, the tool adds its lowest-hash `DONE` row (lowest op number breaks ties). It rereads and rechecks the plan digest before using these additional rows. Reuse the printed seed (default: manifest SHA256) with `--seed STRING` to repeat a sample, or change it for another sample. `--jobs` accepts 1 through 18, default 1. These options require `--verify-done`, which refuses `--apply`.

The tool still validates the entire plan and journal. It checks selected paths instead of running recovery's global stage scan. It never repairs, appends events or writes receipts or scratch files. The in-memory SQLite index omits unsampled path payloads and stops at 2 GiB of database pages. Leave additional RAM for SQLite, workers, metadata and directory comparisons. Progress goes to stderr every 60 seconds.

* `DIR_TOUCH` (micro and fat) and directory `DNODE_TOUCH`: compare the audited directory identity, size, mode, ownership, atime, mtime, flags, BSD birth time, numeric NFSv4 ACL and modeled xattrs. Compare entry count, exact byte names and types without following symlinks. Child inode numbers can change after rewrites. Ctime must stay stable during each proof but need not match the snapshot.
* File `DNODE_TOUCH` and `SPILL_TOUCH`: check the original inode, links, metadata and full content on both sides. Copy `REWRITE` retains its strict published-file and immediate-parent proof, including birth equality. A Linux copy with a new birth time or a lowered CORE birth time will not pass. This does not prove native rewrites or block placement.

Read the final JSON `verification` section per class. `checked` is the effective number of completed checks, including failed comparisons. Checking zero rows in a class with `DONE` rows is an error. `VERIFIED_DONE` means the comparison passed. `SKIPPED` means not sampled. `bytes_hashed` counts logical file bytes fed to BLAKE2b on both sides, including partial reads. `CHANGED_SINCE` indicates a missing exact live path, a different touch inode or file identity (type, size or links), or changed content together with a changed mtime and no other metadata differences. A stray stage in another hardlink parent or additional file metadata differences take precedence as `UNRESOLVED`. Other differences such as directory mtime or membership drift, or a digest mismatch with restored times, are `UNRESOLVED`. Both outcomes exit nonzero and report fields. Neither identifies who changed the data or when: old `DONE` events do not record a replacement inode or a post-run metadata image. Investigate both. A spot check never authorizes resume.

Finally audit a new snapshot, check for skips and strays, verify application behavior and confirm replication. Release only your own hold, and only when you no longer need the old snapshot for recovery.
