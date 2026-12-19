# Safety and recovery limits

[Quick start](../README.md#quick-start) · [Rollout](FIX.md) · [Journal recovery](FIX.md#interruptions-and-recovery) · [Private reporting](../SECURITY.md)

**If you cannot stop writers, restore a backup or keep the original snapshot, stop at the audit.** A metadata-only operation is still a write. The fixer has no undo command. See [snapshot recovery](#recover-from-the-held-snapshot).

## Trust boundaries

Run reviewed scripts from a root-controlled directory. `-I` isolates Python from ordinary user import paths, but `metafix.py` deliberately imports its sibling. Protect all parent directories, the ZFS tools and cache, audit, plan, journal, logs and scratch. Inspect inherited ACLs. Don't accept an audit or digest supplied by an untrusted operator.

The tools assume a trusted kernel and storage administrator, stable mounts and a working ZFS stack. Avoid untrusted activity anywhere under the target during writes. No-follow descriptor walks, device checks, exclusive names and identity checks reduce wrong-path risks. They do not make arbitrary concurrent moves, mount changes, mutable parent directories or hostile clients safe.

The audit checks pointer coverage, snapshot identity and topology. It will refuse layouts it doesn't understand. It cannot prove the absence of bugs in `zdb`, detect every omitted object or replace a scrub. The inventory includes filenames and aggregate block placement. A COMPLETE report is not a signature or permission to write.

Planning hashes the three audit files and writes the selected operations and manifest. Applying checks the manifest against your saved digest, validates the operation stream and totals and rechecks the held snapshot by GUID. The operations are indexed before execution. A digest binds bytes, not the correctness of the plan, client inactivity or the flags you choose at apply time. Keep the original settings with the digest.

## What can race?

The fixer takes exclusive advisory locks on the plan and live filesystem roots. They serialize cooperating runs, not users. It checks names and descriptors against the snapshot, including device, object, type, size, nanosecond mtime and ctime, and file link count. A snapshot root can have a synthetic inode. Changed objects normally skip. Checks before and after a syscall are not a transaction.

* **An open handle survives rename.** A client can write successfully to the old inode after a replacement. Those writes can disappear from the visible file. Stop SMB and other access, drain handles and stop local writers. A hash check cannot save a later write.
* A same-value attribute set can overwrite a concurrent edit. Sampling a large directory can restore an obsolete timestamp after many entry changes. Neither is allowed in live mode.
* There is no atomic compare-and-set for `utime`. A same-size client write between the last stat and the time update can keep its new contents but lose its new mtime. Consumers that use timestamps to detect changes can miss the edit. Live micro mode checks for races but cannot exclude this case.
* Temporary names, directory notifications, ctime changes and additional allocations are observable. A clean skip can still have side effects. After a race, check the application, not just the exit code.

## File replacement

When `zfs rewrite` is unavailable, the copier creates an exclusive `.metafix-*` stage in the first name's directory. It restricts inherited access before copying data. It uses `SEEK_DATA` and `SEEK_HOLE` to skip holes, sets the logical size, syncs, then hashes **all logical bytes** of source and stage with BLAKE2b, including holes as read. Physical extents, compression, deduplication and block sharing need not remain identical.

The copier checks size, mode, owner, group, access and modification times, supported flags and attributes. On TrueNAS CORE it checks birth time and NFSv4 ACLs. Concurrent name lookups can race on shared libc buffers. The fixer compares full access control entry (ACE) text with numeric IDs, including order, permissions and inheritance. User attributes such as `DOSATTRIB` are copied as bytes. CORE copies refuse system-namespace extended attributes. On Linux the copier uses the filesystem's xattr interface, including POSIX ACLs where exposed.

The tool reserves every replacement link before publishing, checks the staged metadata and rechecks the source. It renames one name at a time, verifies the new identities and link count, syncs parents and checks metadata again. It attempts rollback on a failed rename while an original link is available. **One rename is atomic. Replacing a group of hardlinks is not.** Power loss or a crash can leave old and new inodes under different names. Even a successful rollback attempt needs inspection after a publication error.

If the CLI advertises `zfs rewrite`, the tool instead invokes it in place. It hashes before and after and checks metadata and link identities. This path has **not** been tested on a supporting pool. A usage probe is not a capability test. There is no automatic copy retry on native failure. Exclude `REWRITE` unless you have tested the selected method on a disposable pool. There is no switch to force a copy.

## Times and flags

* **ctime** is inode change time, not birth time. Expect it to advance. Copy replacement changes the inode. Directory touches aim to restore atime and mtime, not ctime.
* **CORE 13 amd64:** the fixer reads a native nanosecond birth time and checks the stat layout. Setting mtime earlier than birth time can lower birth time irreversibly, even when setting the existing mtime. Directory and dnode touches refuse unsafe restoration. Copy skips later births unless `--allow-birthtime-to-mtime` explicitly permits that loss. A spill reset can keep a later birth when no unsafe time restoration is needed. Test the actual SMB client's creation date separately.
* **Archive flag:** On FreeBSD, timestamp, link and rename operations can set the archive flag (`UF_ARCHIVE`). A dnode touch, live directory touch or copy can refuse a clear flag. A stopped directory operation can restore allowed flags. A read-only hardlink group is refused. Unsupported flags, some special mode bits and future birth times also prevent work. Do not clear flags to get around a skip.
* **Linux:** the flags ioctl requires a 64-bit ABI. Unsupported nonzero flags block work. A copy creates a new inode. `statx` can report its birth time, but the copier cannot set it to the original value. The fixer skips the copy unless you use `--allow-linux-new-birthtime`. That opt-in does not relax later recovery proof.

## What success means

`DONE` records completion of the operation. A sampled fat ZAP also needs live pointer verification. Micro and dnode touches rely on allocation behavior, not immediate proof. CORE may hide spill addresses even after a reset. An old hidden spill can remain `unknown`. Neither a spill flag nor increased special allocation proves an individual spill moved. Keep receipts and use a new snapshot to assess the result.

A held snapshot keeps old allocations alive. Current free space and the 120% rewrite check cannot guarantee enough special space, quota headroom or room for recovery. A full pool can prevent both copying and restoring the parent directory's times. A held snapshot is not a backup against pool loss.

## Recovery proof

Keep writers stopped after an uncertain result. Preserve all evidence, including strays. A read-only `reconcile` checks the exact spelling of all names, the expected snapshot inode and a single **different** live inode with the complete link count. It checks full BLAKE2b digests, captured metadata and name and descriptor stability. It compares parent atime, mtime, flags and supported birth time. It does not compare all parent metadata or repair parents. Ctime must remain stable on each side, not match across the two inodes.

* Missing `statx` birth time, a new Linux birth time, a lowered CORE birth time or a partial link group can prevent proof. `--verify-done` uses the same strict comparison. Neither mode proves native rewrites. [Spot checks](FIX.md#spot-check-completed-operations) also compare completed touches, without making them eligible for recovery.
* A mismatch may reflect a later change. Keep the hold and inspect files, client activity, ACLs, hashes, links and parents. Don't delete strays or retry blindly.

## Recover from the held snapshot

Stop writers and preserve the live state and journal before restoring anything. A snapshot cannot recover changes made after it was taken.

* **One file or directory:** inspect `/mnt/tank/photos/.zfs/snapshot/before/`. Restore to a separate location first with a method that preserves the required ACLs, extended attributes, flags, times and hardlinks. Compare contents and metadata before replacing live names.
* **Whole filesystem:** `zfs rollback tank/photos@before` discards **all later changes to that filesystem**, including unrelated writes. It does not roll back child datasets. The plain command refuses an older snapshot if a newer one exists (including `@after`). Don't add `-r` or `-R` to bypass that refusal: these can destroy newer snapshots and bookmarks, and `-R` can also destroy clones. Plan a separate restore if you need to retain later data.

After restoring, reassess replication and audit a fresh snapshot. Don't resume an old plan against restored data.
