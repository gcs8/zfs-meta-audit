# One album on a disposable pool

[Quick start](../README.md#quick-start) · [Column guide](../docs/AUDIT.md) · [Recovery checks](../docs/FIX.md#reconcile-a-published-copy)

These are excerpts from one run on a disposable TrueNAS CORE 13 VM with OpenZFS 2.1.14. The file-backed pool is called `tank` here. Snapshot GUIDs and SHA-256 values are placeholders. The names and file contents were generated for the test. **Read these files as output, not as inputs.** The inventory is incomplete and the digest placeholders will not pass validation.

## Read the results

1. [Before](summary.txt): `tank/photos@before` had 102 named objects. The 100 `TOUCH` objects shared four RAIDZ dnode blocks. There was one 1,048,576-byte rewrite and one three-byte file with a spill. Only the former contributes to the copy budget.
2. [Object excerpt](objects.tsv): `album/image.raw` has eight data blocks on vdev 0. The single RAIDZ **indirect** block, not the eight data blocks, explains `REWRITE`. `album/notes.txt` has data on RAIDZ too, but it needs no copy.
3. [Touch set](touchset.tsv): `album/tags` covers its own spill and the shared dnode leaf at offset zero. The `thumbs` directory needs an index touch. Three other representatives cover the remaining leaves. There is no `image.raw` row here.
4. [Plan and operations](plan.txt): the first two lines are the planner's output. The rest is `ops.jsonl`. Filtering by `--top album` kept one directory, one rewrite and one spill. This tiny lab deliberately omitted `--class`, `--micro-only` and both caps to show all three default classes. Use the [capped pilot](../README.md#quick-start) elsewhere.
5. [Precheck](dry-run.txt) and [write](apply.txt): all three operations went from `WOULD_DO` to `DONE`. `rewrite: copy` means replacement, not native `zfs rewrite`.
6. [Reconcile with `--verify-done`](reconcile.txt): this capture predates `--verify-done` support for touches, so it shows only operation 2, the completed rewrite. The current tool also checks the two completed touches and adds a per-class `verification` summary. `VERIFIED_DONE` compares each operation to the held snapshot. It says nothing about the placement of new blocks.
7. [After](after.txt): the new snapshot has zero rewrite bytes. The album's indirect block is on special. `thumbs` was outside the plan, yet its RAIDZ dnode blocks fell from four to two and 51 objects became `OK`. Shared leaves can move across directory boundaries: `thumbs` and `album/tags` both started at dnode offset zero. The spill changed from inferred RAIDZ to unknown because CORE hides its address. A successful reset is not proof of placement, nor is `unknown` a reason to repeat it.

## Reproduce the shape of this test

Use only an isolated VM as described in [Testing](../docs/TESTING.md). This was a smaller run than the full regression scripts. It used four sparse 256 MiB files for RAIDZ2 and three for a special mirror, `ashift=12`, a private pool cache and two sibling filesystems, `photos` and `evidence`. The pool started without the mirror. `atime=off`, `xattr=sa`, `acltype=nfsv4` and `dnodesize=legacy` were set before creating the data.

Under `photos`, make `album/notes.txt` containing `notes`, `album/image.raw` containing 1 MiB of `Z` bytes, and `album/tags` containing `tag`, all without a trailing newline. Give `tags` a user attribute named `label` with 344 `X` bytes. Set the archive flag on `image.raw`. Create 96 empty files named `thumbs/small-000.jpg` through `thumbs/small-095.jpg`. Take a seed snapshot and sync **before** adding the special mirror. Switch `photos` to `dnodesize=auto`, take and hold `before`, then sync again.

These commands use generic paths and show one worker explicitly. Set `pool`, `cache` and `evidence` to the disposable pool name, private cache file and evidence mountpoint. Use `export pool=NAME` in sh or `setenv pool NAME` in csh, and likewise for the others. Keep writers stopped. Check each exit (`echo $?` in sh, `echo $status` in csh). Set `digest` to the printed manifest SHA256 only after inspecting the plan.

```sh
python3 -IB metaaudit.py "$pool" "$pool/photos" --snapshot before --cachefile "$cache" --jobs 1 --out "$evidence/before"
python3 -IB metafix.py plan "$evidence/before" --top album --out "$evidence/album-all"
cat "$evidence/album-all/ops.jsonl"
```

```sh
python3 -IB metafix.py apply "$evidence/album-all" --expect-sha256 "$digest" --cachefile "$cache" --jobs 1
```

After confirming the expected precheck on the disposable VM:

```sh
python3 -IB metafix.py apply "$evidence/album-all" --jobs 1 --quiesced --apply --expect-sha256 "$digest" --cachefile "$cache"
python3 -IB metafix.py reconcile "$evidence/album-all" --expect-sha256 "$digest" --cachefile "$cache" --verify-done
zfs snapshot "$pool/photos@after"
zpool sync "$pool"
python3 -IB metaaudit.py "$pool" "$pool/photos" --snapshot after --cachefile "$cache" --jobs 1 --out "$evidence/after"
```

Review both summaries and check for strays. Release the test hold after verification, destroy only the lab pool, confirm its absence and remove its backing files and scripts. No pool or stream is distributed with this example.
