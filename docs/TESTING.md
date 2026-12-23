# Testing

[Start here](../README.md) · [Safety](SAFETY.md) · [Worked example](../examples/README.md)

## Without ZFS or root

Run from the repository root as an ordinary user on a Unix host. Use Python 3.9 or later with SQLite. The tests use small local fixtures and temporary trees. No Python packages are required.

```sh
python3 -IB -m unittest discover -s . -p 'test_*.py' -v
python3 -IB metaaudit.py --version
python3 -IB metafix.py --version
```

For one suite use `python3 -IB test_metaaudit.py` or `python3 -IB test_metafix.py`. The audit suite deliberately checks bad argument values, so usage errors can appear before `OK`. Read the test summary and exit status.

* [Audit tests](../test_metaaudit.py) exercise block coverage, sparse trees, placement, inference, selection and output guards. [The object dump](../metaaudit-core.zdb) came from an encrypted TrueNAS CORE lab snapshot. [The configuration](../metaaudit-core.config) combines `zpool status -g` and `zdb -C` from another disposable pool. Only identifiers were replaced, including the configuration GUIDs, paths, host ID and hostname. Keep the original tabs, trailing spaces and final blank line in the captures. Do not treat the pair as one pool history.
* [Fixer tests](../test_metafix.py) exercise plan validation, link groups, skips, interrupted operations, proof and journal rules. They cannot prove platform ABI compatibility, actual allocation or recovery after power loss.

[CI](../.github/workflows/ci.yml) compiles the scripts and runs discovery and both version checks on Python 3.9 and 3.12. The lint job runs `shellcheck lab_metaaudit.sh lab_metafix.sh`. No privileged pool tests run in CI.

Private jobs need a runner matching the workflow label, ShellCheck on `PATH` and an image where `setup-python` can provision **both** versions with SQLite. Confirm 3.9 availability on that image before relying on CI. Public jobs use `ubuntu-24.04`, the newest hosted image where `setup-python` still provides Python 3.9.

## Disposable lab VM only

**Never run these shell scripts on a storage server or a VM with real data.** They create, mount and destroy a random `mal*` pool. The fixer lab deliberately fills it. File-backed vdevs do not protect the underlying filesystem from exhaustion. Use an isolated, disposable VM with a fresh restore point and no production devices or mounts. Do not pass a real pool to the tools while following this procedure.

Use matching ZFS kernel and userspace tools including `zdb`, Python, SQLite, `openssl`, `truncate`, gzip and the system ACL and attribute utilities. The copy tests assume a version without native `zfs rewrite`. Allow substantially more than the 2 GiB free-space guard. Each script creates seven sparse 256 MiB backing files, a private pool cache, test mounts and evidence below the run directory. Check that `realpath` and `df -P` show the expected backing mount.

Stage both tools, tests, fixtures and lab scripts in a private root-owned directory on each VM. Inspect the scripts first. Run locally as root. Confirm the VM identity against inventory, then **create the marker once on that VM**, substituting its exact hostname in place of `EXPECTED_VM_NAME`:

```sh
printf 'zfs-meta-audit-lab EXPECTED_VM_NAME\n' > /etc/zfs-meta-audit-lab
zpool list -H -o name
```

Both scripts require this regular, non-symlink file, a matching `LAB_HOST` and a successful imported-pool listing. Enter the expected hostname literally. Don't derive it from `hostname` at run time. Never import other pools during a run. These checks cannot prove the VM is safe.

| Host | Allowed imports by default |
| --- | --- |
| Linux | None. Even leftover `mal*` pools are refused. |
| FreeBSD / CORE | The required `LAB_BACKING_POOL` and optionally one boot pool (`boot-pool` or `freenas-boot`). |

If the disposable VM has permanent lab pools, set `export LAB_ALLOW_POOLS="poolA poolB"` in `sh` before either script. Use exact, case-sensitive names separated by spaces, not patterns. Only these extra imports are tolerated. Leave it unset to keep the defaults. Never list a leftover lab pool. The scripts refuse an allowlisted `LAB_BACKING_POOL` or generated pool name. Keep the backing filesystem, temporary space and redirected output off these pools, including their zvols. The marker and `LAB_HOST` are still required.

### Linux

Linux requires a `/dev/...` filesystem under `/var/tmp`. Set the host once for this shell:

```sh
export LAB_HOST='EXPECTED_LINUX_VM_NAME'
sh ./lab_metaaudit.sh
sh ./lab_metafix.sh
sh ./lab_metafix.sh --dnode-bench
```

Check each exit before continuing. To prepare the FreeBSD copy test, make the synthetic send stream on Linux in that same private directory. Use a new output file and keep stderr separate:

```sh
umask 077
sh ./lab_metafix.sh --photo-seed > photoseed.gz
gzip -t photoseed.gz
```

Transfer only this trusted seed to the CORE staging directory. It contains two generated files with mtime earlier than birth time. Ordinary FreeBSD time setters cannot construct that case reliably. Do not substitute a downloaded or production stream.

### TrueNAS CORE 13 amd64

Copy the trusted Linux-generated `photoseed.gz` beside `lab_metafix.sh` first, including for `--dnode-bench`. Create the VM marker above. Use a dedicated empty backing pool mounted directly at `/mnt/POOL`. `LAB_BACKING_POOL` is the pool name, not a path. Its root must match `df`. The scripts don't create this backing pool.

Set the environment in **one** shell:

```csh
# csh or tcsh
setenv LAB_HOST EXPECTED_CORE_VM_NAME
setenv LAB_BACKING_POOL DISPOSABLE_BACKING_POOL
```

```sh
# sh
export LAB_HOST='EXPECTED_CORE_VM_NAME'
export LAB_BACKING_POOL='DISPOSABLE_BACKING_POOL'
```

In either shell, run one command at a time. Check `echo $status` in csh or `echo $?` in sh. Don't pipe the tests.

```sh
sh ./lab_metaaudit.sh
sh ./lab_metafix.sh
sh ./lab_metafix.sh --dnode-bench
```

### What to check

* [Audit lab](../lab_metaaudit.sh): plain and encrypted snapshots, exclusions, sibling output, refusal of unsafe destinations and interruption with no `COMPLETE`.
* [Fixer lab](../lab_metafix.sh): metadata and contents, ACLs, sparse files, hardlinks, spill and directory work, changes between audit and apply, interruption, denied staging and out-of-space cleanup. The `--dnode-bench` run instead compares dnode touches and serial versus grouped fat directory sampling. A new audit checks placement.
* Require exit zero, the relevant assertions and a cleanup message. Some refusals are intentional. Check the precise generated pool name is absent with `zpool list -H NAME` and the backing directory is gone. Verify there is no leftover mount. If the session died, never remove backing files from an imported pool. Investigate that exact VM or discard the VM. Remove the marker, staged scripts, logs and seed when finished.

The [example walkthrough](../examples/README.md) describes a separate small CORE run. Do not compare exact object IDs, digests, TXGs, capacities or random sample counts across runs.
