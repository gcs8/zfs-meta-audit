# Changelog

## 0.1.0 (Unreleased)

Initial source package.

* Update the one-pool results with the directory-only pass over large media datasets and the sampled `--verify-done` check.
* Extend read-only `reconcile --verify-done` to completed touches and add repeatable per-class sampling, bounded parallel checks and field-level change reports.
* Accept `zdb` hole pointers left past the logical size after truncation without counting them as allocated blocks.
* Update the one-pool results to about 26,500 large directories moved and report the follow-up audit.
* Explain when to re-audit after file rewrites before planning fat ZAP work.
* Compare cold and warm audit times for scheduling.
* Allow extra imported pools by exact name with `LAB_ALLOW_POOLS` in both disposable VM labs.
* `metaaudit.py` joins snapshot names with `zdb` block placement. Reports include a per-name inventory, selected metadata touches and logical rewrite costs.
* `metafix.py` plans from a completed audit. It supports prechecks, digest-gated writes, a resumable journal and verification of published copies. Fat directory sampling and live micro touches require explicit opt-in.
* Sync restored directory timestamps and flags before journaling `DONE` for copies and directory touches.
* Includes TrueNAS CORE parser fixtures, standard-library tests, disposable VM labs and a worked example. Native `zfs rewrite` remains untested on a real pool.
