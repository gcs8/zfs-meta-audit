# Changelog

## 0.1.0 (Unreleased)

Initial source package.

* `metaaudit.py` joins snapshot names with `zdb` block placement. Reports include a per-name inventory, selected metadata touches and logical rewrite costs.
* `metafix.py` plans from a completed audit. It supports prechecks, digest-gated writes, a resumable journal and verification of published copies. Fat directory sampling and live micro touches require explicit opt-in.
* Sync restored directory timestamps and flags before journaling `DONE` for copies and directory touches.
* Includes TrueNAS CORE parser fixtures, standard-library tests, disposable VM labs and a worked example. Native `zfs rewrite` remains untested on a real pool.
