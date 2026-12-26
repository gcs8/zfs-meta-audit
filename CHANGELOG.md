# Changelog

## 0.1.0 (2026-12-26)

Initial release.

* `metaaudit.py` joins snapshot names with `zdb` block placement. Reports include a per-name inventory, selected metadata touches and logical rewrite costs. It accepts `zdb` hole pointers left past the logical size after truncation.
* `metafix.py` plans from a completed audit. It supports prechecks, digest-gated writes, a resumable journal and verification of published copies. Fat directory sampling and live micro touches require explicit opt-in. Restored directory timestamps and flags are synced before an operation is journaled `DONE`.
* `metafix.py reconcile --verify-done` re-checks completed copies and touches read-only, with repeatable per-class sampling and bounded parallel checks.
* TrueNAS CORE parser fixtures, standard-library tests, disposable VM labs (`LAB_ALLOW_POOLS` for extra imported pools) and a worked example. CI on Python 3.9 and 3.12.
* Documented results from one production pool, including the re-audit and sampled verification.
* Native `zfs rewrite` remains untested on a real pool.
