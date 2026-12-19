# Security

## Report a vulnerability privately

Sign in to GitHub and use **Security → Report a vulnerability** on this repository. If private reporting is not available, ask the maintainer for a private channel without posting details. Do not open a public issue with a reproducer or storage output.

Include the two `--version` results, platform and OpenZFS versions, the affected command and flags, expected and actual behavior, and a minimal synthetic example if possible. Say whether any writes occurred. Use a disposable VM, never a production pool, to demonstrate a problem.

## Protect the evidence

These programs run as root. One reads snapshot metadata and writes private reports. The other can change timestamps, reset attributes and ACLs, create temporary entries and replace live files. Keep both scripts, the pool cache, inputs, output and their parents under trusted control. Check permissions and inherited ACLs. Use an independent record of the reviewed manifest digest.

Do not upload real `zdb` dumps, configurations, snapshots, send streams, manifests, journals, receipts or terminal logs. They may identify hosts, accounts, paths, object IDs, permissions, attribute contents or file digests. Never send keys. The [sample reports](examples/README.md) use invented file contents and anonymized identifiers.

If a run appears to have changed the wrong data, stop writers, preserve the original snapshot and evidence and consult the [recovery limits](docs/SAFETY.md#recovery-proof) before retrying.
