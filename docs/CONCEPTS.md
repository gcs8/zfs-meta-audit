# Why a metadata touch can help

[Start here](../README.md) · [Read an audit](AUDIT.md) · [Plan changes](FIX.md)

## What changed when you added SSDs?

A **special vdev** is permanent pool storage, not a read cache. ZFS normally allocates metadata there. A configured `special_small_blocks` threshold can also send small data blocks there. Losing the special class can lose the pool. Use redundancy and watch its free space.

Adding the vdev changes where ZFS can allocate the **next** block. It does not scan or move old blocks. A scrub verifies data; it does not rebalance healthy blocks. With copy-on-write, changing metadata makes ZFS allocate a new version. The allocator still chooses the location. When special space is scarce, allocations can fall back to normal storage.

A block pointer can contain more than one data virtual address (DVA). ZFS can store extra metadata copies independently of the dataset `copies` setting. This audit uses `DVA[0]` for the decision. It records additional addresses separately. A copy on a second vdev is not a second object.

## Start with the directory listing

Looking up `album/image.raw` can involve several kinds of block:

| Block | What it answers | What can dirty it |
| --- | --- | --- |
| Directory ZAP (directory index) | Which object does `image.raw` name? | Add and remove a temporary entry in `album`. |
| Meta-dnode block (object metadata table) | Where are the object's attributes and pointers? | Set one eligible object's timestamps to their current values. This updates inode change time (`ctime`) and can force a copy-on-write of the shared leaf. |
| Spill | Where are the attributes that didn't fit? | Write an existing user attribute back unchanged, or sometimes the ACL on TrueNAS CORE. |
| Indirect block | Where is each data block of a large file? | Rewrite the file's data blocks and rebuild the pointer tree. |

### Dnodes

A dnode describes a ZFS object. The meta-dnode stores these records in 16 KiB leaves. Object numbers count 512-byte slots, so up to 32 small records share one leaf. Larger dnodes take multiple slots. For example, objects 32 and 33 start in the same block. Their `dnode_offset` is 16384. Updating one can move the block for both.

That is why 100 `TOUCH` objects need not mean 100 operations. The audit prefers a directory or spill operation it already needs. Otherwise it selects one eligible representative per remaining RAIDZ leaf. `DNODE_TOUCH` does not itself rewrite a directory index or a spill.

### Directory ZAPs

A ZAP maps names to object numbers. A small directory can keep the map in one block. Adding and removing a single exclusive random name normally dirties that block. The tools use `micro` for at most one populated leaf and `fat` for more. This is a work estimate, not a decoding of the ZAP header.

In a fat ZAP the name hash chooses a leaf. One random name can miss nearly all the old blocks. The fixer can try many names, sync, then read the live pointer tree. Sampling can split a leaf and leave a larger index. It may never hit every required block. [Fat directory checks](FIX.md#fat-directories) explain the stop conditions.

### Spills

System attributes (SA), including some extended attributes and ACLs, may not fit in a dnode's bonus area (space reserved inside the record). A spill pointer leads to the overflow. The pointer's presence says nothing about which vdev holds it. A timestamp update can move the dnode without moving the spill. In a Linux lab, setting the same user attribute moved spill blocks that two timestamp passes had left on RAIDZ.

CORE can hide the pointer. `unknown` after a reset does not mean the reset failed. The [inference rules](AUDIT.md#hidden-spills) explain why repeating a reset may buy nothing.

### Indirect blocks

A file's level-zero (L0) blocks contain its data. Levels above zero contain pointers. An HDD L0 block is not a reason to copy a file. A RAIDZ indirect block is a `REWRITE` candidate, even if the file also has a spill. Rewriting the entire file for one pointer can be expensive. Use `rewrite_bytes` to decide whether to stop.

## Where does the old space go?

A snapshot still references the original blocks. A hold, a clone or ordinary retention can keep them allocated long after the run. The new live blocks take space now. An incremental send can have to transmit the rewritten contents even when every byte compares equal. Compression, holes and stream features change the traffic. Budget for the logical size and check the actual send backlog before the next batch.

A fresh audit answers **where are the live tree's blocks now?** A hash comparison answers **did the bytes survive?** Neither answers both questions.
