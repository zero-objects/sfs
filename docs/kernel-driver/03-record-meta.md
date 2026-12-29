# Kernel driver 3: records and metadata (format v14)

Authority: `crates/sfs-core/src/unit.rs`, `version/store/`,
`version/store/binding.rs` and `attr.rs`. In C: `kernel/sfs_record.c`,
`sfs_binding.c`, `sfs_meta.c`, `sfs_attr.c`, `sfs_cow.c`.

## 1. Record

A unit is a file, a directory or a symbolic link; the record at the address in the
id catalog describes its current state. On the disk:
`reclen u32 ‖ nonce12 ‖ ciphertext ‖ tag16`, sealed under the metadata key with the
associated data `address u64 ‖ 0x01`. The layout of the plaintext (`sfsu\0r2\0`) is
in `sfs_format.h`. It holds

- the **content** stream and the **meta** stream, each with its fragment size, the
  length of the last fragment, a version vector, the fragments, and pins: which
  fragments a commit needs;
- the **binding**: the names of the unit;
- the key epoch it was written in, and the signature in a signed container;
- the address of the record before it, those of concurrent versions (strains), and
  the records it supersedes;
- for a directory, when its entries last changed;
- `written`: the header commit that published it and its number in that commit.
  The numbers go on after a commit that failed.

A record written before v14 (`sfsu\0r1\0`) stays as it is after `sfs upgrade`. The
driver reads it, checks its signature over the old signed part, and writes v14 with
the first change.

A record is at most 64 MiB long.

## 2. Fragments

Content is cut into fragments of 4 KiB, 16 KiB, 256 KiB or 4 MiB. The size follows
from the length of the file (`sfs_derive_fragsize_exp`); when a file outgrows its
size, it is cut anew. The length of a file is
`(n - 1) · fragment size + length of the last fragment`.

| Entry | Meaning |
|---|---|
| version 0, no block | a hole, reads as zeros |
| version, block | content |
| version, no block | the content is not here: a sync has not delivered it, or the unit was removed and its content released. Reading fails with `EIO`, never with zeros |

A fragment whose stored form is shorter than 4096 bytes, of content or of metadata,
may share its block with others (packed). It starts at any address inside the block,
does not reach into the next one, and is never overwritten in place. The block is free
when nothing names a byte of it any more
([part 1](01-header-layout.md), section 7).

Every entry has a MAC over the plaintext ([part 4](04-crypto.md), section 7) and the
suite it was sealed with, so a container may hold fragments of several suites.

The largest file a write can make is 1 TiB (`SFS_MAX_UNIT_SIZE`), beyond that
`EFBIG`. A longer one from an older container can be read.

## 3. Names

A name is an entry in a directory: `(uuid of the directory, last part of the path)`.
The binding of a unit is the set of its names with a version vector; it is what is
signed and synced, while the key catalog is derived from it. So the rename of a
directory changes the record of the directory and the keys below it, but no record
below it.

- A unit has at most 4096 names (`s_max_links`).
- An empty set is a tombstone: the unit is removed. Its record stays, and so does
  its content, for as long as the eviction strategy says (time machine: 30 days,
  one day: one day, keep all: for good). Without room both mounts release the
  content earlier, the longest removed first ([part 5](05-vfs-blueprint.md), section 6).
- A directory nobody created has a uuid that follows from its path, so all replicas
  agree on it.

## 4. Metadata stream

One fragment, sealed under the metadata key and bound to unit, address and version.
Usually it is far below 4096 bytes long and packed.
Its plaintext is the attribute codec `sfsa` (`attr.rs`): kind, mode, owner, group,
link count, three times with nanoseconds, and the extended attributes (at most
64 KiB of names and values). ACLs are extended attributes. The target of a symbolic
link is in the content stream.

The stored link count is not used; the names of the binding are counted. The type
bits of the stored mode are not used either: with a content stream a unit is a file
or a symbolic link, without one a directory. No container can make a device node.
