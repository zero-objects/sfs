# Kernel driver 1: header and layout of a container (format v14)

What the driver relies on, in the order it is read. The authority for every byte
is the Rust engine (`crates/sfs-core/src/container/header.rs`); its counterpart in
C is `kernel/sfs_format.h` with `sfs_header.c`, `sfs_keyring.c`, `sfs_space.c`,
`sfs_tail.c` and `sfs_wal.c`. The containers of `sfs-mkgolden` hold both sides to
the same bytes (`make -C kernel/tools verify`). The versions before v14 are listed
in [`../references/format-versioning.md`](../references/format-versioning.md).

All integers are little-endian. Every address is a byte offset in the container
and a multiple of 4096 (`SFS_BASE_BLOCK`), except that of a packed fragment
([part 3](03-record-meta.md)).

## 1. Regions

```
0       header slot 0
4096    header slot 1
8192    forward region: catalog nodes, records, content, key ring, Writer-Set
        … up to the frontier (header field `frontier`)
        free
        … from tail_low
        eviction tail: copies of replaced blocks, grows downwards
        WAL region (8 MiB, only if header field `wal_region_offset` is not 0)
end of the device
```

A device does not grow. When frontier and tail meet and no gap is left, a commit
fails with `ENOSPC`.

## 2. Header slot

`body[231] ‖ crc32(body) ‖ HMAC-SHA256(K_hdr, body)`, 267 bytes. The offsets are in
`sfs_format.h` (`SFS_H_*`). Fields with a meaning for the driver:

| Field | Offset | Meaning |
|---|---|---|
| `format_version` | 8 | 14; anything else is refused |
| `cipher` | 10 | suite of the metadata, AES-256-GCM (1) in every v14 container |
| `eviction_code` | 13 | how long history stays: 0 time machine, 1 keep all, 2 one day |
| `key_root`, `id_root` | 18, 26 | roots of the two catalogs ([part 2](02-catalog-trie.md)) |
| Writer-Set | 34 | present flag, address and length of the blob |
| `commit_seq` | 51 | the higher one is the active slot |
| `wal_applied_seq`, `wal_region_offset` | 59, 67 | section 6 |
| `content_cipher` | 76 | suite of the content ([part 4](04-crypto.md)) |
| `sign_mode`, keys, epochs | 78 | unsigned, signed, Writer-Set |
| `key_epoch` | 151 | part of every block context |
| `tail_low` | 159 | lowest block of the tail |
| `salt` | 167 | for passwords; carried on, not used by the driver |
| `frontier` | 183 | end of the forward region |
| `changes_root` | 191 | change set of the sync. The driver keeps none and writes `CHANGES_UNKNOWN`; the engine then looks through the catalogs |
| `commit_head` | 199 | current commit; carried on |
| `key_ring` | 215 | address and length of the sealed key ring |

### Which slot counts

1. Both slots are checked for magic, version and CRC. A slot torn by a crash fails
   here.
2. Of the valid ones the slot with the higher `commit_seq` is active.
3. Only the MAC of that slot is checked. If it is wrong, the mount fails with
   `EBADMSG`: falling back to the other slot would be a silent rollback.

A v12 or v13 slot takes part in steps 1 and 2. If it is the active one, the mount
fails with `EPROTONOSUPPORT`, the kernel log names `sfs upgrade`, and nothing is
written. The same goes for an archive of `sfs pack` (`EOPNOTSUPP`), which has an
index in the place of the catalogs.

## 3. Key ring

`nonce12 ‖ ciphertext ‖ tag16` under a key derived from the root key, bound to
`key_epoch`. The driver takes the integrity key from it, the key of all fragment
MACs, and derives the container id from that key. Without a readable key ring there
is no mount.

## 4. Commit

A commit writes everything new to places the active header does not reach, with one
exception (section 5), then

1. a flush,
2. the header into the *other* slot, with `commit_seq + 1`,
3. a flush.

Until step 2 is on the disk the old state counts, afterwards the new one. Blocks
that became free are used again only after step 3.

## 5. Eviction tail

A block that is replaced is first copied to the tail (`sfse\0b4\0`, `sfs_tail.h`):
unit, fragment, version, time, the commits that pin it, suite and tag, and the
stored bytes with a CRC. If the new content has the same size, it is written in
place, and the copy is the undo image (`inplace_addr`, `target_commit_seq`). All
copies are flushed before the first block is overwritten.

At a mount (`sfs_tail_recover`) an undo image whose commit never happened is
written back, if the committed head record of the unit has that version of the
fragment at that address. The search goes through blocks no commit names, and without
encryption these can hold a file that holds a container, with undo images of its own.
A mount that must not write refuses a container it has to put something back in with
`EROFS` and says so.

Dropping a copy overwrites its first block with `sfse\0f0\0`, after the header
commit that lets go of it.

## 6. WAL

A record (`sfs_wal.h`) says which bytes of which unit were written, sealed with the
suite the content has. The engine writes them for `write_async`, the driver for an
`fsync` ([part 5](05-vfs-blueprint.md)). The first record of a session begins at the
start of the region, with a number far above the last one; the records end where one
does not open or its number is not higher than the one before.

At a mount the driver reads the records behind `wal_applied_seq` and folds them into
the units with its first commit, one fragment at a time. On a read-only mount it
applies them to what it shows, and they stay where they are.

The driver makes the region at the first `fsync` that can use it: old versions in the
last 8 MiB of the device move down, and `wal_region_offset` is set when no header names
their old places. The engine gives the region back when it ends its log, and so does
`sfs gc`.

## 7. Free space

The free lists live in memory, and with them the parts of packed blocks that nothing
names any more: a block whose parts are all on that list is free. The parts themselves
are not given out again. A clean unmount writes all of it behind the frontier
(`sfsl\0f2\0`), sealed and bound to the bytes of the header they belong to, so any
later commit makes them void. The list is pairs of `u64`:

1. the end of the tail and the number of its parts that are in use, or two zeros when
   there was no room to describe the tail; bit 63 of the number is set when no free
   extent is missing in 3.,
2. address and length of each of these parts, ascending,
3. address and length of each free extent of the forward region.

A mount that finds a valid list with the tail in it reads no old version: there is
nothing to put back after a clean unmount. The first transaction erases the list and
flushes before it writes anything else (`sfs_space_void`). The header stays the same
until the commit, and after a crash the list would call the undo images free space.

Without a valid list the driver reads the tail (section 5) and begins with the space
between frontier and tail. When that does not suffice, or what a list without bit 63
names, it looks through the container (`sfs_space_rebuild`) before it drops an old
version.
