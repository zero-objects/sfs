# Kernel driver 2: the catalogs (format v14)

Authority: `crates/sfs-core/src/catalog/trie.rs`. In C: `kernel/sfs_trie.c`
(reading), `sfs_catcow.c` (changing), `sfs_ns.c` and `sfs_nscommit.c` (names).

Two catalogs share one structure:

| Catalog | Key | Value |
|---|---|---|
| key catalog (`key_root`) | the path, `/a/b` | uuid of the unit, 16 bytes |
| id catalog (`id_root`) | uuid | address of the head record, u64 |

## 1. Node

A node is a pair of blocks: the primary at its address, a backup 4096 bytes behind
it. Each is sealed on its own with AES-256-GCM under the metadata key:

```
0   "SFTr"
4   kind        0 internal, 1 leaf with one key, 2 leaf with several keys
5   ct_len u16  payload + 16
7   0
8   nonce12
20  ciphertext ‖ tag16
```

The associated data is `address u64 ‖ kind`, with the address of the block itself.
The backup is read when the primary does not open. The nonce is random: an address
is used again, so it cannot be the nonce.

## 2. Payload

**Internal node** (2066 bytes or more): the value of a key that ends here (present
flag, length, 16 bytes), 256 child addresses, one per next byte, and, if all keys
below share more bytes, `prefix_len u16 ‖ prefix` (at most 1988 bytes).
Neighbouring slots may hold the *same* leaf, which then has the entries of all of
them; they never hold the same internal node.

**Leaf, kind 1**: `key_len u16 ‖ val_len u8 ‖ key ‖ value`, the whole key.

**Leaf, kind 2**: `count u16 ‖ common_len u16 ‖ common`, then per entry
`rest_len u16 ‖ val_len u8 ‖ rest ‖ value`, keys ascending.

A key has at most 4037 bytes. This is the limit for a whole path.

## 3. Reading

- *Lookup*: compare the prefix, take the slot of the next byte, and compare the
  whole key in the leaf.
- *Listing a directory* (`sfs_trie_list`): all keys that begin with `<path>/`. What
  goes on behind another `/` is reported once as a directory, and nodes with
  nothing else are not read, so a listing costs what the directory holds.
- A node that is reached twice on one way down, or a payload no writer makes, is
  `EUCLEAN`.

## 4. Changing

A change writes new copies of the nodes on its way and leaves the old ones, which
become free with the header commit. A node that was itself written in the same
commit is replaced and its place used again at once.

## 5. Keys that are no paths

| Key | Unit |
|---|---|
| `.sfs/root` | attributes and times of the root directory |
| `.sfs/removed/<uuid hex>` | a removed unit; its record is the tombstone |
| `.sfs/merged/<uuid hex>` | a directory that is one with the directory at its path: two replicas made both, and a sync found them alike |

The driver shows none of them. A rename, a removal and new attributes of a
directory apply to its twins under `.sfs/merged/` as well.

A directory may exist without a unit, only because a path goes through it
(containers from before v14). It is shown with default attributes and gets a unit
with the first change of its attributes or entries.
