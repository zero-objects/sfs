# sfs On-Disk Format Versioning & Migration Policy

**Status:** reference · **Since:** 1.0.0-rc.1

This document is the authoritative inventory of sfs's on-disk formats, the rules
for evolving them, and the upgrade/migration story. It exists so that the first
foreign container — one written by a different sfs build than the one reading it
— never becomes an unreadable surprise.

## 1. Self-describing structures (magic + version byte)

Every persistent structure starts with an 8-byte magic (4-byte tag + version +
padding), so the format is identifiable from raw bytes and distinct structures
can never be confused (each magic is tested for distinctness).

| Structure | Magic (bytes) | Version carrier | Defined in |
|-----------|---------------|-----------------|------------|
| Container header | `sfs\0v1\0\0` | `format_version: u16` (see §2) | `sfs-core/src/container/header.rs` |
| Unit record | `sfsu\0r2\0`; before v14 `sfsu\0r1\0` | tag `r2` | `sfs-core/src/unit.rs`, `alt/record.rs` |
| WAL segment | `sfsw\0r2\0`; before v14 `sfsw\0r1\0` | tag `r2` (adds the cipher suite) | `sfs-core/src/wal.rs` |
| Commit record | `sfsc\0c1\0` to `sfsc\0c5\0` | tag `c1`; `c2` adds unit paths, `c3` scope and `pinned_by`, `c4` content states, `c5` a list relative to the first parent (1.0.0-rc.3) | `sfs-core/src/commit.rs` |
| Evicted block | `sfse\0b4\0`; before v14 `b2`, `b3` | tag `b4` | `sfs-core/src/version/store/evicted.rs`, `alt/tail.rs` |
| Catalog trie node | `SFTr` | node-internal | `sfs-core/src/catalog/trie.rs` |
| Key grant | `sfsu-grnt3`; v1 `sfsu-grant` | envelope-internal | `sfs-core/src/crypto/key_grant.rs` |

Commit records `c2` (1.0.0-rc.3) append the path of every pinned unit after
the entries. Commit records `c3` append to the `c2` layout a scope (flag byte, then the
path prefixes the commit covers) and, per entry, the commitish whose pin bitmap
protects the entry's version (`pinned_by`, all-zero for a unit without content).
A unit unchanged since an earlier commit is not pinned again; its entry names
that commit. Commit records `c4` (written by `Engine::commit` and
`Engine::commit_scope`) append to `c3`, per entry, 8 bytes that name the content
state of the unit (`StreamMeta::state_id`: SHA-256 over the fragment size, the
length of the last fragment and the fragment versions, truncated; all-zero for a
unit without content). Commit records `c5` (written by `Engine::commit_scope`)
have the `c4` layout with only the entries that are new or differ from those of
the first parent, followed by the depth (`u8`, one more than that of the parent,
0 for the other forms) and the paths the parent lists and the commit does not.
The parent covers the same scope. A full list (`c4`) is written again when the
records back to the last one take as much as it (4 KiB counted for each record),
and at a depth of 255. A replica that has a `c5` commit without its parent does
not take it into its history before the parent arrives. Readers since 1.0.0-rc.3
decode `c1` to `c5`; earlier readers reject `c2` to `c5` with a magic mismatch (their `inspect::commits`
skips such commits, `checkout_at_commit` fails).

Where commits are stored (1.0.0-rc.3): a commit unit has no path; its
uuid is the commitish, it is found through the id catalog, and HEAD is the
header field `commit_head`. Commits written before keep their unit at
`.sfs/commits/<hex>` and HEAD in the unit `.sfs/COMMIT_HEAD`; both are still
read. The first commit that sets `commit_head` drops the path
`.sfs/COMMIT_HEAD` (the unit's id-catalog entry stays). Readers before rc.3
(the v13 header with a 199-byte body) do not read containers written since.

Key ring (1.0.0-rc.3): the v13 header names a sealed key-ring blob
(`key_ring`, 16 bytes @ 215, address and length as `writer_set`).  The blob
holds the root keys of the key epochs before the current one that this
replica held, AES-256-GCM under `HKDF-SHA256(root_key, salt
"sfs-key-ring-salt-v1", info "sfs-key-ring-v1")` with AAD
`"sfs-key-ring-v1" || key_epoch`; plaintext `"SFKR" | 1 | refresh_pending:u8 |
n:u32 | n × (key_epoch:u64 | root_key[32])`.  `rotate_root_key` and
`adopt_rekey` write it in the header flip of the re-key.  All-zero = no
ring.  Readers before rc.3 (body 215) do not read containers written since.

Sync envelopes (1.0.0-rc.3) name the key epoch an item is sealed
under, so a replica opens items of earlier epochs with its key ring:
record projection `uuid[16] | "SFe1" | key_epoch:u64 LE | nonce[12] | ct`
(AAD `uuid || "rec-proj-v2" || key_epoch`), block frame
`(suite | 0x8000):u16 LE | key_epoch:u64 LE | ct`.  The forms without epoch
(`uuid | nonce | ct` with AAD `uuid || "rec-proj-v1"`; `suite:u16 | ct`) are
still read, as the reader's current epoch.  Peers before rc.3 do not read
the new forms.

Integrity: the container header carries a CRC32 for torn/random-corruption
detection and, for keyed containers, HMAC-SHA256 over the full body. The
header's `format_version` is **peeked before** those checks so an unsupported
version fails with a clear `UnsupportedVersion` error rather than a confusing
integrity mismatch.

## 2. Container-header `format_version` history

The header is the anchor and the only structure that has evolved its version so
far.

**Up to v12 the reader was EXACT; v13 is the first additive version.** The
Rust core (1.0.0-rc.3) accepts `format_version` 12, 13 and 14 and writes 14 on
the next header commit (a v12 or v13 container is lifted in place by its first
write, see "Version 14" below; its frontier and change set are then rebuilt). Any other
version fails closed with `UnsupportedVersion`. Sealed archives
(`sfs_core::archive`) are still written as v12, so rc.2 readers open them. The
kernel driver takes 14 only (`kernel/sfs_header.c`): it refuses a container of
v12 or v13 without changing it and names `sfs upgrade`.

| Version | Adds (field / semantics) | Wire | Release |
|---------|--------------------------|------|---------|
| 1 | Base header (magic, params, catalog roots, writer-set ref) | | before rc.1 |
| 2 | `wal_applied_seq`, `wal_region_offset` (async WAL) | | before rc.1 |
| 3 | Encrypted metadata at rest (record + trie-node GCM; meta subkey) | | before rc.1 |
| 4 | `pad_blocks` (per-container block-size padding, D-11) | | before rc.1 |
| 5 | `content_cipher` (content cipher decoupled from metadata cipher) | | before rc.1 |
| 6 | `sign_mode`, `writer_pubkey` (signing foundation) | | before rc.1 |
| 7 | `owner_pubkey`, `writer_set_epoch` (Writer-Set, multi-identity) | | before rc.1 |
| 8 | `key_epoch` (content-key rotation / incremental re-key) | body 159 + crc 4 = **163** | before rc.1 |
| 9 | **Semantics only** — meta streams always sealed; wire identical to v8 | **163** | before rc.1 |
| 10 | `header_mac` — HMAC-SHA256 over `body[0..159]` under `K_hdr = HKDF(root_key, salt="sfs-header-mac-salt-v1", info="sfs-header-mac-v1")` (Security-Fix #3); metadata forced to GCM (Fix #5); `BlockCtx` grows to 36 B with `key_epoch` (Fix #4) | body 159 + crc 4 + mac 32 = **195** | before rc.1 |
| 11 | `tail_low` (u64 LE @ body offset 159) — authenticated eviction-tail bound, enables the O(1) mount and the in-place write model (D-17/D-14); MAC now covers `body[0..167]` | body 167 + crc 4 + mac 32 = **203** | before rc.1 |
| 12 | `salt` (u8[16] @ body offset 167) — the Argon2id password-KDF salt (D8c), moved out of the `.salt` sidecar so a password container is self-contained like a partition; plaintext in the body (read before key derivation via `peek_salt`) but inside the MAC region, so a forged salt derives a wrong key and the MAC then fails; MAC now covers `body[0..183]`. **Crypto (D4c, wire layout unchanged):** GCM content is keyed with ONE container key `K_content_gcm = HKDF(root_key, "sfs-gcm-content-key-salt-v1", "sfs-gcm-content-key-v1")`; the per-fragment nonce derives FROM that key (`ikm = K_content_gcm`) — every v12 GCM ciphertext differs from v11 | body 183 + crc 4 + mac 32 = **219** | 1.0.0-rc.1, rc.2 |
| 13 | `frontier` (u64 LE @ body offset 183) — end of the forward region as of this header (max of catalog nodes, head records and other forward blocks), so open sets the forward frontier without walking the catalogs and all head records; `0` = not recorded (open walks, as for v12); a value beyond the file end also makes open walk. `changes_root` (u64 LE @ 191) — root of the change set: a trie in catalog node format of the units (`I`‖uuid) and path bindings (`P`‖uuid‖path) changed since the commit `commit_head` names; `0` = empty, `u64::MAX` = unknown (after a v12 upgrade, key rotation or scan recovery; the next `commit_scope` scans). `commit_head` (16 bytes @ 199) — commitish of the newest commit (HEAD); all-zero = none recorded here (no commit yet, or only commits that keep HEAD in the unit `.sfs/COMMIT_HEAD`). `key_ring` (16 bytes @ 215) — address and length of the sealed key-ring blob; all-zero = none. MAC covers `body[0..231]`. **Additive:** v12 slots are still read (frontier `0`, change set unknown, `commit_head` and `key_ring` all-zero) | body 231 + crc 4 + mac 32 = **267** | (not released) |
| 14 | **Format consolidation (1.0.0-rc.3).** Header wire unchanged from the 231-byte v13 body (the version number marks the other changes). Record `sfsu\0r2\0` with a signed part in two forms (v14: fixed layout, domain `sfsu-v14-sig`, per fragment version and MAC, binding, NoSQL head, `write_epoch`; old: the old payload carried unchanged) and per fragment suite and tag; fragment MAC in every container (key: integrity key of the key ring); GCM blocks written with suite 4 (`CIPHER_AES256_GCM_NT`: random 12-byte nonce, `nonce \|\| tag` in the record, the block context as AAD), suite 1 reads as tag in the block, suite 3 (`CIPHER_AES256_GCM_RT`, derived nonce, tag in the record) is read only; WAL record `r2` names its suite; record projection `SFp3` (AAD `uuid \|\| "rec-proj-v3"`); Writer-Set tag `sfsu-wse2` (`removed_at` always present, names its container); a record's signature covers the container id; key ring version 3 (integrity key required); grant v3 only (signed by the owner); tail block `b4` (with suite). Containers of v12/v13 are lifted by `Engine::upgrade` (below) | body 231 + crc 4 + mac 32 = **267** | 1.0.0-rc.3 |

`FORMAT_VERSION` (the version a fresh container is written at) is **14** —
`header.rs` `pub const FORMAT_VERSION: u16 = 14;`.  `FORMAT_VERSION_V12 = 12`
and `FORMAT_VERSION_V13 = 13` live in `sfs_core::alt::header`; v12 is still
written for sealed archives (`sfs_core::archive`, which keeps its own format
so rc.1 and rc.2 readers open them).  The kernel driver has the same number in
`kernel/sfs_format.h` (`SFS_FORMAT_VERSION`).

A keyless variant of the wire exists for bootstrap/test paths (v14: body 231 +
crc 4 = 235; v12: body 183 + crc 4 = 187; no MAC).

The v12 bump is the coordinated single format break that also carries D4c
(one GCM content key per container) and D3 (xattr codec v3). The executable
authorities are `crates/sfs-core/src/container/header.rs`,
`crates/sfs-core/src/crypto/aead.rs`, `crates/sfs-mount/src/attr.rs` and
`kernel/sfs_format.h`; the original design note is retained only in git history.

### Version 14: what changed, the lift, the old forms

**What changed.**  v14 consolidates the forms v13 added in between.  The
exact layouts, with the length of every field and whether it is signed, are
the tables in the module docs of `sfs-core/src/unit.rs` (record),
`version/writerset.rs` (Writer-Set), `container/header.rs` (header slot),
`crypto/key_ring.rs` (key ring, version 3), `crypto/key_grant.rs` (grant
v3) and `version/store/evicted.rs` at `EVICT_MAGIC` (tail block `b4`).

| Structure | Before v14 | v14 |
|---|---|---|
| Unit record | magic `sfsu\0r1\0`; optional tails and interim fields | magic `sfsu\0r2\0`; every field present; signed part v14 (domain `sfsu-v14-sig`, versions and MACs of all fragments, binding, NoSQL head, `write_epoch`) or old signed part carried unchanged |
| Fragment | location, version; suite per record | location, version, MAC, suite and tag per fragment; suite 4 keeps nonce and GCM tag in the record (28 bytes), suite 3 the tag (16) |
| Record projection | `rec-proj-v1`, `rec-proj-v2` (with `SFe1`) | `SFp3`, AAD `rec-proj-v3`, always with key epoch; no second copy of signed fields |
| Writer-Set | tag `sfsu-wset`, `removed_at` optional, names no container | tag `sfsu-wse2`, `removed_at` one per removed key; the container id (16 bytes) and `before_v14` (1 byte) after `owner_pubkey` |
| Record signature | over the signed part | over the signed part and the container id after it |
| Key ring | versions 1 and 2 | version 3, integrity key required |
| Key grant | v1 (110 bytes, magic `sfsu-grant`, no integrity key, no signature) | v3 only (222 bytes, magic `sfsu-grnt3`): container id and key epoch, sealed root key and integrity key, then the owner's Ed25519 signature over `b"sfsu-grant-sig-v1" ‖ grantee_x25519_pub ‖ blob[0..158]`; v1 is refused on v14 with the remedy "the owner has to issue a new grant (v3)" |
| Tail block | `b2`, `b3` | `b4` with suite |
| Catalog node | an internal node per key byte | an internal node has a prefix (`u16` length, then the bytes, at payload offset 2066): the key bytes between the slot it hangs on and itself. Without one it is the node of before, 2066 bytes. Old nodes are read as they are; `put` and `remove` join the chains they rewrite |
| Catalog leaf | kind 1: one key and its value, in one slot | also kind 2: several keys in ascending order, `u16` count (≥ 2), `u16` length of the bytes all keys begin with, those bytes, then per key `u16` rest length, `u8` value length, rest, value; at most 4056 bytes. A run of equal pointers in an internal node is one leaf with the keys of all these slots; an internal node still hangs on one slot. A leaf of one key keeps kind 1. `Engine::gc` writes catalogs that hold little per node anew |

**Local fields and units.**  Not signed, not in the record projection, not
synced:

- `entries_changed` of a unit record (seconds and nanoseconds): of a
  directory, when an entry was last added, renamed or removed on this
  replica; of a removed unit, when it was removed (`Engine::gc` counts from
  there).
- `written` of a unit record (`commit` u64, `number` u32): the `commit_seq` of
  the header commit the record was written for, and its number within that
  commit. A head names its predecessor and its strains, so it is always
  written last; recovery without an id catalog goes by it. A writer numbers
  every record it writes, also one it only copies.
- The unit `.sfs/root` stands for the directory `/`, which has no unit: its
  metadata and `entries_changed`.  A mount creates it.
- Keys of the key catalog that are no paths: `.sfs/removed/<uuid>` leads to a
  removed unit, so that the sync finds it, and `.sfs/merged/<uuid>` to a
  directory that is one with another here.  Two replicas made a directory of
  the same name with the same metadata; one of them has the path, and the
  names of the entries say which of the two they belong to.  A program that
  renames or removes the directory at the path, or writes its metadata, does
  the same to every directory under `.sfs/merged/` whose name gives that path.

**Free-extent list.**  A session that committed something and ends normally
writes what is free below the frontier into the unused space above it,
at `header.frontier`: magic `sfsl\0f1\0`, length of the ciphertext (`u32` LE),
nonce (12), then AES-256-GCM (metadata key, AAD = magic and header body) over
`(address u64 LE, length u64 LE)` per extent.  An extent that does not begin
or end at a multiple of 4096 covers parts of packed blocks which nothing names
any more; such a block is free once all of it is covered.  No header field names
the list.  An
open takes it only if it opens for the current header, so any later commit,
also one of a program that does not know the list, makes it void.  Without it
the gaps are unknown until `Engine::gc` finds them again.

**Lift.**  A container of v12 or v13 is read as it is; reading does not change
it.  `Engine::upgrade` (and every changing operation, first) lifts it to v14 in
one header commit: key ring in version 3 with the integrity key (derived from
the root key of key epoch 0), `commit_head` from the unit `.sfs/COMMIT_HEAD`
(read only while the header field is empty; the path is dropped in every
lift), `frontier` recorded, content suite 1 → 4, `format_version = 14`.
Records, history, the Writer-Set blob and tail blocks are not rewritten; they
are read in their old form until a write replaces them.  A crash during the
lift leaves the container entirely v12/v13 or entirely v14.  A container that
holds no root key of key epoch 0 (re-keyed before the key ring) is not lifted;
the error says: "the container was re-keyed before the key ring existed; copy
its content to a new container (`sfs salvage`)".  Downgrade is not possible.

**Container id.**  16 bytes: the start of `HMAC-SHA256(integrity_key,
"sfs-container-id-v1")`.  Every replica has the same, before and after a
re-key.  An owner signs for all its containers with one key; what it signs
since v14 names the container, and so does what a writer signs:

- **Writer-Set:** `tag 9 | epoch u64 | key_epoch u64 | owner_pubkey 32 |
  container 16 | before_v14 u8 | n u32 | writers n × 32 | r u32 |
  removed r × 32 | removed_at r × u64 | signature 64`.  A replica takes no set
  of another container.  A set with the old tag names none: it counts where it
  is stored and is not taken from a peer.  The owner's next sync signs one that
  does (`Engine::bind_writer_set`), with the same members, one epoch up.
- **`before_v14`:** 1 in a container that was lifted from v12 or v13, 0 in one
  made in v14.  Only with 1 is a record with the old signed part taken in from
  a peer: such a record names no container, and its signature does not cover
  the content.  A successor of a set with 1 has 1.
- **Record:** the id follows the signed part in the message that is signed
  (`unit::signed_message`); it is neither stored nor sent.
- **Grant v3:** below.

**Grant v3.**  Layout (fixed, 222 bytes):

| Offset | Length | Field |
|---|---|---|
| 0 | 10 | magic `sfsu-grnt3` |
| 10 | 16 | container id |
| 26 | 8 | `key_epoch` of the root key, LE |
| 34 | 32 | ephemeral X25519 public key `e_pub` |
| 66 | 12 | AES-256-GCM nonce |
| 78 | 80 | ciphertext ‖ tag, AAD = `blob[0..34]` (`root_key` 32 ‖ `integrity_key` 32) |
| 158 | 64 | Ed25519 signature of the owner |

The signed bytes are `b"sfsu-grant-sig-v1" ‖ grantee_x25519_pub (32) ‖
blob[0..158]`: the grantee's key is signed, so a grant cannot be re-addressed.
The signature is checked with the owner key of the grantee's container, the
`owner_pubkey` of the Writer-Set it holds (mode WriterSet) or the container's
signing key `writer_pubkey` (mode Signed), before ECDH and GCM.  A container
in mode Unsigned has no owner key: it neither issues nor accepts a grant
("key grants need an owner key (Signed or WriterSet mode)").  Only the owner
issues a grant (`Engine::grant_read`, `Engine::revoke`); a removed member that
still knows the old root key and the integrity key cannot sign one for a
remaining member.  The grantee also checks that the integrity key in the
grant is that of the container it names, and its own.  The relay's reading
client has no key; it checks the signature, the container and the key epoch
against the Writer-Set and the grant it holds (`sfs_sync::check_grant`) and
answers 409 to a grant of another container or of an earlier key epoch, as
does a live peer.  The grant
v2 of the unpublished interim form (142 bytes, no signature) is not
read.  A grant v1 is read only for a container that is not lifted, in every
sign mode.

**Old forms.**  Every form before v14 is read through `sfs_core::alt` and
nowhere else (`alt::record`, `projection`, `tail`, `header`, `writerset`,
`key`); the overview table is in `sfs-core/src/alt/mod.rs`.  The v14 code
paths know only the v14 forms.

## 3. Evolution rules (as actually practised)

1. **Clean cut, while there was no install base.** Every format change from v9
   to v12 was **breaking** and shipped **without** a compatibility layer: v9 → v10
   (Security-Fix block), v10 → v11 (in-place write model), and v11 → v12
   (salt-in-header + D4c/D3 coordinated bump). Rationale, stated
   explicitly at the time: the only containers in existence are test fixtures,
   so carrying a decode ladder would cost more than it protects. All cuts
   required the Rust core and the kernel driver to move in lockstep, plus a
   regeneration of every golden fixture.
2. **The reader never guesses.** Any `format_version` it does not know — older
   than 12 *or* newer than 14 — is rejected with `UnsupportedVersion`. The version is peeked
   **before** the CRC/MAC check so the error is honest instead of a confusing
   integrity failure.
3. **Additive change** (append a gated field, keep reading old images) is the
   preferred shape. v13 was the first one: `from_wire` decodes the body size of
   the slot's version, and missing fields get their "not recorded" value.
4. **A changed form keeps its reader.** v14 changes several forms; those before
   it are read through `sfs_core::alt`, and the lift (see §2) moves a v12 or v13
   container to v14 in one header commit. The fixtures of rc.2 and of v13 in
   `sfs-core/tests/fixtures` hold this: a change that drops a reader makes
   their tests fail. How long the old readers stay is not decided. Downgrade
   is not possible: an rc.2 binary refuses the container after the lift.

## 4. Recovery as the migration backstop (D-22)

Self-describing records and evicted blocks let `sfs-core::fsck`/scan-recovery
reconstruct reachable current structures when enough source records survive.
This is a damage-recovery backstop, not a substitute for migration fixtures or
a promise to recover complete history after arbitrary corruption.

## 5. Operator visibility

- `sfs-info <container>` prints the on-disk format version (`Format : v<N>`, and
  `container.format_version` in `--json`) so an operator can see exactly what
  version a container is at before upgrading a deployment.
- `fsck.sfs` checks the structure (magics, CRCs, catalogs) and every current
  content, one fragment at a time: by the tag of its suite and by the MAC the
  v14 record names, so also under XTS and without encryption. `fsck.sfs -y`
  repairs, and rebuilds lost catalogs from the self-describing records.

## 6. Practical guidance

- **Upgrading from 1.0.0-rc.2 (v12):** the new programs read the container as it
  is. The first change, or `sfs upgrade`, lifts it to v14; rc.2 programs refuse
  it from then on. Upgrade every program that opens the container first. A
  container older than v12 is rejected (`UnsupportedVersion`).
- **Downgrading:** not supported (the older binary rejects the newer version).
- **Before any format bump:** back up the container file (see
  `docs/ops/self-hosting.md`), regenerate goldens, and move core + kernel in
  lockstep.
