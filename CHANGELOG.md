# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project aims at
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) once `1.0.0` ships.

Published crates carry the `zero-sfs-*` prefix for unambiguous registry naming;
binary and library names remain `sfs-*` / `sfs_*` where documented.

## [1.0.0-rc.3] — 2026-12-30

Third Release Candidate: container format v14, a server that relays instead of
storing, sync of names, directories and commits, a kernel driver for the new
format, and fixes for errors of rc.1 and rc.2 that lost data, exposed it or let a
reader write. Every container should move to this version.

### Upgrading from rc.1 and rc.2
- **Containers.** Format v12 is read as it is. The first change, or `sfs upgrade
  <container>`, lifts a container to v14 in one header commit; reading does not.
  After that rc.1 and rc.2 no longer open it. A container that was re-keyed under
  rc.1 or rc.2 and whose first root key is gone is not lifted: it stays readable,
  and the error names the way out (copy the content into a new container, for
  example with `sfs salvage`). Sealed archives stay format v12.
- **GCM containers.** Blocks written before v14 keep their derived nonces (see
  Security). `Engine::recipher(CIPHER_AES256_GCM)` or a re-key seals them anew.
- **Space.** `sfs gc <container>` writes the catalogs of older containers anew and
  shortens the file.
- **Replicas** of one container have to be upgraded together: earlier versions do
  not read the new sync forms.
- **WriterSet containers.** The owner syncs first; that signs a Writer-Set which
  names the container. Until then the replicas take no change of the set.
- **Server.** A server container of rc.1 or rc.2 opens and keeps its accounts. The
  sync data in it is not read; the clients send theirs again. Setting
  `SFS_ENFORCE_WRITER_SIGNATURES` ends the start with an error.
- **Kernel driver.** It takes format v14 only; lift a container before the mount.
- **Rust API.** Many signatures changed, see "Changed (breaking) — Rust API".

### Security
- **AES-256-GCM no longer repeats a nonce** (present since rc.1). The nonce was
  derived from unit, fragment and version. After a failed operation, a crash or the
  restore of an older copy the next write gave the same version to other content.
  Whoever held both ciphertexts (two images of the container, or freed space in one)
  got the XOR of the two contents, and for asynchronous writes the same from the
  WAL. New blocks carry a random nonce (suite 4). With XTS the tweak repeats, as
  under dm-crypt (`docs/SECURITY-MODEL.md`, section 4).
- **What an owner signs counts in one container** (present since rc.1). Writer-Set,
  record and key grant did not say which container they were for. A reader of one
  container that was a writer in another could post the other's Writer-Set and became
  a writer. All three now carry the container id.
- **Truncate to zero keeps the version vector** (present since rc.1). It was reset,
  so the next write used the nonce and tweak of an earlier one again.
- **Every fragment carries a MAC in its record**, in every mode, checked on import, on
  reads of the history and by `fsck`. A changed block is found under XTS and without
  encryption as well.
- **Key grants are signed by the owner** and name their key epoch. A removed member
  cannot hand a remaining one a root key of its own, and an older grant that is played
  back is refused.
- **A recovery does not make a signed container an unsigned one** (present since
  rc.1). With both header slots lost, `scan_recover` and `fsck.sfs -y` wrote a header
  without signatures. They refuse now and name `sfs salvage`.
- **Server:** a credential update ends every other session of the account; a revoked
  token no longer comes back after a restart; request bodies, answers, logins in
  progress and handlers are limited.
- **A list in a request reserves no memory for items it does not have** (present since
  rc.1). Six parsers of `sfs-saas` took the count from the body: four bytes asked for
  gigabytes. Found by libFuzzer; its targets for every decoder are in `fuzz/`.
- **Dependencies:** `ed25519-dalek` and `x25519-dalek` 3 (RUSTSEC-2026-0620),
  `rustix` 1.1.7 (RUSTSEC-2026-0486), `serde_json` 1.0.157 (RUSTSEC-2026-0649, -0650,
  -0659), `url` 2.5.9 (RUSTSEC-2026-0592). Keys and signatures keep their format.

### Changed (breaking) — container format v14
- **Header:** 231 bytes (267 with CRC and MAC). It holds the end of the forward region
  (`frontier`), the root of the change set since the last commit (`changes_root`), the
  newest commit (`commit_head`) and the key ring (`key_ring`). Opening a container no
  longer walks its catalogs.
- **Unit record** (`sfsu\0r2\0`): per fragment version, MAC, place, suite and tag; the
  names of the unit; for a directory, when its entries changed; when the record was
  written. The signature covers a fixed layout (`sfsu-v14-sig`) with the container id
  and the key epoch of the write. Records from before v14 are carried unchanged until
  the unit is written.
- **Suite 4** (`CIPHER_AES256_GCM_NT`): GCM with a random nonce; nonce and tag lie in
  the record, so that a full fragment fills its block exactly.
- **Catalogs:** an internal node covers a run of key bytes, a leaf holds many entries.
  5000 files take fewer than 200 nodes instead of more than 10 000.
- **Commits** are units without a path (`sfsc\0c4\0`). They record path, versions and
  content state of every unit, and which commit pins it. A commit over the same paths as
  the one before it holds only what differs from that (`sfsc\0c5\0`), and the whole list
  again from time to time: a history grows with the changes instead of with files ×
  commits.
- **Key ring** (version 3): replaced root keys and the integrity key, sealed under the
  current root key. **Writer-Set** (`sfsu-wse2`): container id, and the key epoch of
  every removal. **Key grant v3** (`sfsu-grnt3`). **Eviction tail** (`sfse\0b4\0`) with
  suite and tag. **WAL records** (`sfsw\0r2\0`) name their suite.
- The readers of the earlier forms are in `sfs_core::alt`.

### Changed (breaking) — names and directories
- **A record carries its names** as pairs of parent directory and name; the key catalog
  is an index derived from them. A rename or a removal syncs without a change of the
  content. A removed unit stays as a tombstone under `.sfs/removed/<uuid>`.
- **Every directory of a path is a unit.** `create_unit("/a/b/c")` creates `/a` and
  `/a/b`. `Engine::list` lists directories too, `Engine::list_files` the files alone.
- **A name is a file or a directory.** Creating something below a file is an error.
- **`sfsd --relay`** keeps a container that several programs share in step with its other
  replicas. What a client writes goes out shortly after, what another replica sends is
  there without a request, and clients do not wait for the network. Before, `sfsd` synced
  with a container on the same host only, and only on request.
- **Name conflicts** a sync cannot decide go to a conflict list on the replica:
  `Engine::name_conflicts`, `Engine::resolve_name_conflict`, `sfs-conflicts`.

### Changed (breaking) — server and sync
- **The server keeps no sync data per account.** `sfs-saas` holds accounts and relays
  encrypted changes between the replicas of a container over a channel, which every
  replica derives from its root key. The former data routes answer 404. Protocol:
  `docs/references/relay-protocol.md`.
- **Reading client** (optional, `SFS_READER_PATH`): a copy on the server, without a key,
  from which a replica catches up that was away longer than the relay keeps changes.
  An account switches it on and off (`sfs-sync reader on|off`).
- **Replicas bring each other up to date** while the reading client is off: one in
  `sfs-sync run --follow` or `sfsd --relay` answers the others of its container. The
  relay introduces them over QUIC (UDP, the port of HTTP/3, `in-server-tls` only) and
  passes their stream on where they do not meet directly; between them runs TLS 1.3
  under a key derived from the root key. A single `sfs-sync run` stays some seconds
  longer when one of them lacks what it has. `ChannelKeys` has the new field
  `replica_seed`.
- **The `sfs-sync` command** is now `sfs-sync init`, `run [--follow] [--alias N]`,
  `reader on|off` and `status`. The options `--once`, `--interval` and `--status` are
  gone. The first `run` of a container needs `--alias`; a container on a device needs
  `--state-dir`.
- **An item the other side refuses, or that does not open, ends no sync round.** It is
  left out and reported in `SyncReport::skipped` with its cause.
- The server no longer checks writer signatures (`SFS_ENFORCE_WRITER_SIGNATURES`): what
  leaves a client is encrypted, and the clients check them.

### Changed (breaking) — kernel driver
- **`sfs.ko` reads and writes format v14, and nothing else.** A container in v12 is
  refused unchanged; the kernel log and `mount.sfs` name `sfs upgrade`.
- **One header commits everything that waits.** After a crash the container is as it was
  at one moment. Names and attributes are committed after five seconds; `fsync`,
  `syncfs` and `sync` wait for a commit.
- **`fsync` of a little data in a file goes to the write-ahead log of the container**, and
  to the file with the next commit. In a file of 256 MiB, 4 KiB with an `fsync` each, at
  random places: 1480 per second with AES-GCM and 1213 with XTS, 41 and 12 with whole
  fragments. The log takes 8 MiB of a device of at least 128 MiB. A log that a crash left
  is folded in at the next mount, one fragment at a time.
- Names, hard links, removals and renames are kept as the engine keeps them, so a sync
  carries them.
- **A fragment that does not open stops nothing else.** What is written to a part of it is
  an error of the next `fsync`; the rest of the file and all other files are written.
  Written as a whole it is good again.
- **On a full device files can be removed, emptied and overwritten.** The driver drops the
  content of removed files, then old versions, and moves data into the gaps. Versions a
  commit names stay.
- **What the driver decrypts for one page it keeps for the others of the fragment**, also for
  mappings with `MADV_RANDOM` and for writes of part of a page. 3000 mapped pages of a file
  of 96 MiB, in no order, take 0.25 s and read 96 MiB from the device.
- What the driver supports: [docs/kernel-driver](docs/kernel-driver/05-vfs-blueprint.md).
  Its practice test passes on Linux 6.12 and 7.3.

### Changed (breaking) — Rust API
- `sfs-core`: `StreamMeta::frags: Vec<FragEntry>` replaces `unit_map`, `locations` and
  the lists beside them; `UnitRecord::signed` replaces `signature`. `ContainerHeader`,
  `Commit` and `CommitEntry` have new public fields. `Error` has the new variants
  `RecordRejected`, `BlockRejected`, `BlockUnreadable` and `KeyUnavailable`.
  `Engine::checkout_at_commit` takes the path a unit had at the commit, no longer the
  current one. `VersionVector::bump` returns a `Result`. `inspect::{unit_list, commits,
  history, unit_stat, conflicts}` report what does not read.
- `sfs-sync`: `SyncEngine::sync` returns a `SyncReport { outcome, skipped, name_events }`.
  `SyncError` and `SkipReason` have new variants. An application that calls
  `import_record` itself calls `Engine::settle_commits` after a round.
- `sfs-saas`: `serve*` take an `AccountStore`; `RuntimeOptions` has `ring` and `reader`;
  `RuntimeOptions::from_env` returns a `Result`.
- `evict`, `defrag`, `seal_to_fit`, `rotate_root_key`, `enable_wal` and the changes of
  the Writer-Set are refused inside a write batch or transaction.
- `sfs-mount`: `FsAdapter::create` takes a path; `FsAdapter::new_placeholder` is gone.
- `sfs-mount`: `spawn_mount_unix` returns a `MountSession` of its own instead of
  `fuser::BackgroundSession`; its `unmount` waits for the last commit.

### Added
- **`Engine::gc` and `sfs gc [--removed-after <days>] [--forget-removed <days>]
  <container>`** give space back: old versions by the retention strategy, the content of
  files removed long ago (30 days under Time Machine), blocks of crashed sessions. Blocks
  at the end move into the gaps, and the file gets shorter. Versions a commit names stay.
  `sfs-mount --gc` does the same before it mounts.
- `Engine::{write_async_extents, disable_wal, pending_async_units, async_room,
  len_with_async}`. A checkpoint stores a fragment once, however many asynchronous writes
  meet in it, and `gc` shortens a container that has a write-ahead log.
- **A mounted container no longer grows with every overwrite.** `sfs-mount` drops the old
  versions the retention strategy keeps no longer, once an hour if many have come, and new
  ones take their place. Before, only `sfsctl evict` did, with the kernel driver.
  `Engine::evict` reads the headers of the old versions, no longer their content.
- **`Engine::make_room`** gives new data room in a container that is full and cannot grow:
  first the content of removed files, then old versions, the oldest first. Versions a
  commit names stay. `Engine::without_old_versions` overwrites or cuts a file without
  keeping what it replaces; `Engine::{room, unit_count}`, `RoomOptions`, `RoomReport`,
  `NODE`, and `SpaceStats::reusable_tail_bytes`.
- **`sfs salvage <container> <new container>`** copies what still reads out of a container
  that cannot be repaired. The source is only read; what does not read is named and gives
  exit code 3.
- **`Engine::commit_scope(prefixes, title, message)`** commits every unit under the given
  paths and pins only those that changed. Reads and writes go with the changes, not with
  the number of units.
- **Reads at a commit survive `rename` and `remove`:** `Engine::{read_at_commit,
  read_meta_at_commit, load_commit, commit_entries, read_entry, read_meta_entry,
  history_with_commits}`.
- **Commits reach the other replicas.** Commits of two lines are both heads
  (`Engine::commit_heads`); the next commit has them as parents.
- **Files longer than the memory:** `Engine::{content_len, checkout_to, verify_unit}`, and
  `sfs_read_part` in the C interface.
- `sfs upgrade`, `Engine::upgrade`, `Engine::is_format_v14`.
- `sfs --version` and `sfs-mount --version`.
- `sfs-conflicts` lists and resolves name conflicts (`--unit <ID> --keep-mine |
  --take-theirs | --rename <path>`) and drops versions whose records are damaged
  (`--drop-unreadable`).
- `Engine::layout_conflicts` checks that no two parts of a container share a block.
- `sfs_mount::FsAdapter::from_engine` mounts an engine the process already has open.
- `SFS_REGISTRATION=off` refuses new accounts. The limits of the relay and of the reading
  client are in `docs/ops/self-hosting.md`.
- A practice test for real mounts: `crates/sfs-mount/tests/practice` (FUSE) and
  `kernel/tools/practice` (kernel driver in a virtual machine).
- A test of `zero-sfs-wasm` in Chrome and Firefox: `crates/sfs-wasm/tests/browser`.

### Changed
- **AES and SHA-256 in hardware on ARM** (`aes-gcm` 0.11, `aes` 0.9, `sha2` 0.11), without
  build flags.
- **Reads and writes use several cores and open no more than they need.** Against rc.2,
  measured on 8 cores in RAM: 4 KiB at random from a file of 256 MiB under XTS 82,000/s
  (rc.2: 320/s); a file read in steps of 128 KiB 1,500 MiB/s under GCM (33 MiB/s); written
  in one piece 775 MiB/s (635 MiB/s). Under GCM a file of 64 MiB or more has fragments of
  4 MiB, and each is checked as a whole: random reads reach 470/s there. Up to 32 MiB of
  opened GCM fragments stay in memory.
- **Files have at most 1 TiB** (`MAX_UNIT_SIZE`; a mount answers `EFBIG`).
- **A sync works in parts** of 64 MiB or 256 records; a round that breaks off keeps the
  parts it had.
- **`sfs-saas` in the mode `in-server-tls` serves HTTP/3** as well as TCP, and loads the
  whole certificate chain. Handlers run on threads of their own.
- `sfs-ls`, `sfs-log`, `sfs-stat` and `sfs-info` report what does not read on stderr and
  exit with 1; before, they left it out.
- **The FUSE mount uses fuser 0.23** (before: 0.17). A build with `--features fuse` needs
  neither libfuse nor `pkg-config`. On macOS the mount goes through FSKit and needs
  macOS 27 and macFUSE 5.5; fuser 0.17 cannot mount with macFUSE 5.3 or later. Tested
  on macOS with `crates/sfs-mount/tests/practice/macos.sh`.

### Fixed — data that was lost or changed
- **A failed operation leaves nothing behind.** After an error (no space, a failed flush, a
  failed `transaction`, `recipher` or re-key) parts of the change stayed in memory or in
  place, and the next commit published them. When taking it back fails as well, the engine
  writes nothing more until the container is opened again.
- **A crash in WAL mode, in a write batch or after the container had grown** could leave a
  committed fragment that no longer opened, or lose an acknowledged `write_async`.
- **Asynchronous writes keep their order**, and a synchronous change after one takes
  effect (present since rc.1).
- **A change of the cipher keeps lengths hidden** in a container that pads its blocks
  (`pad_blocks`): the last fragment of a file was stored in its true length.
- **`defrag`** freed the Writer-Set, the change set and blocks it had listed twice; the
  next write overwrote them.
- **`sfs-mount` and the kernel driver no longer open one container together** (Linux).
  Neither saw the lock of the other. `mkfs.sfs -f` and `sfs-pack -f` no longer write to a
  mounted target. A kernel mount past `mount.sfs` (`mount -i`) of a file that `sfs-mount`
  has open is still not noticed.
- **A local change to a unit in conflict keeps the other version.** It was gone without
  notice.
- **A recovery with the wrong key changes nothing.** It replaced a header it could not open
  by an empty one.
- **After a crash an open puts back only what the container names.** It looks for the
  state from before an unfinished overwrite in all blocks a commit may have left, and took
  what looked like one. In a container without encryption these blocks can hold a file that
  is itself an sfs container, or was made to look like one: its old states were written
  over blocks of other files (present since rc.1). The record of the file now has to name
  the version at that place.
- **A container file that grew while old versions were moved up** erased their old places
  before the new ones were safe on the disk. A power cut in between lost them.
- **`scan_recover`** keeps the history, takes the last committed record of a unit, and
  brings the units back under their names; before, they all went to `.sfs/lost+found/`.

### Fixed — history and commits
- **A commit finds its state** also after `truncate`, `extend`, a write into a hole, a sync,
  a conflict, a re-key, or a commit inside a batch. Such reads failed or returned other
  content.
- **`history` lists every state once and `checkout` reads each of them.** It named versions
  whose content was gone.
- A block a sync has not brought yet is an error for `read`, not zeros.

### Fixed — sync
- **A path that names two units no longer stops every sync**, nor does a directory with
  metadata, an item under a replaced key, or a replica that cannot sign.
- **Metadata, empty files and directories, renames and removals reach the other replicas**,
  and a tree arrives complete whatever the order of its records.
- **Both replicas merge two concurrent states to the same result**, and the merge reaches
  them all. Conflicts of files with several fragments can be resolved.
- **A sync after a re-key** opens and re-seals what the store still has under the old key.
- The first sync of many files takes time in proportion to their number.

### Fixed — space
- **Small files take a quarter of the room.** Metadata below 4 KiB shares blocks, as small
  content already did, and the block is free again when nothing names a part of it, also
  over sessions. The two do not share one: a removed file keeps its metadata. The empty
  state a file is created with no longer stays beside its first content, unless a commit
  names it. A source tree of 537 files with 12.5 MiB takes 17.4 MiB under `sfs-mount`
  (rc.2: 80 MiB).
- **Replaced catalog nodes are free with the commit** (present since rc.1). A mounted
  container grew by 8 KiB per byte of the path with every change of a name.
- **A commit no longer copies the path of every unit it pins**, and free blocks are known
  after an open. Before, a container that was opened often grew by everything written.
- **A small file extended a long way stays sparse.** One byte into a sparse file of 100 GiB
  took 100 GiB of memory and of space.
- **`sfs-pack` packs files above 64 MiB** without leaving history. An image of 65 MiB of
  content took 137 MB, and from 70 MiB on `sfs-pack` ended with "EvictionTail is not empty".
- **A container file that grows no longer loads its whole history into memory.** The old
  versions at its end move in steps of 1 MiB, and Linux gets the room they leave back.
- **Opening a container does not read its old versions any more**, nor do `evict`, `history`
  and `checkout` read more of them than their headers and what they return. With 2.8 GiB of
  old versions the first open took 6.2 s in rc.2 and takes 0.1 ms now; after a crash all of
  it is read once.
- On a device the 8 MiB of a write-ahead log that has ended are free for old versions again.
- Listing a container with more than about 500 000 files failed.
- A unit written by its raw key (`write_raw_key`) kept the 4 KiB fragments of its first
  size however long it grew.
- **On a full device `sfs gc` could fail**, and what it freed of the old versions took only
  other old versions.
- **The version from before a mount keeps its age.** The first overwrite after a mount gave
  the version it replaced the time of the overwrite, and `evict` dropped it in favour of
  the next one: of a file from yesterday that was saved twice today nothing from yesterday
  was left. The mount and the kernel driver now take the time of the last change of the
  file, and `Engine::date_content` tells the engine one.
- Of several versions of one second `evict` keeps the last. It went by the place in the
  container, which says nothing once new versions fill the gaps of dropped ones, and the
  kernel driver, when it needed room, dropped the last one first.
- A small file that was removed keeps about 5 KB, its record and its catalog entries, until
  `sfs gc --forget-removed <days>`.

### Fixed — `sfs-mount`
Found by a test with real programs on a FUSE mount; all of these were in rc.2.
- **A rename onto an existing name replaces it.** It failed with `EIO`, and with it `git
  init`, `mv` and every program that saves through a temporary file.
- **Size, times and content of a file with buffered writes** are the same for everybody.
  After `cp -a` a file read as empty for up to a second, and `git add` stored it as empty.
- **A write sets `mtime` and `ctime`**; a directory's times change with its entries.
- **`chmod`, `chown`, `utimes` and a new size keep the extended attributes** and the ACLs.
  ACLs and permission bits follow each other.
- **A file that is removed or replaced while it is open** can be used until it is closed.
- **A full container answers `ENOSPC`, and removing files gives room.** It answered `EIO`;
  the space of a removed file came back after 30 days, and a commit without room lost
  every change since the last one. Now the mount keeps a reserve and makes room as the
  kernel driver does. A file can be emptied, or overwritten in what gaps there are.
- **A mount works for users other than root**, a new entry belongs to its creator, and the
  root directory keeps its attributes.
- **`sfs-mount` that is told to end while a file is open** waits until it is closed and
  commits what was written last. As root it ended at once with an error and left a dead
  mount behind, on which every access failed.
- Hard links are counted; symlinks are listed as such; `df` shows what the container can
  grow by.
- Large files are written in pieces of 64 MiB instead of being held in memory. The last
  changes before a pause are committed after a second.
- Reads no longer hold up changes; no operation uses a path that a rename changes meanwhile.
- **Small writes all over a large file** store each fragment once. 200 writes of 4 KiB in a
  file of 64 MiB wrote 850 MiB, its 16 fragments again for each write.
- **`fsync` of a little data in a large file goes to the write-ahead log of the container**
  and from there to the file, after 30 seconds or when the log is full. Before, each
  `fsync` stored the fragment again, up to 4 MiB. In a file of 256 MiB on an SSD, 4 KiB
  were written and synced 250 times per second instead of 19 times; the one that finds the
  log full waits for the file (3.6 s in this measurement, 4.6 s before). The log takes
  8 MiB of the container until the unmount. After a crash the next mount stores what is
  in it; the files have the time of that mount then.
- **A fragment that does not open stops nothing else.** A write to a part of it stays an
  error until the file is closed, and what goes to other fragments is stored. Before, one
  such write kept all that followed in the file from being stored. A read of what lies
  before the fragment no longer fails because the read-ahead reaches into it.

### Fixed — tools and server
- **Windows: another program can read a container that is open**, a backup for example. The
  lock on the file kept everybody from reading it.
- A block device that has just appeared can be opened at once: a writer waits for `udev`
  instead of reporting another process.
- `mount.sfs` says why a mount failed. `sfsd --socket` removes only a socket.
- `sfsd` ends cleanly on SIGTERM. The next session did not know the free blocks of the
  last one, and the container grew instead.
- `mount.sfs` with FUSE (`-o fuse`, or without the kernel module): it returns when the mount
  is there, and with an error when there is none; before, it always reported success, and what
  was written at once went into the directory below. `sign-key-file`, `noexec`, `noatime` and
  the prompt for a password work, relative paths too, and other users can use the mount
  (`sfs-mount --allow-other`). It also finds the kernel module when `/sbin` is not on `PATH`.
- `sfs-write create` creates the file it writes.
- `packaging/install.sh --dkms` replaces an installed module: the DKMS version is the
  version of the release (it was always 0.1, and DKMS kept the module it had built). It also
  installs `sfs` and builds `sfsctl`, and `--prefix` holds for the units and the udev rule.
  `packaging/uninstall.sh` removes every version of the module.
- `sfsd.service` no longer removes the directory of its socket when the daemon ends; after a
  restart nothing could connect.
- `sfs-maintain`: `SFS_MAINTAIN_EVICT_NOW` is gone. It was described as a retention time, but
  set the time of day of the pass.
- `sfs-saas`: damage in the middle of a block log is an error (everything after it was cut
  off); the limit on open files is raised at the start; server containers drop values that
  newer ones replaced.

### Removed
- The server's data store per account and its routes, `ServerStore`,
  `serve_tls_enforcing`, `SyncEngine::sync_enforced` and `version::verify_trailer`.
- Key grants v1 in the write path: `crypto::key_grant::{seal_key_grant, open_key_grant}`.
- `PersistenceStore::{resolve, resolve_with_version}`; `resolve_exact_version` stays.
- `kernel/tools`: `sfs_defragrun`, `sfs_overlap`, `sfs_probe`, `silent_loss_fsync`,
  `enospc_atomicity`, `sfs_dense_crossband`; `sfs-fsck` and the new tests cover them.

## [1.0.0-rc.2] — 2026-11-19

Second Release Candidate. On crates.io `zero-sfs-core` and `zero-sfs-saas`
are published as `1.0.0-rc.2`; the other `zero-sfs-*` packages stay at
`1.0.0-rc.1` there, and their requirement `^1.0.0-rc.1` accepts the new
packages (additions only, no public item removed).

### Added
- **Sealed archives** (`sfs_core::archive`) — `ArchiveWriter` (streaming,
  ascending paths) and `pack` (any order, in RAM) write read-only, reproducible,
  compact containers for content that is produced once and shipped many times,
  e.g. the asset archive of an app or game. Equal files, root key and
  `ArchiveOptions` give byte-identical archives: no clock, no random UUID, no
  random nonce (SIV-style nonces from path, fragment index and content).
  Fragments, records and a sealed path index are laid out without block
  alignment. The ordinary `Engine` read API reads them; every write is refused.
  Integrity holds per file (index, records and fragments are authenticated one
  by one); the header area is excluded, and genuine parts of two archives under
  the same key can be combined. See the module documentation.
- **Read-only open** — `Engine::open_read_only(path, root_key)` opens any
  container without write access (shared advisory lock, positioned on-demand
  reads, no full load); `Engine::open_read_only_section(file, offset, len,
  root_key)` opens a container stored in a byte range of a larger file (e.g. an
  uncompressed asset inside an Android APK). `Engine::is_read_only`,
  `Engine::is_sealed_archive`, `Engine::sealed_file_count`.
- `CITATION.cff` with the Zenodo DOI of the preprint.

### Fixed
- **Cross-unit corruption** — the sub-block pack allocator now closes its open
  block when a free overlaps it; before, a freed and re-lent block could be
  overwritten by the next packed write (Rust core and kernel driver). New
  guardrail `kernel/tools/sfs_overlap.c` (cross-unit extent overlap scan).
- `kernel/tools/sfs_mut`: regrow of committed-empty units derives the fragment
  exponent from the final size (test harness only).
- `sfs-saas`: the HTTP/3 UDP socket is bound first, then TCP on the same port
  (Windows `WSAEACCES 10013`, missing h3 endpoint).

### Security
- `sfs-saas`: `crypto-bigint` 0.5 -> 0.7 (RUSTSEC-2026-0387: secret-dependent
  branches in operations intended to be constant-time, among them Montgomery
  multiplication; fixed in 0.7.6). The SRP-6a login exponentiation
  (`srp::ct::modpow`) now uses `FixedMontyForm` of `crypto-bigint` 0.7.11 with
  the full 4096-bit exponent ladder. Results are byte-identical; the
  Thinbus/Nimbus wire protocol is unchanged.
- `sfs-saas`: the stored SRP verifier is reduced mod N before `v^u`. A client
  could register an oversized verifier (>= 2^2048) and make the login of that
  account panic in `srp::ct::modpow` (only that connection ended; present
  since rc.1). Results for every valid verifier are unchanged.
- `sfs-saas`: TLS and QUIC use `aws-lc-rs` instead of `ring`, which `rustls` has
  deprecated. A connection between two such peers agrees on its key with
  X25519MLKEM768, so recorded traffic does not open to a quantum computer later.
  Building needs a C compiler as before; on Windows no assembler.
  AWS-LC's CPU jitter source is left out (`.cargo/config.toml`): it calls
  `abort()` when it fails its own check, and in a Windows VM `sfs-sync` ended
  that way every few starts, without a message. A build for Windows that takes
  the crates from crates.io sets `AWS_LC_SYS_NO_JITTER_ENTROPY=1` itself; without
  the variable it stops and says so.
- `sfs-saas` dependencies updated to the releases that fix the advisories
  reported by `cargo deny`: `h2` 0.4.20, `quinn-proto` 0.11.19, `quinn-udp`
  0.5.16, `rustls` 0.23.46, `rustls-webpki` 0.103.17, `tokio` 1.54.1.

## [1.0.0-rc.1] — 2026-07-21

First public Release Candidate. The engine, sync/SaaS layer, NoSQL surface,
mount adapter, WASM bindings, and the native Linux kernel path are all
implemented; their verification levels differ (see `docs/SECURITY-MODEL.md`).

### Added
- **Container engine** — identity+version-addressed store, fixed-size chunking,
  fragment-granular MVCC versioning, double-buffered atomic header
  (sequence-wins, CRC + HMAC-SHA256), self-describing format, scan recovery.
- **Mount adapter** — OS-agnostic VFS with FUSE / macFUSE / WinFsp bindings;
  files, directories, symlinks, persistent hardlink aliases, nanosecond times,
  `statfs`, write batching, and `user.*` / `security.*` / `trusted.*` / POSIX-ACL
  xattrs.
- **Introspection & repair** — `sfs-info/ls/stat/log/cat/fsck`, human and `--json`.
- **Performance path** — resolve cache, sparse extends, ARMv8-AES, opt-in async
  write path (WAL + crash recovery).
- **Sync + client-side-encrypted SaaS** — opaque blob store, version-vector sync
  with strain splits and block-granular auto-merge, SRP-6a auth, key recovery
  (recovery code + Shamir), encrypted metadata at rest.
- **Productionization** — persistent server store inside an sfs container, server
  binary (TLS/h2/h3, rate limiting), cipher-suite negotiation, crash-safe re-cipher.
- **Multi-user** — per-version signatures, writer set + multi-identity, key
  sharing, revocation / re-key, optional server-side signature enforcement.
- **Hardening** — constant-time SRP, `/healthz` `/readyz` `/metrics`, persistent
  token revocation, real-IP behind proxy, checked-in `cargo-deny` policy.
- **NoSQL surface** — document / key-value interface on the engine.
- **Native Linux kernel driver** — full VFS with in-kernel AEAD/XTS/Ed25519
  (on `feat/sfs-kernel-driver`).
- **On-disk format v12** — salt + single content key + password KDF (Argon2id).
  (Superseded by format v14 in rc.3; v12 containers are still read.)

### Notes
- No external security audit. Not intended for third-party data until an
  independent audit and field operating time exist.
- The kernel driver, real mounts, macFUSE, WinFsp, and browser-WASM remain
  explicit external release gates, blocked by CI-runner availability rather than
  by known defects. See `docs/SECURITY-MODEL.md` for per-component maturity.
