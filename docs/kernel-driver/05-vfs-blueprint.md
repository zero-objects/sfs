# Kernel driver 5: the VFS layer

What the module does beyond the format code. The comments at the beginning of the
files named here say more; the locks are in `kernel/sfs_fs.h`.

## 1. Mount

```
mount.sfs /dev/sdb1 /mnt -o key-file=/etc/sfs/key
mount -t sfs -o keyid=sfs:vol /dev/sdb1 /mnt
```

`mount.sfs` reads the key from a file, takes the lock that keeps FUSE and other
programs of the engine away, and calls the kernel. Options of the module:

| Option | Meaning |
|---|---|
| `key=<64 hex digits>` | root key |
| `keyid=<description>` | the root key is a key of type `user` in a keyring of the caller, 32 bytes |
| `sign_key=`, `sign_keyid=` | Ed25519 seed for writing to a signed container |
| `evict=auto`, `evict=off` | section 6; default `auto` |
| `insecure_test_key` | the public key of the test fixtures |

Without a key the mount fails. `/proc/mounts` never shows one.

What happens at a mount: choose the header, open the key ring, check the
Writer-Set, put back what an interrupted commit has overwritten, take over the list
of free space, read the WAL and fold it in ([part 1](01-header-layout.md)).

One container belongs to one mount. `mount -t sfs` on a device that a FUSE mount
has open is not refused by the kernel; `mount.sfs` refuses it.

## 2. Inodes

An inode is a unit, whatever its names are. Its number is made from the uuid, so it
is the same after a new mount, and hard links share one inode. Where its content is
(`struct sfs_geom`) stands beside the inode; a commit replaces it as a whole, and a
reader that has begun with the old one finds out and reads again
(`sfs_view_stands`).

## 3. Reading

| Way | For |
|---|---|
| `sfs_aops_none` | read-only mount without encryption: blocks go straight into the page cache |
| `sfs_aops_par` | runs of fragments with one bio, opened in place by several CPUs |
| `sfs_aops` | one fragment after the other: files with WAL writes, single folios |

A fragment that is not here (a sync has not delivered it) is `EIO`. So is one whose
seal or MAC does not fit.

## 4. Changing

Nothing goes to the disk outside a commit, but for the log below. Until then

- content waits in the page cache,
- names wait in an overlay over the key catalog (`struct sfs_ns`), which answers
  lookups and readdir,
- every inode with something to write is on a list.

A commit (`sfs_commit.c`) writes all of it with one header. `syncfs`, `sync` and most
`fsync` wait for one; names and attributes go after five seconds, content when the
flusher finds it old enough or much of it is waiting. So after a crash the container
is as it was at one moment, not before the last `fsync` of any file.

A commit stores whole fragments, up to 4 MiB for one page. So an `fsync` of at most
1 MiB in a file that is on the device already writes what is new to the log
(`sfs_log.c`, [part 1](01-header-layout.md)), with one write. The pages stay dirty, the
next commit writes them to their place and empties the log. Such an `fsync` that finds
the log full waits for a commit. A commit also stands in when names or attributes wait,
when the file was cut, when its fragments grow, on devices below 128 MiB or with less
than 32 MiB free in one piece, and for an `fsync` (not `fdatasync`) where the log would
save little: the log does not keep the times of a file. The first `fsync` of a fragment
looks whether its old content opens, because the commit will need it. After a crash a file that had
something in the log has the time of the mount.

A commit runs in a thread of its mount, outside the cgroup of the program that asked
for it. All its pages stay in memory to its end, so a program whose cgroup has a
limit may let a quarter of that limit wait for a commit; then its next write starts
one and waits for it.

If a commit fails, all of it still waits, and what was overwritten in place is put
back at once. What was written to a fragment whose old content cannot be read is given
up, the next `fsync` of the file reports the error, and the commit goes on without it.
If that is the last fragment and the file has a new size, no content of the file is
written any more in this mount. When the state on the device is not known any more (the
header could not be written), the mount stops writing and says so in the kernel log.

A write, a new file and a link are refused with `ENOSPC` when a commit could not
place them: the error is where the program looks for it.

## 5. What is supported

Files, holes, `truncate`, shared mappings, directories, symbolic and hard links,
`renameat2` with `RENAME_NOREPLACE`, extended attributes (`user`, `trusted`,
`security`), POSIX ACLs, times in nanoseconds, NFS export, `FITRIM`.

Not supported: `RENAME_EXCHANGE`, device nodes, sockets and named pipes, quotas,
`fallocate`, reflinks, idmapped mounts, and access to old versions and commits
(`sfs` does that). Access times are kept and shown, but reading does not change them.
The module is tested with pages of 4 KiB only.

## 6. Space

Replaced content goes to the tail, and `rm` leaves a tombstone with its content
([part 3](03-record-meta.md)). With `evict=auto` the driver makes room when less
than an eighth is free, or when a commit finds none: first the content of removed
units, the longest removed first, then old versions, the oldest first, up to a
quarter. What a commit pins is never dropped, and with the strategy *keep all*
nothing is.

When that is not enough either, a commit goes without the versions it replaces: a
file can be emptied in a full container, and overwritten where only gaps are free
(the tail takes old versions only behind all live data). A version a commit pins has
to go there; for it the driver moves what lies at the end, content, records and
catalog nodes, into the gaps, as much as the commit needs.

By hand, with `kernel/tools/sfsctl` (as root, on any open file of the mount):

| Command | ioctl | |
|---|---|---|
| `evict` | `SFS_IOC_EVICT` | drop what the strategy lets go |
| `defrag` | `SFS_IOC_DEFRAG` | move content into gaps |
| `trim` | `SFS_IOC_TRIM` | tell the device what is free; `fstrim` works too |

## 7. Limits

| | |
|---|---|
| file | 1 TiB for writing |
| name | 255 bytes, path in the container 4037 bytes |
| names of a unit | 4096 |
| extended attributes of a unit | 64 KiB together |
| record | 64 MiB |
