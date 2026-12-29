# Kernel driver 6: structure, build, tests

`sfs.ko` mounts a container of format v14 on a block device, for reading and
writing. It takes no other version: `sfs upgrade` converts v12 and v13.

| Part | |
|---|---|
| [1](01-header-layout.md) | header, regions, commit, recovery |
| [2](02-catalog-trie.md) | catalogs |
| [3](03-record-meta.md) | records, fragments, names, metadata |
| [4](04-crypto.md) | cryptography |
| [5](05-vfs-blueprint.md) | mount options, page cache, commit, space |

These texts explain; they do not define. The format is defined by
`crates/sfs-core`, and the fixtures of `sfs-mkgolden` hold the C code to it.

## 1. Two layers

**Format code** knows nothing of the VFS: `sfs_util`, `crypto`, `header`, `keyring`,
`trie`, `catcow`, `record`, `sign`, `ed25519`, `attr`, `meta`, `binding`, `ns`,
`nscommit`, `tail`, `encode`, `falloc`, `space`, `cow`, `wal`, `evict`, `defrag`. It
gets its block reader, its allocator and its cryptography through function pointers,
and it is compiled twice: into the module, and with OpenSSL into the programs in
`kernel/tools`.

**VFS code** is in the module only: `sfs_super`, `inode`, `namei`, `dir`, `data`,
`file`, `commit`, `log`, `maint`, `io`, `xattr`, `acl`, `export`, `ioctl`, `kcrypto`.
`sfs_fs.h` says who does what and in which order locks are taken. Differences between
kernel versions are in `sfs_compat.h`, and nowhere else.

So most of what can damage a container is tested without a kernel.

## 2. Build

```
make -C /lib/modules/$(uname -r)/build M=$PWD/kernel modules
make -C kernel/tools
```

The target is Linux 6.12 (Debian 13); the module also compiles with every later
version up to 7.3, and the practice test passes on both. `CONFIG_FS_POSIX_ACL` is optional. `dkms.conf` builds it for every
installed kernel, and `dkms-sign-hook.sh` signs it for Secure Boot when
`/etc/sfs/mok.conf` names a key. `packaging/install.sh --dkms` registers it there;
`PACKAGE_VERSION` in `dkms.conf` has to be the version of the release, or DKMS keeps the
module of the release before. The module is GPL-2.0, because the kernel exports
what it needs to GPL modules only; `sfs_ed25519.c` and its tables are Zlib licensed.

## 3. Tests without a kernel

| Command | What it does |
|---|---|
| `make -C kernel/tools verify` | reads the fixtures of the Rust engine (all suites, signed, Writer-Set, WAL, history, pins, converted ones), runs the single tests, and lets damaged containers in |
| `make -C kernel/tools roundtrip` | scripted changes; afterwards both sides have to read the same |
| `make -C kernel/tools fuzz` | random changes against a model, with crashes in between |
| `SAN=1` with any of them | the same with AddressSanitizer and UndefinedBehaviorSanitizer |

After every changing test `sfs-fsck` checks the container and the Rust engine reads
it.

## 4. Tests in a kernel

`kernel/tools/practice/run.sh` needs root, a loaded module, and a virtual machine: a
fault in the module can take the kernel down. It works on containers in loop devices,
does the same on a normal file system and compares; `fsck.sfs` and a FUSE mount come
after that. Its parts:

| Part | |
|---|---|
| `none`, `gcm`, `xts`, `signed` | a source tree, git, SQLite, links, attributes, ACLs, times, files that share a block, reading a file while it grows, and FUSE in between |
| `fsx` | random reads, writes, cuts and mappings, compared with a copy in memory |
| `crash` | records every write (dm-log-writes), puts the device together as a crash could have left it, at many points, and checks names, content and what was synced |
| `full`, `grow`, `limits`, `memory` | no room, growing files, large holes, little memory |
| `maint` | evict, defrag and trim while files change |
| `pages` | mapped pages of a large file in no order: how much the device reads for them, and their content while another process writes |
| `nfs` | export and file handles |
| `old` | refusal of v12, v13 and sealed archives, unchanged; wrong keys |

`packaging/practice.sh` tests the installation in the same way: `install.sh --dkms` over
an older module, mounting by UUID with the module loading itself, `sfs-maintain`, `sfsd`
through its socket and after a crash, and `uninstall.sh`.

A line of the kernel log (warning, BUG, lockdep, KASAN) is a failure as well. A run
under a kernel with `CONFIG_KASAN`, `CONFIG_PROVE_LOCKING` and
`CONFIG_DEBUG_ATOMIC_SLEEP` belongs to every release.

CI (`.github/workflows/kernel-ci.yml`) does what works without a machine of its own:
section 3, and the build against 6.12 and against the kernel of the runner.
