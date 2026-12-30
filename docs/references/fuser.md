# fuser — Rust FUSE library reference

> Fetched 2026-12-30 from the published crate.

## Crate

- **Name:** `fuser`
- **Pinned version (sfs-mount):** `0.23` (`0.23.0` as of fetch date)
- **License:** MIT
- **Crates.io:** https://crates.io/crates/fuser
- **Docs:** https://docs.rs/fuser/0.23.0/fuser/
- **Source:** https://github.com/cberner/fuser

## Description

An improved rewrite of the FUSE userspace library (low-level interface) that
leverages Rust's architecture. It does not use `libfuse`: it mounts by itself or
through `fusermount3` on Linux, and through the MFMount framework of macFUSE
(FSKit backend) on macOS.

## Key types

| Type | Purpose |
|------|---------|
| `fuser::Filesystem` | Trait to implement for a custom filesystem — every FUSE callback (lookup/getattr/readdir/open/read/write/flush/fsync/release/create/mkdir/unlink/rmdir/rename/setattr/…) is a method with a default no-op implementation. |
| `fuser::Session` | Mounts the filesystem and blocks until unmounted. |
| `fuser::BackgroundSession` | Like `Session` but returns immediately; holds the mount alive until dropped. |
| `fuser::mount(fs, mountpoint, config)` | Convenience function: mount and block. |
| `fuser::spawn_mount(fs, mountpoint, config)` | Convenience function: mount in background. |
| `fuser::Request` | Per-operation context (uid, gid, pid of caller). |
| `fuser::FileAttr` | POSIX stat-like struct returned by `getattr` / `lookup`. |
| `fuser::ReplyAttr`, `ReplyData`, `ReplyDirectory`, `ReplyEntry`, `ReplyOpen`, `ReplyWrite` | Typed reply handles; each callback receives one and must call `reply.ok(…)` or `reply.error(errno)`. |
| `fuser::KernelConfig` | Passed to `Filesystem::init` to negotiate kernel features (writeback cache, etc.). |

## Features (Cargo)

| Feature | Description |
|---------|-------------|
| `serializable` | Adds `serde` derive impls for fuser types. |
| `tokio` | Runs an `AsyncFilesystem` on a runtime of its own. |
| `experimental-macos-nfs` | Mounts through the NFS client of macOS instead of macFUSE. |

sfs-mount uses none of them.

## Requirements to mount

The build needs none of this.

| Platform | Requirement |
|----------|-------------|
| Linux | `/dev/fuse` (`modprobe fuse`); for a user other than root `fusermount3` (package `fuse3`). |
| macOS | macOS 27 and [macFUSE](https://macfuse.github.io/) 5.5.0, whose file system extensions the user has to enable. |
| Windows | Not supported — use `winfsp` crate instead. |

## Usage in sfs-mount

`fuser` is an **optional** dependency enabled only by the `fuse` Cargo feature:

```toml
[features]
fuse = ["dep:fuser"]

[dependencies]
fuser = { version = "0.23", optional = true }
```

The binding code lives in `crates/sfs-mount/src/fuse_unix.rs` behind
`#[cfg(all(unix, feature = "fuse"))]`. The OS-agnostic `FsAdapter` has no
dependency on `fuser` at all.

## Trait to implement

`impl fuser::Filesystem for SfsFuse` in `crates/sfs-mount/src/fuse_unix.rs`. The
methods take `&self` and can run at the same time; ids, modes and flags are types
of their own (`INodeNo`, `FileHandle`, `Mode`, `OpenFlags`, `SetAttr`).

All methods have default no-op implementations that reply `ENOSYS`.

## TTL notes

`lookup` and `getattr` return a `TTL: Duration` for the kernel's attribute
cache. For a mutable FS, use `Duration::ZERO` (no caching) or short TTLs.

## Mount options

Common options passed as `&[MountOption]` in `Config::mount_options`:

- `MountOption::AutoUnmount` — unmount when the process exits.
- `Config::acl = SessionACL::All` — allow other users to access the mount.
- `MountOption::DefaultPermissions` — kernel enforces permission checks using
  inode mode bits (recommended when `getattr` returns proper mode).
- `MountOption::RO` — read-only mount.
- `MountOption::FSName(String)` — filesystem name shown in `df`.
