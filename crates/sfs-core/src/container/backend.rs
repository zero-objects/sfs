//! Block-aligned positioned IO backend for sfs container files.
//!
//! Positioned IO is implemented via `pread(2)` / `pwrite(2)` on Unix (cursor-stable:
//! the file cursor is NOT moved) and via `seek_read` / `seek_write` on Windows
//! (cursor-MOVING: each call advances the file cursor as a side-effect).  No mmap,
//! no unsafe code.  See the per-OS concurrency note on [`Backend::read_at`] for the
//! implications of this difference.
//!
//! # Design decision: positioned IO vs mmap
//!
//! mmap was considered and rejected for the following reasons:
//! - `grow()` would require remapping the entire region, invalidating existing
//!   references and requiring coordination with all outstanding pointers.
//! - mmap lifetime management with `&self`/`&mut self` access patterns requires
//!   unsafe (the `memmap2` crate reflects this — it provides an unsafe API).
//! - pread/pwrite is perfectly sufficient for the lowest storage layer.
//! - The spec says correctness > cleverness.
//!
//! # Sparse files
//!
//! On Unix (Linux ext4, macOS APFS/HFS+): `set_len` beyond EOF calls `ftruncate`,
//! which creates a sparse hole — the OS does NOT allocate disk blocks for zero
//! regions. Reads from holes return zeros via the kernel page cache.
//!
//! On Windows: `set_len` calls `SetEndOfFile`, which zero-fills but does NOT
//! create a sparse hole (that would require `FSCTL_SET_SPARSE` +
//! `FSCTL_SET_ZERO_DATA` via `DeviceIoControl`). Sparse files are not
//! implemented on Windows.
//!
//! # flush semantics
//!
//! `flush()` calls `File::sync_all()`, which syncs both data and file metadata
//! (size, mtime). `sync_data()` may skip metadata updates on some platforms —
//! we use `sync_all()` to ensure the file size is visible after a crash, which
//! is important for the atomic-commit protocol described in D-20.

use std::collections::BTreeMap;
use std::fs::File;
use std::io;
#[cfg(unix)] // only the unix probe_backing_len seeks; the fallback does not
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};

// The bump! macro is always defined (its body is cfg-gated). Importing it here
// makes bump!(...) calls below work unconditionally; the macro itself is a
// no-op when the `stats` feature is off.
#[allow(unused_imports)]
use crate::bump;

use super::claim::{self, Held};
use crate::Result;

/// The fundamental IO block size: 4 KiB.
///
/// All container addresses are multiples of this value. Individual read/write
/// operations may use arbitrary sub-block offsets, but the block size is the
/// unit of allocation, journalling, and encryption (D-6).
pub const BASE_BLOCK: u32 = 4096;

/// How much [`Backend::copy_within`] and [`Backend::clear`] hold in memory.
const PIECE: u64 = 1024 * 1024;

/// Returns `true` if `off` is a multiple of [`BASE_BLOCK`].
#[inline]
pub fn is_aligned(off: u64) -> bool {
    off.is_multiple_of(BASE_BLOCK as u64)
}

/// The backing store of a [`Backend`]: either a real file or a pure in-RAM
/// buffer (D-6).
///
/// The in-memory variant (`Mem`) holds the **identical byte layout** a file
/// backend would hold — the same header slots, catalogs, unit records, history
/// tail — so an engine built over it is byte-for-byte the same container as one
/// built over a file (`snapshot()` of one can be re-opened as the other).  It
/// exists so embedded / FFI callers can run a container with no filesystem path
/// at all.
enum Store {
    /// File-backed: positioned IO via pread/pwrite (Unix) or seek_read/seek_write
    /// (Windows).
    File(Held),
    /// In-RAM: a plain `Vec<u8>` addressed exactly like the file (offset = index).
    Mem(Vec<u8>),
    /// A file that is only read, with what is written over it in RAM.
    Scratch(Scratch),
}

/// The bytes of a file with changes in RAM ([`Backend::open_scratch`]).
struct Scratch {
    file: Held,
    /// The bytes of the file that still count; past them it reads as zeros.
    file_len: u64,
    /// The blocks written, by block number.
    blocks: BTreeMap<u64, Box<[u8]>>,
}

impl Scratch {
    /// Calls `f` for every block `[off, off + len)` touches, with its number,
    /// the offset inside it and the range of the buffer.
    fn each_block(off: u64, len: usize, mut f: impl FnMut(u64, usize, std::ops::Range<usize>) -> io::Result<()>) -> io::Result<()> {
        let size = BASE_BLOCK as usize;
        let mut done = 0;
        while done < len {
            let at = off + done as u64;
            let inside = (at % size as u64) as usize;
            let n = (size - inside).min(len - done);
            f(at / size as u64, inside, done..done + n)?;
            done += n;
        }
        Ok(())
    }

    fn read_file(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let have = self.file_len.saturating_sub(off).min(buf.len() as u64) as usize;
        crate::pio::read_exact_at(&self.file, &mut buf[..have], off)?;
        buf[have..].fill(0);
        Ok(())
    }

    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let size = BASE_BLOCK as u64;
        self.read_file(off, buf)?;
        for (n, block) in self.blocks.range(off / size..(off + buf.len() as u64).div_ceil(size)) {
            let start = (n * size).max(off);
            let end = ((n + 1) * size).min(off + buf.len() as u64);
            if start < end {
                buf[(start - off) as usize..(end - off) as usize]
                    .copy_from_slice(&block[(start - n * size) as usize..(end - n * size) as usize]);
            }
        }
        Ok(())
    }

    fn write_at(&mut self, off: u64, buf: &[u8]) -> io::Result<()> {
        Self::each_block(off, buf.len(), |n, inside, range| {
            if !self.blocks.contains_key(&n) {
                let mut block = vec![0u8; BASE_BLOCK as usize].into_boxed_slice();
                self.read_file(n * BASE_BLOCK as u64, &mut block)?;
                self.blocks.insert(n, block);
            }
            let block = self.blocks.get_mut(&n).expect("inserted above");
            block[inside..inside + range.len()].copy_from_slice(&buf[range]);
            Ok(())
        })
    }

    /// Drops everything from `len` on, so a later grow reads zeros there.
    fn truncate(&mut self, len: u64) {
        let size = BASE_BLOCK as u64;
        self.file_len = self.file_len.min(len);
        self.blocks.split_off(&len.div_ceil(size));
        if let Some(block) = self.blocks.get_mut(&(len / size)) {
            block[(len % size) as usize..].fill(0);
        }
    }
}

/// Raw IO backend for an sfs container, over a file **or** an in-RAM buffer.
///
/// `Backend` owns the underlying store and tracks the current length. For a
/// file store all IO is performed via positioned read/write syscalls (pread /
/// pwrite on Unix; seek_read / seek_write on Windows) so the file cursor is
/// never moved; for an in-RAM store IO is a bounds-checked slice copy.  Both
/// present the identical `read_at` / `write_at` / `grow` / `flush` / `len`
/// contract, so [`crate::version::store::Engine`] is oblivious to which one it
/// sits on.
///
/// # Safety
///
/// This type contains no unsafe code. All platform-specific IO is accessed
/// through the stable `std::os::{unix,windows}::fs::FileExt` traits.
pub struct Backend {
    store: Store,
    /// Where the container file was opened or created; `None` in RAM and for
    /// a section.
    path: Option<PathBuf>,
    len: u64,
    /// When `true` the backing store has a **fixed** length that cannot be
    /// extended by `ftruncate` — i.e. it is a raw block device or partition
    /// (12.8).  `grow()` on such a backend fails with an `ENOSPC`-equivalent
    /// error instead of silently succeeding, which mirrors the kernel driver's
    /// behaviour on the same fixed-`dev_size` partition: a full container must
    /// evict or return "no space", never grow past the device.  Always `false`
    /// for the in-RAM backend (a `Vec` always grows).
    no_grow: bool,
    /// Byte offset of the container inside the backing file.  `0` for every
    /// container that owns its file; non-zero only for a read-only **section**
    /// of a larger file ([`Backend::open_read_only_section`]), e.g. an asset
    /// archive stored uncompressed inside an APK or appended to another file.
    /// All container addresses stay relative to the container start.
    base: u64,
    /// When `true` every mutating call (`write_at`, `grow`, `shrink`) fails with
    /// `PermissionDenied` and `flush` is a no-op.  Set by the read-only opens
    /// and by the engine for sealed archives, so a read-only engine can never
    /// change a byte of its container — not even in RAM.
    read_only: bool,
    /// A failed change could not be taken back ([`Backend::give_up`]).
    gave_up: bool,
    /// Always-on count of positioned `read_at` calls.
    ///
    /// Unlike the feature-gated `stats::BLOCKS_READ`, this counter is always
    /// compiled in so the lazy-CoW bitmap fast-path can be measured under the
    /// default test build.  A single relaxed atomic add per read — negligible.
    reads: std::sync::atomic::AtomicU64,
    /// Positioned writes, grows and shrinks since open.  The engine compares
    /// it before and after an operation to tell whether a failed operation
    /// changed the file.
    writes: u64,
    /// Test seam: the positioned write with this `writes` count fails once
    /// with an I/O error and writes nothing ([`Self::fail_write_after`]).
    fail_write: Option<u64>,
    /// Test seam: the flush at which this counts down to zero fails with an I/O
    /// error; 0 = none ([`Self::fail_flush_after`]).
    fail_flush: std::sync::atomic::AtomicU64,
    /// The file behind the loop device that the container is on: open for its
    /// lock ([`claim`]).
    #[allow(dead_code)]
    backing: Option<Held>,
}

/// Determine the usable byte length of an opened backing store.
///
/// * Regular file → `metadata().len()` (`st_size`).
/// * Block device / partition → `st_size` is `0` on Linux, so the true size is
///   obtained by seeking to the end (`lseek(fd, 0, SEEK_END)`), which returns
///   the device size in bytes.  This is the dependency-free equivalent of the
///   `BLKGETSIZE64` ioctl (12.8) and works on Linux, macOS and the BSDs.  The
///   backend does positioned IO (`pread`/`pwrite`) everywhere, so leaving the
///   file cursor at EOF after this probe has no effect on later reads/writes.
///
/// Returns `(len, is_fixed_device)`.
#[cfg(unix)]
fn probe_backing_len(file: &File) -> Result<(u64, bool)> {
    use std::os::unix::fs::FileTypeExt;
    let meta = file.metadata().map_err(crate::Error::Io)?;
    let ft = meta.file_type();
    if ft.is_block_device() || ft.is_char_device() {
        // Devices report st_size == 0; seek to the end for the real size.
        let mut f = file;
        let len = f.seek(SeekFrom::End(0)).map_err(crate::Error::Io)?;
        Ok((len, true))
    } else {
        Ok((meta.len(), false))
    }
}

/// Non-Unix fallback: regular files only, never a fixed device.
#[cfg(not(unix))]
fn probe_backing_len(file: &File) -> Result<(u64, bool)> {
    let meta = file.metadata().map_err(crate::Error::Io)?;
    Ok((meta.len(), false))
}

impl Backend {
    /// A backend over `store` that can be written and can grow.
    fn over(store: Store, path: Option<&Path>, len: u64) -> Self {
        Backend {
            store,
            path: path.map(Path::to_path_buf),
            len,
            no_grow: false,
            base: 0,
            read_only: false,
            gave_up: false,
            reads: std::sync::atomic::AtomicU64::new(0),
            writes: 0,
            fail_write: None,
            fail_flush: std::sync::atomic::AtomicU64::new(0),
            backing: None,
        }
    }

    /// Creates a new container file at `path` with exactly `len` bytes.
    ///
    /// The file is created (or truncated if it exists) and extended to `len`
    /// using [`File::set_len`], which zero-fills on all platforms. On Unix this
    /// creates a sparse hole — no disk blocks are allocated for zero regions.
    ///
    /// Returns `Err` if the file cannot be created or sized.
    pub fn create(path: &Path, len: u64) -> Result<Self> {
        // Truncated only after the lock is held (below): a failing `create` on a
        // container that another process has open must not wipe it.
        let (file, backing) = claim::open_writable(path, true)?;

        // 12.8: a raw block device / partition cannot be `ftruncate`d — its size
        // is fixed by the partition table.  `mkfs.sfs` on such a device must lay
        // the container out inside the device's existing length rather than
        // resizing it.  Detect that case up front and skip the `set_len` dance.
        let (dev_len, is_device) = probe_backing_len(&file)?;
        if is_device {
            if dev_len < len {
                return Err(crate::Error::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "device {} is {dev_len} bytes — too small for the requested {len}-byte container",
                        path.display()
                    ),
                )));
            }
            // The whole device is the container: hand the allocator the full
            // fixed length as slack so it never needs to grow.  `no_grow` makes a
            // later `grow()` fail cleanly (ENOSPC) instead of silently no-op'ing.
            return Ok(Backend { no_grow: true, backing, ..Self::over(Store::File(file), Some(path), dev_len) });
        }

        // Regular file: reset to empty, then size up (zero-filled — observably
        // identical to `truncate(true)` + `set_len(len)`).
        file.set_len(0).map_err(crate::Error::Io)?;
        file.set_len(len).map_err(crate::Error::Io)?;
        Ok(Backend { backing, ..Self::over(Store::File(file), Some(path), len) })
    }

    /// Creates a fresh **in-RAM** container backend of exactly `len` zero bytes
    /// (D-6).
    ///
    /// The buffer is addressed identically to a file (offset = index), so an
    /// [`crate::version::store::Engine`] bootstrapped over it lays down the
    /// same header/catalog/tail layout it would on disk.  There is no file, no
    /// lock, and no `fsync`; durability is the caller's responsibility (extract
    /// the bytes with [`snapshot`](Backend::snapshot) to persist).
    pub fn create_in_memory(len: u64) -> Result<Self> {
        let cap = usize::try_from(len).map_err(|_| {
            crate::Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "in-memory container length exceeds addressable memory",
            ))
        })?;
        Ok(Self::over(Store::Mem(vec![0u8; cap]), None, len))
    }

    /// Creates a fresh **in-RAM** container backend of `len` zero bytes that is
    /// marked **`no_grow`** — the in-memory analogue of a fixed block device /
    /// partition.  `grow` on it returns `StorageFull` exactly as it would on a
    /// real partition, so an [`crate::version::store::Engine`] bootstrapped over
    /// it exercises the device-like (never-relocate) eviction-tail path.
    ///
    /// Test/measurement helper: lets the amortised-grow write-amplification
    /// regression bench compare growable-file vs fixed-device overwrite cost
    /// without needing an actual partition.
    pub fn create_in_memory_fixed(len: u64) -> Result<Self> {
        let cap = usize::try_from(len).map_err(|_| {
            crate::Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "in-memory container length exceeds addressable memory",
            ))
        })?;
        Ok(Backend { no_grow: true, ..Self::over(Store::Mem(vec![0u8; cap]), None, len) })
    }

    /// Re-opens an existing in-RAM container from the raw bytes produced by
    /// [`snapshot`](Backend::snapshot) (or read off disk).
    ///
    /// The bytes are taken verbatim as the backing buffer; `len` becomes the
    /// buffer length.  This is the in-RAM analogue of [`open`](Backend::open):
    /// it performs no interpretation of the container format — the engine does
    /// that when it reads the header.
    pub fn open_in_memory(bytes: Vec<u8>) -> Result<Self> {
        let len = bytes.len() as u64;
        Ok(Self::over(Store::Mem(bytes), None, len))
    }

    /// Returns a full byte copy of the backing store's current contents.
    ///
    /// For an in-RAM backend this clones the buffer; for a file backend it reads
    /// the whole file back.  The returned bytes are exactly the on-disk image, so
    /// they can be persisted to a file **or** handed to
    /// [`open_in_memory`](Backend::open_in_memory) to re-open the container
    /// identically (this is what makes an in-RAM container round-trip byte-for-byte
    /// with a file-backed one).
    pub fn snapshot(&self) -> Result<Vec<u8>> {
        match &self.store {
            Store::Mem(buf) => Ok(buf.clone()),
            Store::File(_) | Store::Scratch(_) => {
                let n = self.len as usize;
                let mut out = vec![0u8; n];
                if n > 0 {
                    self.read_at(0, &mut out)?;
                }
                Ok(out)
            }
        }
    }

    /// Opens an existing container file at `path` for read+write access.
    ///
    /// The current file length is read from the filesystem metadata.
    ///
    /// Returns `Err` if the file does not exist or cannot be opened.
    pub fn open(path: &Path) -> Result<Self> {
        let (file, backing) = claim::open_writable(path, false)?;
        // 12.8: use the device-aware probe.  On a block device / partition
        // `st_size` is 0, so the real length comes from `lseek(SEEK_END)`; such a
        // backend is marked `no_grow` so the engine treats it as a fixed store.
        let (len, is_device) = probe_backing_len(&file)?;
        Ok(Backend { no_grow: is_device, backing, ..Self::over(Store::File(file), Some(path), len) })
    }

    /// Opens an existing container file at `path` **read-only**.
    ///
    /// The file is opened without write access, so this works on read-only
    /// media and in read-only locations (an iOS app bundle, a read-only mount,
    /// a file with mode `0444`).  Nothing is read up front: like [`open`], the
    /// backend reads on demand with positioned IO (`pread`), so the container
    /// is never loaded into memory as a whole.
    ///
    /// A **shared** advisory lock is taken so that a process holding the
    /// container open for writing (exclusive lock) is detected and reported
    /// instead of read mid-update.  Several read-only openers coexist.  Lock
    /// errors other than "held by a writer" (e.g. a filesystem without lock
    /// support) are ignored: the lock is advisory and reading cannot corrupt.
    ///
    /// Every mutating call on the returned backend fails with
    /// `PermissionDenied`.
    ///
    /// [`open`]: Backend::open
    pub fn open_read_only(path: &Path) -> Result<Self> {
        let (file, backing) = claim::open_readable(path)?;
        let (len, _is_device) = probe_backing_len(&file)?;
        Ok(Backend { no_grow: true, read_only: true, backing, ..Self::over(Store::File(file), Some(path), len) })
    }

    /// Opens the container file at `path` without write access and keeps every
    /// change in RAM: the backend can be written, the file never changes.
    ///
    /// For work on a container that cannot be opened as it is and must not be
    /// written ([`crate::recovery::salvage`]).  Locked as by
    /// [`open_read_only`](Backend::open_read_only).
    pub fn open_scratch(path: &Path) -> Result<Self> {
        let b = Self::open_read_only(path)?;
        let Store::File(file) = b.store else {
            unreachable!("open_read_only opens a file");
        };
        let store = Store::Scratch(Scratch { file, file_len: b.len, blocks: BTreeMap::new() });
        Ok(Backend { store, no_grow: false, read_only: false, ..b })
    }

    /// Uses the byte range `[offset, offset + len)` of an already opened
    /// `file` as a **read-only** container.
    ///
    /// For containers stored inside another file: an asset archive stored
    /// uncompressed in an Android APK (the file descriptor, start offset and
    /// length come from `AAsset_openFileDescriptor64`), or a container
    /// appended to an executable or bundled in a larger pack file.  Container
    /// addresses are relative to `offset`; reads past `offset + len` are
    /// rejected exactly like reads past the end of a container file.
    ///
    /// The file only needs read access.  No lock is taken (the caller owns the
    /// descriptor and usually shares the underlying file with other readers).
    /// Reads are positioned (`pread`), so the descriptor's cursor is never used
    /// on Unix and other users of the same descriptor are not disturbed.
    ///
    /// Returns `Err` if the range does not lie within the file (when the file
    /// size can be determined).
    pub fn open_read_only_section(file: File, offset: u64, len: u64) -> Result<Self> {
        let end = offset.checked_add(len).ok_or_else(|| {
            crate::Error::Io(io::Error::new(io::ErrorKind::InvalidInput, "section offset + length overflows"))
        })?;
        if let Ok((file_len, _)) = probe_backing_len(&file) {
            if end > file_len {
                return Err(crate::Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("section [{offset}, {end}) exceeds the file length {file_len}"),
                )));
            }
        }
        Ok(Backend { no_grow: true, base: offset, read_only: true, ..Self::over(Store::File(Held::unlocked(file)), None, len) })
    }

    /// Makes this backend read-only from now on: every later `write_at`,
    /// `grow` and `shrink` fails with `PermissionDenied`, `flush` does nothing.
    /// Irreversible.  The engine calls it for sealed archives, whose layout has
    /// no free space and must never be written, also when they are opened from
    /// bytes in RAM.
    pub fn set_read_only(&mut self) {
        self.read_only = true;
    }

    /// `true` if every mutating call on this backend is refused.
    #[inline]
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Byte offset of the container within its backing file (`0` unless the
    /// backend was opened with [`Backend::open_read_only_section`]).
    #[inline]
    pub fn base_offset(&self) -> u64 {
        self.base
    }

    /// A change failed and could not be taken back: what the engine holds is not a
    /// state of the container.  Nothing is written from here on; the next open takes
    /// back what this session left, as after a crash.
    pub fn give_up(&mut self) {
        self.gave_up = true;
    }

    /// Whether [`Self::give_up`] was called.
    pub fn gave_up(&self) -> bool {
        self.gave_up
    }

    fn refuse_write(&self, what: &str) -> Result<()> {
        if self.gave_up {
            return Err(crate::Error::Io(io::Error::other(format!(
                "{what}: a failed change could not be taken back; open the container again"
            ))));
        }
        if self.read_only {
            return Err(crate::Error::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{what}: container is opened read-only"),
            )));
        }
        Ok(())
    }

    /// Reads exactly `buf.len()` bytes starting at byte offset `off`.
    ///
    /// Returns `Err` if `off + buf.len() > self.len()` (would read past end).
    ///
    /// # Platform note
    ///
    /// On **Unix** the underlying `pread(2)` syscall is cursor-stable (it does not
    /// move the file cursor).  Concurrent `read_at` calls on the same `Backend`
    /// from multiple threads are therefore safe — each call is atomic with respect
    /// to the cursor.
    ///
    /// On **Windows** `seek_read` is used instead, which moves the file cursor as a
    /// side-effect.  The seek and read are NOT atomic, so concurrent `read_at` calls
    /// on the same `Backend` from multiple threads are NOT safe: one thread's seek
    /// can be overwritten by another thread's seek before the read completes.
    /// The engine holds `&mut self` or a lock around every read, so it never does this.
    /// Number of positioned `read_at` calls since the last [`reset_read_ops`].
    ///
    /// [`reset_read_ops`]: Backend::reset_read_ops
    pub fn read_ops(&self) -> u64 {
        self.reads.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Test seam: let the `n`-th positioned write from now (0 = the next one)
    /// fail once with an I/O error that writes nothing; `None` clears it.
    #[doc(hidden)]
    pub fn fail_write_after(&mut self, n: Option<u64>) {
        self.fail_write = n.map(|n| self.writes + n);
    }

    /// Test seam: let the `n`-th flush from now (0 = the next one) fail once
    /// with an I/O error; `None` clears it.
    #[doc(hidden)]
    pub fn fail_flush_after(&mut self, n: Option<u64>) {
        *self.fail_flush.get_mut() = n.map_or(0, |n| n + 1);
    }

    /// Number of positioned writes, grows and shrinks since the backend was
    /// opened.
    pub fn write_ops(&self) -> u64 {
        self.writes
    }

    /// Reset the [`read_ops`](Backend::read_ops) counter to zero.
    pub fn reset_read_ops(&self) {
        self.reads.store(0, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        let end = off
            .checked_add(buf.len() as u64)
            .ok_or_else(|| crate::Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read offset overflow",
            )))?;
        if end > self.len {
            return Err(crate::Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read past end of container",
            )));
        }
        // Count this positioned read at the syscall level.
        bump!(SYSCALLS_PREAD, 1);
        bump!(BLOCKS_READ, 1);
        // Always-on read counter: measures the lazy-CoW bitmap fast path.
        self.reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match &self.store {
            Store::File(file) => {
                crate::pio::read_exact_at(file, buf, self.base + off).map_err(crate::Error::Io)
            }
            Store::Mem(mem) => {
                // Bounds already validated against `self.len` above; `off + len`
                // is therefore in range for the buffer (len == mem.len()).
                let start = off as usize;
                buf.copy_from_slice(&mem[start..start + buf.len()]);
                Ok(())
            }
            Store::Scratch(s) => s.read_at(off, buf).map_err(crate::Error::Io),
        }
    }

    /// Writes exactly `buf.len()` bytes at byte offset `off`.
    ///
    /// Returns `Err` if `off + buf.len() > self.len()`. The caller must call
    /// [`grow`][Backend::grow] first to extend the container.
    pub fn write_at(&mut self, off: u64, buf: &[u8]) -> Result<()> {
        self.refuse_write("write")?;
        let end = off
            .checked_add(buf.len() as u64)
            .ok_or_else(|| crate::Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write offset overflow",
            )))?;
        if end > self.len {
            return Err(crate::Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write past end of container",
            )));
        }
        // At or after: a grow counts as a write as well and does not fail.
        if self.fail_write.is_some_and(|at| self.writes >= at) {
            self.fail_write = None;
            return Err(crate::Error::Io(io::Error::other("injected write failure")));
        }
        self.writes += 1;
        // Count this positioned write at the syscall level.
        bump!(SYSCALLS_PWRITE, 1);
        crate::prof_add!(PWRITES, 1);
        crate::prof_add!(PHYS_BYTES, buf.len());
        match &mut self.store {
            Store::File(file) => crate::pio::write_all_at(file, buf, self.base + off).map_err(crate::Error::Io),
            Store::Mem(mem) => {
                // Bounds already validated against `self.len` above.
                let start = off as usize;
                mem[start..start + buf.len()].copy_from_slice(buf);
                Ok(())
            }
            Store::Scratch(s) => s.write_at(off, buf).map_err(crate::Error::Io),
        }
    }

    /// Durably persists all data to storage by calling [`File::sync_all`].
    ///
    /// `sync_all` flushes both file data and metadata (size, mtime) to the
    /// underlying storage device. This is stronger than `sync_data`, which may
    /// skip metadata on some platforms.
    ///
    /// macOS: `sync_all` issues `fcntl(F_FULLFSYNC)`, which network file systems
    /// such as smbfs reject with `ENOTSUP`. There `flush` falls back to
    /// `fsync(2)`, which smbfs forwards to the server as an SMB2 FLUSH; how
    /// durable that is depends on the server's storage.
    pub fn flush(&self) -> Result<()> {
        crate::prof_add!(FLUSHES, 1);
        if self.gave_up {
            return self.refuse_write("flush");
        }
        if self.read_only {
            // Nothing was written; a read-only descriptor may not even allow
            // `fsync` (Windows: FlushFileBuffers needs write access).
            return Ok(());
        }
        let ord = std::sync::atomic::Ordering::Relaxed;
        if self.fail_flush.fetch_update(ord, ord, |n| n.checked_sub(1)) == Ok(1) {
            return Err(crate::Error::Io(io::Error::other("injected flush failure")));
        }
        match &self.store {
            Store::File(file) => match file.sync_all() {
                Ok(()) => Ok(()),
                #[cfg(target_vendor = "apple")]
                Err(e) if e.raw_os_error() == Some(rustix::io::Errno::NOTSUP.raw_os_error()) => {
                    rustix::fs::fsync(&**file).map_err(|e| crate::Error::Io(e.into()))
                }
                Err(e) => Err(crate::Error::Io(e)),
            },
            // Nothing to sync: the buffer *is* the durable state (there is no
            // device behind it).  Callers wanting persistence use `snapshot()`.
            Store::Mem(_) | Store::Scratch(_) => Ok(()),
        }
    }

    /// Makes the block at `off` zeros.  One that reads as zeros can be a hole of
    /// the file, and on a full disk there is no room to write it.
    pub fn zero_block(&mut self, off: u64) -> Result<()> {
        let mut block = [0u8; BASE_BLOCK as usize];
        self.read_at(off, &mut block)?;
        if block.iter().all(|&b| b == 0) {
            return Ok(());
        }
        self.write_at(off, &[0u8; BASE_BLOCK as usize])
    }

    /// Extends the container file to `new_len` bytes.
    ///
    /// Returns `Err` if `new_len <= self.len()` — the container can only grow.
    /// Uses [`File::set_len`] which zero-fills gaps on all platforms (sparse
    /// holes on Unix, zero-filled on Windows).
    pub fn grow(&mut self, new_len: u64) -> Result<()> {
        self.refuse_write("grow")?;
        if new_len <= self.len {
            return Err(crate::Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "grow: new_len must be greater than current len",
            )));
        }
        // 12.8: a fixed block device / partition cannot be extended.  Return a
        // clean ENOSPC-equivalent so the allocator surfaces "container full"
        // exactly as the kernel driver does on the same partition (fixed
        // `dev_size`), instead of `ftruncate` failing with a confusing errno.
        if self.no_grow {
            return Err(crate::Error::Io(io::Error::new(
                io::ErrorKind::StorageFull,
                format!(
                    "container is on a fixed {}-byte device and cannot grow to {new_len} bytes \
                     (free space by evicting history or trimming)",
                    self.len
                ),
            )));
        }
        match &mut self.store {
            Store::File(file) => file.set_len(new_len).map_err(crate::Error::Io)?,
            // Zero-extend the buffer — the in-RAM analogue of a sparse
            // `set_len`: new bytes read back as zero, identical to a file hole.
            Store::Mem(mem) => mem.resize(new_len as usize, 0),
            Store::Scratch(_) => {}
        }
        self.len = new_len;
        self.writes += 1;
        Ok(())
    }

    /// Shrinks the container file to `new_len` bytes (the inverse of [`grow`]).
    ///
    /// Returns `Err` if `new_len >= self.len()` (nothing to shrink) or if the
    /// backend is a fixed block device / partition (its size is fixed by the
    /// partition table and cannot be `ftruncate`d).  On a regular file this drops
    /// the tail bytes; on the in-RAM backend it truncates the buffer.  Used by
    /// [`crate::version::store::Engine::seal_to_fit`] to trim allocator slack.
    ///
    /// [`grow`]: Backend::grow
    pub fn shrink(&mut self, new_len: u64) -> Result<()> {
        self.refuse_write("shrink")?;
        if new_len >= self.len {
            return Err(crate::Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shrink: new_len must be less than current len",
            )));
        }
        if self.no_grow {
            return Err(crate::Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "container is on a fixed {}-byte device and cannot be shrunk",
                    self.len
                ),
            )));
        }
        match &mut self.store {
            Store::File(file) => file.set_len(new_len).map_err(crate::Error::Io)?,
            Store::Mem(mem) => mem.truncate(new_len as usize),
            Store::Scratch(s) => s.truncate(new_len),
        }
        self.len = new_len;
        self.writes += 1;
        Ok(())
    }

    /// Copies the `len` bytes at `from` to `to`, piece by piece; the two ranges
    /// do not overlap.
    pub(crate) fn copy_within(&mut self, from: u64, to: u64, len: u64) -> Result<()> {
        debug_assert!(from + len <= to || to + len <= from, "copy_within: ranges overlap");
        let mut buf = vec![0u8; PIECE.min(len) as usize];
        let mut done = 0;
        while done < len {
            let piece = &mut buf[..PIECE.min(len - done) as usize];
            self.read_at(from + done, piece)?;
            self.write_at(to + done, piece)?;
            done += piece.len() as u64;
        }
        Ok(())
    }

    /// Makes the `len` bytes at `off`, which are zeros, take their space on the
    /// disk: a later write to them does not run out of it.  Where the file system
    /// can do that; ZFS cannot, and says nothing.
    pub(crate) fn reserve(&mut self, off: u64, len: u64) -> Result<()> {
        self.refuse_write("reserve")?;
        #[cfg(target_os = "linux")]
        if let Store::File(file) = &self.store {
            use rustix::fs::{fallocate, FallocateFlags};
            match fallocate(&**file, FallocateFlags::KEEP_SIZE, self.base + off, len) {
                Ok(()) => {
                    self.writes += 1;
                    return Ok(());
                }
                Err(e) if e == rustix::io::Errno::NOSPC => return Err(crate::Error::Io(e.into())),
                // Not every file system can do that: write the zeros.
                Err(_) => {}
            }
        }
        self.write_zeros(off, len)
    }

    /// Makes the `len` bytes at `off` read as zeros.  A file gives their room
    /// back where the system can do that; else zeros are written.
    pub(crate) fn clear(&mut self, off: u64, len: u64) -> Result<()> {
        self.refuse_write("clear")?;
        if len == 0 {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if let (Store::File(file), false) = (&self.store, self.no_grow) {
            use rustix::fs::{fallocate, FallocateFlags};
            if off + len <= self.len
                && fallocate(&**file, FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE, self.base + off, len).is_ok()
            {
                self.writes += 1;
                return Ok(());
            }
            // Not every file system has holes: write the zeros.
        }
        self.write_zeros(off, len)
    }

    fn write_zeros(&mut self, off: u64, len: u64) -> Result<()> {
        let zeros = vec![0u8; PIECE.min(len) as usize];
        let mut done = 0;
        while done < len {
            let piece = &zeros[..PIECE.min(len - done) as usize];
            self.write_at(off + done, piece)?;
            done += piece.len() as u64;
        }
        Ok(())
    }

    /// Returns `true` if this backend is a fixed-length block device / partition
    /// (12.8) — one that cannot be `ftruncate`-grown.  `mkfs.sfs` and the mount
    /// helpers use this to choose the no-grow layout and messaging.
    #[inline]
    pub fn is_fixed_device(&self) -> bool {
        self.no_grow
    }

    /// The path the container file was opened or created with; `None` for a
    /// container in RAM or in a section of another file.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Returns the current file length in bytes.
    #[inline]
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Returns `true` if the container file has zero bytes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

// Positioned IO lives in the shared `crate::pio` module (used here and by the
// SaaS blob log) so neither imports a Unix-only `FileExt` directly.

// ─── unit tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// The range reads as zeros and nothing around it changes, on a file as in
    /// RAM; a file gives the room back on Linux.
    #[test]
    fn copy_and_clear_a_range() {
        let dir = tempfile::tempdir().unwrap();
        let len = 3 * PIECE;
        let (file, ram) = (Backend::create(&dir.path().join("b"), len).unwrap(), Backend::create_in_memory(len).unwrap());
        for mut b in [file, ram] {
            let bytes: Vec<u8> = (0..len as usize).map(|i| (i % 251) as u8 + 1).collect();
            b.write_at(0, &bytes).unwrap();
            b.grow(3 * len).unwrap();
            let (at, n) = (4096, len - 8192 - 5);
            b.copy_within(at, 2 * len, n).unwrap();
            b.clear(at, n).unwrap();
            let mut got = vec![0u8; len as usize];
            b.read_at(2 * len, &mut got).unwrap();
            assert_eq!(got[..n as usize], bytes[at as usize..(at + n) as usize]);
            b.read_at(0, &mut got).unwrap();
            let mut want = bytes;
            want[at as usize..(at + n) as usize].fill(0);
            assert!(got == want);
        }
    }

    #[test]
    fn test_base_block_value() {
        assert_eq!(BASE_BLOCK, 4096u32);
    }

    #[test]
    fn test_is_aligned_true() {
        assert!(is_aligned(0));
        assert!(is_aligned(4096));
        assert!(is_aligned(8192));
    }

    #[test]
    fn test_is_aligned_false() {
        assert!(!is_aligned(1));
        assert!(!is_aligned(4095));
        assert!(!is_aligned(4097));
    }

    /// A scratch backend reads the file with the changes over it, grows and
    /// shrinks as a file does, and never writes the file.
    #[test]
    fn scratch_keeps_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c");
        let b = BASE_BLOCK as usize;
        let bytes: Vec<u8> = (0..3 * b + 100).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        let mut s = Backend::open_scratch(&path).unwrap();
        let mut want = bytes.clone();
        let check = |s: &Backend, want: &[u8]| {
            assert_eq!(s.len(), want.len() as u64);
            assert!(s.snapshot().unwrap() == want);
            for (off, len) in [(0, 10), (b - 5, 10), (b, b), (b / 2, 2 * b), (want.len() - 7, 7)] {
                let mut got = vec![0; len];
                s.read_at(off as u64, &mut got).unwrap();
                assert!(got == want[off..off + len], "{off}+{len}");
            }
        };
        check(&s, &want);
        for (off, len, fill) in [(b - 3, 6, 1u8), (2 * b, b, 2), (3 * b + 90, 10, 3)] {
            s.write_at(off as u64, &vec![fill; len]).unwrap();
            want[off..off + len].fill(fill);
            check(&s, &want);
        }
        s.grow(6 * b as u64).unwrap();
        want.resize(6 * b, 0);
        check(&s, &want);
        s.write_at(4 * b as u64 + 7, &[9; 50]).unwrap();
        want[4 * b + 7..4 * b + 57].fill(9);
        check(&s, &want);
        s.shrink(2 * b as u64 + 11).unwrap();
        s.grow(5 * b as u64).unwrap();
        want.truncate(2 * b + 11);
        want.resize(5 * b, 0);
        check(&s, &want);
        s.flush().unwrap();
        assert!(Backend::open(&path).is_err(), "locked while it is read");
        drop(s);
        assert!(std::fs::read(&path).unwrap() == bytes);
    }

    // ── In-memory backend (D-6) ───────────────────────────────────────────────

    #[test]
    fn mem_create_write_read_roundtrip() {
        let mut b = Backend::create_in_memory(2 * BASE_BLOCK as u64).unwrap();
        assert_eq!(b.len(), 2 * BASE_BLOCK as u64);
        assert!(!b.is_fixed_device());

        // Fresh buffer reads back as zeros (like a sparse file hole).
        let mut z = [0xFFu8; 16];
        b.read_at(0, &mut z).unwrap();
        assert_eq!(z, [0u8; 16]);

        let payload = b"in-memory backend payload";
        b.write_at(100, payload).unwrap();
        let mut got = vec![0u8; payload.len()];
        b.read_at(100, &mut got).unwrap();
        assert_eq!(&got, payload);
    }

    #[test]
    fn mem_bounds_checked_like_file() {
        let mut b = Backend::create_in_memory(BASE_BLOCK as u64).unwrap();
        // Read/write past end are rejected, exactly like the file backend.
        let mut buf = [0u8; 8];
        assert!(b.read_at(BASE_BLOCK as u64 - 4, &mut buf).is_err());
        assert!(b.write_at(BASE_BLOCK as u64 - 4, &buf).is_err());
    }

    #[test]
    fn mem_grow_zero_extends() {
        let mut b = Backend::create_in_memory(BASE_BLOCK as u64).unwrap();
        b.write_at(0, b"abc").unwrap();
        b.grow(2 * BASE_BLOCK as u64).unwrap();
        assert_eq!(b.len(), 2 * BASE_BLOCK as u64);
        // Old bytes preserved; new region is zero.
        let mut old = [0u8; 3];
        b.read_at(0, &mut old).unwrap();
        assert_eq!(&old, b"abc");
        let mut newr = [0xFFu8; 8];
        b.read_at(BASE_BLOCK as u64, &mut newr).unwrap();
        assert_eq!(newr, [0u8; 8]);
        // grow must reject a shrink, same contract as the file backend.
        assert!(b.grow(BASE_BLOCK as u64).is_err());
    }

    #[test]
    fn mem_snapshot_reopen_roundtrips() {
        let mut b = Backend::create_in_memory(BASE_BLOCK as u64).unwrap();
        b.write_at(10, b"hello").unwrap();
        b.write_at(4000, b"tail").unwrap();
        let snap = b.snapshot().unwrap();
        assert_eq!(snap.len(), BASE_BLOCK as usize);

        let reopened = Backend::open_in_memory(snap.clone()).unwrap();
        assert_eq!(reopened.len(), BASE_BLOCK as u64);
        let mut a = [0u8; 5];
        reopened.read_at(10, &mut a).unwrap();
        assert_eq!(&a, b"hello");
        let mut t = [0u8; 4];
        reopened.read_at(4000, &mut t).unwrap();
        assert_eq!(&t, b"tail");
        // snapshot() of the reopened backend is byte-identical.
        assert_eq!(reopened.snapshot().unwrap(), snap);
    }

    #[test]
    fn read_only_section_is_relative_and_refuses_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("outer.bin");
        std::fs::write(&path, b"0123456789abcdef").unwrap();

        let mut b = Backend::open_read_only_section(File::open(&path).unwrap(), 4, 8).unwrap();
        assert_eq!((b.len(), b.base_offset(), b.is_read_only()), (8, 4, true));
        let mut buf = [0u8; 8];
        b.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf, b"456789ab");
        assert!(b.read_at(1, &mut buf).is_err(), "read past the section end");
        assert_eq!(b.snapshot().unwrap(), b"456789ab");
        for r in [b.write_at(0, b"x"), b.grow(16), b.shrink(4)] {
            match r {
                Err(crate::Error::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::PermissionDenied),
                other => panic!("expected PermissionDenied, got {other:?}"),
            }
        }
        b.flush().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"0123456789abcdef");

        assert!(Backend::open_read_only_section(File::open(&path).unwrap(), 10, 10).is_err());
        assert!(Backend::open_read_only_section(File::open(&path).unwrap(), u64::MAX, 2).is_err());
    }

    #[test]
    fn read_only_open_and_set_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.bin");
        std::fs::write(&path, b"abc").unwrap();
        let mut b = Backend::open_read_only(&path).unwrap();
        assert!(b.is_read_only());
        assert!(b.write_at(0, b"z").is_err());
        let mut buf = [0u8; 3];
        b.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf, b"abc");
        // A writer cannot take the exclusive lock while a reader holds the file.
        assert!(Backend::open(&path).is_err());
        drop(b);
        assert!(Backend::open(&path).is_ok());

        let mut m = Backend::open_in_memory(b"abc".to_vec()).unwrap();
        m.write_at(0, b"x").unwrap();
        m.set_read_only();
        assert!(m.write_at(0, b"y").is_err());
        assert_eq!(m.snapshot().unwrap(), b"xbc");
    }

    #[test]
    fn mem_and_file_backends_produce_identical_bytes() {
        // The same sequence of writes on a file backend and an in-RAM backend
        // must yield a byte-identical image (identical on-disk layout, D-6).
        let dir = std::env::temp_dir().join(format!("sfs-be-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ident.bin");
        let mut file_be = Backend::create(&path, 2 * BASE_BLOCK as u64).unwrap();
        let mut mem_be = Backend::create_in_memory(2 * BASE_BLOCK as u64).unwrap();

        for (off, data) in [(0u64, &b"first"[..]), (500, b"second"), (5000, b"third")] {
            file_be.write_at(off, data).unwrap();
            mem_be.write_at(off, data).unwrap();
        }
        file_be.flush().unwrap();

        assert_eq!(
            file_be.snapshot().unwrap(),
            mem_be.snapshot().unwrap(),
            "file and in-memory backends must hold identical bytes"
        );
        std::fs::remove_file(&path).ok();
    }
}
