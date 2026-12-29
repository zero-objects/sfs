//! Keeps two programs from writing one container.
//!
//! The allocator and the write-back state of an engine are in RAM: a second
//! writer builds its own and overwrites the blocks of the first one.  Every
//! engine takes an advisory lock on the file or device it opens.  On Linux
//! that is not enough:
//!
//! * The kernel driver takes no such lock.  A mount claims its block device,
//!   and so does a writer here (`O_EXCL`): whoever comes second gets `EBUSY`.
//! * A container file and the loop device over it are two inodes with a lock
//!   each.  Who opens the loop device locks the file too; who opens the file
//!   looks for a loop device over it that is mounted or claimed.
//!
//! What is left is a kernel mount of a file that an engine has open, by a
//! program other than `mount.sfs` (which asks [`hold_for_mount`]).
//!
//! On Windows a lock is not advisory: it kept every other program from reading
//! an open container, a backup too.  There the open file says what others may
//! do with it: read, but not write.

#[cfg(not(windows))]
use std::fs::TryLockError;
use std::fs::{File, OpenOptions};
use std::path::Path;
use std::time::Duration;
#[cfg(not(windows))]
use std::time::Instant;

use crate::{Error, Result};

/// An opened container, and the file behind it where it is a loop device
/// (open for its lock).
pub(super) type Claimed = (Held, Option<Held>);

/// An open file and the lock it holds.  The lock is given back before the file
/// is closed: a process that another thread starts has a copy of the handle
/// until its `exec`, and the lock would live as long as that copy.
#[derive(Debug)]
pub(super) struct Held {
    file: File,
    /// The process that took the lock; `None` without one.
    locked_by: Option<u32>,
}

impl Held {
    /// A file of the caller, which keeps the locks it has.
    pub(super) fn unlocked(file: File) -> Self {
        Held { file, locked_by: None }
    }
}

impl std::ops::Deref for Held {
    type Target = File;

    fn deref(&self) -> &File {
        &self.file
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // Not in a fork of the process, which shares the lock.
        if self.locked_by == Some(std::process::id()) {
            // On an error the lock goes with the handle.
            let _ = self.file.unlock();
        }
    }
}

/// Opens a device to claim it.  The claim of a closed handle too lives as long
/// as a copy of it ([`Held`]), and cannot be given back before: it gets a
/// moment to go.
fn open_free(options: &OpenOptions, path: &Path) -> std::io::Result<File> {
    for _ in 0..5 {
        match options.open(path) {
            Err(e) if e.kind() == std::io::ErrorKind::ResourceBusy => {
                std::thread::sleep(Duration::from_millis(10));
            }
            r => return r,
        }
    }
    options.open(path)
}

/// Opens the container at `path` for writing, for this process alone.
pub(super) fn open_writable(path: &Path, create: bool) -> Result<Claimed> {
    let mut options = OpenOptions::new();
    // Never truncated here: the content of a container that another program
    // has open must survive the attempt.
    options.read(true).write(true).create(create).truncate(false);
    #[cfg(target_os = "linux")]
    linux::claim(path, &mut options);
    let file = open_locked(&mut options, path, true)?;
    let backing = other_ways(&file, path, true)?;
    Ok((file, backing))
}

/// Opens the container at `path` for reading, beside other readers.
pub(super) fn open_readable(path: &Path) -> Result<Claimed> {
    let file = open_locked(OpenOptions::new().read(true), path, false)?;
    let backing = other_ways(&file, path, false)?;
    Ok((file, backing))
}

/// Locks held while the kernel driver mounts a container ([`hold_for_mount`]).
#[derive(Debug)]
pub struct MountHold {
    _locks: Claimed,
}

/// For a program that lets the kernel driver mount `path`: an error when an
/// engine has the container open.  No engine opens it while the result lives;
/// afterwards one finds the mount.  That the kernel has the device mounted at
/// another place already is no error.
pub fn hold_for_mount(path: &Path, read_only: bool) -> Result<MountHold> {
    let file = open_locked(OpenOptions::new().read(true), path, !read_only)?;
    #[cfg(target_os = "linux")]
    let backing = linux::lock_backing(&file, !read_only)?;
    #[cfg(not(target_os = "linux"))]
    let backing = None;
    Ok(MountHold { _locks: (file, backing) })
}

/// Opens `path` and locks it: alone for a writer, shared for a reader.
fn open_locked(options: &mut OpenOptions, path: &Path, write: bool) -> Result<Held> {
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::share_mode(options, SHARE_READ | SHARE_DELETE);
    let file = open_free(options, path).map_err(|e| match e.kind() {
        #[cfg(windows)]
        _ if e.raw_os_error() == Some(SHARING_VIOLATION) => locked(path, write),
        std::io::ErrorKind::ResourceBusy => {
            Error::Integrity(format!("device is mounted or in use by another program: {}", path.display()))
        }
        _ => Error::Io(e),
    })?;
    #[cfg(windows)]
    return Ok(Held::unlocked(file));
    #[cfg(not(windows))]
    lock(file, path, write)
}

/// `FILE_SHARE_READ` and `FILE_SHARE_DELETE`: others may read the file and
/// rename it, and cannot open it for writing.  Nor is it opened here while
/// somebody has it open for writing.
#[cfg(windows)]
const SHARE_READ: u32 = 1;
#[cfg(windows)]
const SHARE_DELETE: u32 = 4;
/// `ERROR_SHARING_VIOLATION`.
#[cfg(windows)]
const SHARING_VIOLATION: i32 = 32;

fn locked(path: &Path, write: bool) -> Error {
    Error::Integrity(format!(
        "container is locked {}by another process: {}",
        if write { "" } else { "for writing " },
        path.display()
    ))
}

/// Takes the advisory lock: alone for a writer, shared for a reader.  It goes
/// with the file handle, also when the process dies.
#[cfg(not(windows))]
fn lock(file: File, path: &Path, write: bool) -> Result<Held> {
    #[cfg(target_os = "linux")]
    let patience = linux::patience(&file);
    #[cfg(not(target_os = "linux"))]
    let patience = Duration::ZERO;
    match if write { lock_alone(&file, patience) } else { file.try_lock_shared() } {
        Ok(()) => Ok(Held { file, locked_by: Some(std::process::id()) }),
        Err(TryLockError::WouldBlock) => Err(locked(path, write)),
        Err(TryLockError::Error(e)) if write => Err(Error::Io(e)),
        // A filesystem without locks: reading cannot damage anything.
        Err(TryLockError::Error(_)) => Ok(Held::unlocked(file)),
    }
}

/// Takes the lock of a writer.  Those who only share it get `patience` to go; one
/// who has it alone is another writer, and the answer is no at once.
#[cfg(not(windows))]
fn lock_alone(file: &File, patience: Duration) -> std::result::Result<(), TryLockError> {
    let until = Instant::now() + patience;
    loop {
        match file.try_lock() {
            Err(TryLockError::WouldBlock) if Instant::now() < until => {}
            r => return r,
        }
        file.try_lock_shared()?;
        file.unlock().map_err(TryLockError::Error)?;
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(not(target_os = "linux"))]
fn other_ways(_: &File, _: &Path, _: bool) -> Result<Option<Held>> {
    Ok(None)
}

#[cfg(target_os = "linux")]
use linux::other_ways;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
    use std::path::PathBuf;

    const EXCL: i32 = rustix::fs::OFlags::EXCL.bits() as i32;

    /// `udev` shares the lock of a device while it looks what is on it: when the
    /// device is new, and after every program that wrote to it.
    pub(super) fn patience(file: &File) -> Duration {
        let device = file.metadata().is_ok_and(|m| m.file_type().is_block_device());
        if device { Duration::from_secs(10) } else { Duration::ZERO }
    }

    /// Without `O_CREAT`, `O_EXCL` on a block device claims it, as a mount does.
    pub(super) fn claim(path: &Path, options: &mut OpenOptions) {
        if std::fs::metadata(path).is_ok_and(|m| m.file_type().is_block_device()) {
            options.create(false).custom_flags(EXCL);
        }
    }

    /// Checks the other ways to the container that `file` is.  Returns the file
    /// behind a loop device, locked.
    pub(super) fn other_ways(file: &File, path: &Path, write: bool) -> Result<Option<Held>> {
        let meta = file.metadata().map_err(Error::Io)?;
        let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let used = |dev: &str| mounted(&mounts, dev).is_some_and(|writable| write || writable);
        if meta.file_type().is_block_device() {
            let dev = format!("{}:{}", rustix::fs::major(meta.rdev()), rustix::fs::minor(meta.rdev()));
            if used(&dev) {
                return Err(Error::Integrity(format!("device is mounted: {}", path.display())));
            }
            return lock_backing(file, write);
        }
        for (name, dev) in loops_over(Path::new("/sys/block"), (meta.dev(), meta.ino())) {
            let device = Path::new("/dev").join(name);
            // A mount in another namespace is not in the list, but holds the
            // device.  Without the right to open it the list has to do.
            let claimed = || {
                write
                    && open_free(OpenOptions::new().read(true).custom_flags(EXCL), &device)
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::ResourceBusy)
            };
            if used(&dev) || claimed() {
                return Err(Error::Integrity(format!(
                    "container is mounted or in use through {}: {}",
                    device.display(),
                    path.display()
                )));
            }
        }
        Ok(None)
    }

    /// The file behind `file`, a loop device, locked like the device; `None`
    /// for anything else, and where the file cannot be reached from here.
    pub(super) fn lock_backing(file: &File, write: bool) -> Result<Option<Held>> {
        let meta = file.metadata().map_err(Error::Io)?;
        if !meta.file_type().is_block_device() {
            return Ok(None);
        }
        let dir = format!("/sys/dev/block/{}:{}", rustix::fs::major(meta.rdev()), rustix::fs::minor(meta.rdev()));
        let Some(path) = backing_file(Path::new(&dir)) else { return Ok(None) };
        let Ok(backing) = File::open(&path) else { return Ok(None) };
        lock(backing, &path, write).map(Some)
    }

    /// The file behind the loop device with the directory `dir` in `/sys`; not
    /// one that starts inside of a larger file, which is a container of its own.
    fn backing_file(dir: &Path) -> Option<PathBuf> {
        let mut name = std::fs::read(dir.join("loop/backing_file")).ok()?;
        if name.last() == Some(&b'\n') {
            name.pop();
        }
        let offset = std::fs::read_to_string(dir.join("loop/offset")).ok()?;
        (offset.trim() == "0").then(|| PathBuf::from(OsStr::from_bytes(&name)))
    }

    /// The loop devices over the file `(device, inode)`: name and `major:minor`.
    pub(super) fn loops_over(sys_block: &Path, file: (u64, u64)) -> Vec<(std::ffi::OsString, String)> {
        let Ok(dirs) = std::fs::read_dir(sys_block) else { return Vec::new() };
        dirs.flatten()
            .filter(|d| d.file_name().as_bytes().starts_with(b"loop"))
            .filter(|d| {
                backing_file(&d.path())
                    .and_then(|f| std::fs::metadata(f).ok())
                    .is_some_and(|m| (m.dev(), m.ino()) == file)
            })
            .filter_map(|d| Some((d.file_name(), std::fs::read_to_string(d.path().join("dev")).ok()?.trim().to_owned())))
            .collect()
    }

    /// Whether the device `major:minor` is mounted, and if so writable at one
    /// place at least (`/proc/self/mountinfo`).
    pub(super) fn mounted(mountinfo: &str, dev: &str) -> Option<bool> {
        mountinfo
            .lines()
            .filter(|l| l.split(' ').nth(2) == Some(dev))
            // After " - ": type, source, options of the filesystem.
            .map(|l| l.split_once(" - ").and_then(|(_, fs)| fs.split(' ').nth(2)).is_none_or(|o| o.split(',').any(|o| o == "rw")))
            .reduce(|a, b| a || b)
    }
}

#[cfg(test)]
mod lock_tests {
    use super::*;

    /// Another program can read and copy a container that is open here, on
    /// every system; a second writer is refused, and a reader beside a writer.
    #[test]
    fn an_open_container_can_be_copied_and_not_opened_twice() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c");
        let refused = |r: Result<Claimed>| matches!(r, Err(Error::Integrity(m)) if m.contains("locked"));
        std::fs::write(&path, b"content").unwrap();

        let writer = open_writable(&path, false).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"content");
        std::fs::copy(&path, dir.path().join("copy")).unwrap();
        assert!(refused(open_writable(&path, false)));
        assert!(refused(open_readable(&path)));
        drop(writer);

        let reader = open_readable(&path).unwrap();
        let second = open_readable(&path).unwrap();
        assert!(refused(open_writable(&path, false)));
        drop((reader, second));
        open_writable(&path, false).unwrap();
    }

    #[cfg(not(windows))]
    #[test]
    fn a_writer_waits_for_those_who_share_the_lock_and_not_for_a_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c");
        std::fs::write(&path, b"c").unwrap();
        let open = || File::open(&path).unwrap();
        let (other, mine) = (open(), open());

        other.lock_shared().unwrap();
        assert!(matches!(lock_alone(&mine, Duration::ZERO), Err(TryLockError::WouldBlock)));
        assert!(matches!(lock_alone(&mine, Duration::from_millis(50)), Err(TryLockError::WouldBlock)));
        let gone = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            other.unlock().unwrap();
            other
        });
        lock_alone(&mine, Duration::from_secs(60)).unwrap();
        let other = gone.join().unwrap();
        mine.unlock().unwrap();

        other.lock().unwrap();
        let start = Instant::now();
        assert!(matches!(lock_alone(&mine, Duration::from_secs(60)), Err(TryLockError::WouldBlock)));
        assert!(start.elapsed() < Duration::from_secs(30), "another writer is an answer at once");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::linux::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn mounted_devices_are_read_from_mountinfo() {
        let info = "22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw,errors=remount-ro\n\
                    90 22 7:0 / /mnt/a\\040b ro,relatime shared:2 master:3 - sfs /dev/loop0 rw,key\n\
                    91 22 7:1 / /mnt/c rw,relatime - sfs /dev/loop1 ro\n\
                    92 22 0:50 / /mnt/f rw - fuse.sfs sfs rw,user_id=0\n";
        assert_eq!(mounted(info, "8:2"), Some(true));
        assert_eq!(mounted(info, "7:0"), Some(true), "the filesystem counts, not the place");
        assert_eq!(mounted(info, "7:1"), Some(false));
        assert_eq!(mounted(info, "7:10"), None);
        assert_eq!(mounted("", "7:0"), None);
    }

    #[test]
    fn loop_devices_are_found_by_their_file() {
        let dir = tempfile::tempdir().unwrap();
        let (c, link, other) = (dir.path().join("c.sfs"), dir.path().join("link"), dir.path().join("other"));
        std::fs::write(&c, b"c").unwrap();
        std::fs::hard_link(&c, &link).unwrap();
        std::fs::write(&other, b"o").unwrap();
        let sys = dir.path().join("block");
        for (name, file, offset, dev) in [
            ("loop0", Some(&other), "0\n", "7:0\n"),
            ("loop1", Some(&link), "0\n", "7:1\n"),
            ("loop2", Some(&c), "4096\n", "7:2\n"),
            ("loop3", None, "0\n", "7:3\n"),
            ("sda", Some(&c), "0\n", "8:0\n"),
        ] {
            std::fs::create_dir_all(sys.join(name).join("loop")).unwrap();
            std::fs::write(sys.join(name).join("dev"), dev).unwrap();
            if let Some(file) = file {
                std::fs::write(sys.join(name).join("loop/backing_file"), format!("{}\n", file.display())).unwrap();
                std::fs::write(sys.join(name).join("loop/offset"), offset).unwrap();
            }
        }
        let m = std::fs::metadata(&c).unwrap();
        assert_eq!(loops_over(&sys, (m.dev(), m.ino())), [("loop1".into(), "7:1".to_owned())]);
        assert_eq!(loops_over(&dir.path().join("none"), (m.dev(), m.ino())), []);
    }
}
