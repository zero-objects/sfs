//! sfs-write — mutate an sfs container via the Rust Engine.
//!
//! The both-directions interop step of the roundtrip harness: after
//! the kernel object code (sfs_mut) has written a container, the Rust Engine
//! opens the SAME container, applies a mutation, and persists it — the kernel
//! parsers then re-read it. Deterministic seeded payloads (byte i = i*31 + seed,
//! matching kernel/tools/sfs_mut.c pat_byte) so a reader on either side agrees.
//!
//! Usage:
//!   sfs-write <container> write   <path> <offset> <len> <seed>
//!   sfs-write <container> create  <path> <len> <seed>
//!   sfs-write <container> truncate <path> <size>
//!   sfs-write <container> extend  <path> <size>
//!
//! The container is opened with the fixed PHASE1 root key ([0x42; 32]) used by
//! the whole verification harness; signed/writerset containers are out of
//! scope here (the kernel-side sfs_mut Fresh-signs those).
use std::path::Path;
use std::process::ExitCode;

use sfs_core::version::store::Engine;

const USAGE: &str = "Usage:\n  \
  sfs-write <container> write    <path> <offset> <len> <seed>\n  \
  sfs-write <container> create   <path> <len> <seed>\n  \
  sfs-write <container> truncate <path> <size>\n  \
  sfs-write <container> extend   <path> <size>";

fn pat(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    }
    let container = &args[1];
    let op = &args[2];
    // Before the container is opened: a number that is none changes nothing.
    let numbers: Vec<u64> = match args.iter().skip(4).map(|a| a.parse::<u64>().map_err(|e| format!("{a}: {e}"))).collect() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("sfs-write: {e}\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };

    let mut eng = match Engine::open_with_key(Path::new(container), [0x42u8; 32]) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("sfs-write: open {container}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let pattern = |len: u64, seed: u64| pat(len as usize, seed as u8);
    let res = match (op.as_str(), args.get(3), numbers.as_slice()) {
        ("write", Some(path), &[off, len, seed @ 0..=255]) => eng.write(path, off, &pattern(len, seed)),
        ("create", Some(path), &[len, seed @ 0..=255]) => eng.transaction(|e| {
            e.create_unit(path)?;
            e.write(path, 0, &pattern(len, seed))
        }),
        ("truncate", Some(path), &[size]) => eng.truncate(path, size),
        ("extend", Some(path), &[size]) => eng.extend(path, size),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sfs-write: {op}: {e}");
            ExitCode::FAILURE
        }
    }
}
