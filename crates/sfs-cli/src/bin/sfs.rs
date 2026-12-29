//! `sfs` — container maintenance commands.
//!
//! ```text
//! sfs upgrade [KEY SOURCE] <container>
//! sfs gc [KEY SOURCE] [--removed-after <days>] [--forget-removed <days>] <container>
//! sfs salvage [KEY SOURCE] <container> <new container>
//! ```
//!
//! `upgrade` lifts a container written before format v14 (rc.1 and rc.2: v12;
//! interim builds: v13) to format v14 in one header commit
//! ([`sfs_core::Engine::upgrade`]): HEAD into the header, the key ring in
//! version 3 with the integrity key, content suite 1 → 4.  Records, history
//! and the Writer-Set stay as they are.  A container in v14 is left as it
//! is.  Every changing operation lifts on its own; this command does it
//! without changing anything else.
//!
//! `gc` gives back the space nothing needs any more and shortens the container
//! file ([`sfs_core::Engine::gc`]): old versions by the container's retention
//! strategy, history without content, and the content of files removed more
//! than `--removed-after` days ago.  Versions a commit names stay.  A removed
//! file leaves a mark of 4 KiB for the sync; `--forget-removed` drops those
//! older than the given number of days.  The container must not be mounted.
//!
//! `salvage` copies what reads of a container into a new one
//! ([`sfs_core::recovery::salvage`]), for a container `fsck.sfs --repair`
//! cannot repair: files with their metadata, directories, further names.  The
//! commits, older versions and removed files are not copied, and the new
//! container is not a replica of the old one.  It has the same key and the
//! same content cipher and is not signed.  The old container is only read.
//!
//! The key source is that of `fsck.sfs`: `--key-file`, `--password` or
//! `--insecure-test-key` (also the default, for keyless containers).
//!
//! Exit codes: 0 done (or nothing to do) · 1 error · 2 usage · 3 `salvage`
//! copied, and something did not read or its signature was not checked.

use std::path::PathBuf;
use std::process::ExitCode;

use sfs_cli::keysrc::{self, KeySource};
use sfs_core::version::store::{Engine, GcOptions};

const USAGE: &str = "\
Usage: sfs upgrade [KEY SOURCE] <container>
       sfs gc [KEY SOURCE] [--removed-after <days>] [--forget-removed <days>] <container>
       sfs salvage [KEY SOURCE] <container> <new container>
       sfs --version

  upgrade       Lift a container written before format v14 to v14.
  gc            Drop old versions by the retention strategy of the container and
                history nothing needs, and shorten the file.  Versions a commit
                names stay.  Not on a mounted container.
  salvage       Copy what reads of a container that cannot be repaired into a
                new one with the same key.  Without commits, older versions and
                removed files.  The old container is only read.

  --removed-after <days>
                Release the content of files removed at least that many days
                ago (default: as the retention strategy says, 30 days under
                Time Machine; 0: at once).
  --forget-removed <days>
                Drop the marks of released files removed at least that many
                days ago (4 KiB each; default: never).  A replica that has not
                synced since then brings such a file back.

Key source (a keyed container needs the SAME key it was created with):
  --key-file <path>     Raw 32-byte key or 64 hex characters.
  --password            Passphrase from $SFS_PASSWORD or a prompt (Argon2id).
  --insecure-test-key   Public Phase-1 constant (keyless/local containers; default).";

struct Opts {
    key_source: KeySource,
    /// Seconds (`gc` only).
    removed_after: Option<i64>,
    /// Seconds (`gc` only).
    forget_removed: Option<i64>,
    target: PathBuf,
    /// The new container (`salvage` only).
    copy: Option<PathBuf>,
}

/// The options of `command` (`upgrade`, `gc` or `salvage`).
fn parse(command: &str, argv: &[String]) -> Result<Opts, String> {
    let days = |s: &str| {
        s.parse::<u32>().map(|d| i64::from(d) * 86_400).map_err(|_| format!("not a number of days: {s}"))
    };
    let mut removed_after = None;
    let mut forget_removed = None;
    let mut key_file: Option<PathBuf> = None;
    let mut password = false;
    let mut insecure = false;
    let mut positionals: Vec<String> = Vec::new();

    let mut it = argv.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--key-file" => key_file = Some(PathBuf::from(it.next().ok_or("--key-file needs a path")?)),
            s if s.starts_with("--key-file=") => key_file = Some(PathBuf::from(&s[11..])),
            "--password" => password = true,
            "--insecure-test-key" => insecure = true,
            "--removed-after" if command == "gc" => {
                removed_after = Some(days(it.next().ok_or("--removed-after needs a number of days")?)?);
            }
            s if command == "gc" && s.starts_with("--removed-after=") => removed_after = Some(days(&s[16..])?),
            "--forget-removed" if command == "gc" => {
                forget_removed = Some(days(it.next().ok_or("--forget-removed needs a number of days")?)?);
            }
            s if command == "gc" && s.starts_with("--forget-removed=") => forget_removed = Some(days(&s[17..])?),
            "-h" | "--help" => return Err("help".into()),
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            other => positionals.push(other.to_string()),
        }
    }
    let n = usize::from(key_file.is_some()) + usize::from(password) + usize::from(insecure);
    let key_source = match (n, key_file) {
        (0, _) => KeySource::InsecureTest,
        (1, Some(p)) => KeySource::File(p),
        (1, None) if password => KeySource::Password,
        (1, None) => KeySource::InsecureTest,
        _ => return Err("give at most ONE key source".into()),
    };
    let opts = |target: &String, copy: Option<&String>| Opts {
        key_source,
        removed_after,
        forget_removed,
        target: PathBuf::from(target),
        copy: copy.map(PathBuf::from),
    };
    match positionals.as_slice() {
        [target, copy] if command == "salvage" => Ok(opts(target, Some(copy))),
        _ if command == "salvage" => Err("give <container> and <new container>".into()),
        [target] => Ok(opts(target, None)),
        [] => Err("missing <container>".into()),
        _ => Err("give exactly one <container>".into()),
    }
}

/// The container of `command`, open.
fn open(command: &str, opts: &Opts) -> Result<Engine, ExitCode> {
    let dev = opts.target.display();
    let failed = |what: String| {
        eprintln!("sfs {command}: {what}");
        ExitCode::from(1)
    };
    let root_key = keysrc::resolve(&opts.key_source, &opts.target, false).map_err(|e| failed(e.to_string()))?.key;
    let mut engine =
        Engine::open_with_key(&opts.target, root_key).map_err(|e| failed(format!("{dev}: cannot open: {e}")))?;
    // A WriterSet container: records are read with the Writer-Set check, so
    // the set is loaded (no-op in the other modes).
    engine.ensure_writer_set_loaded().map_err(|e| failed(format!("{dev}: cannot load the Writer-Set: {e}")))?;
    Ok(engine)
}

fn gc(opts: Opts) -> ExitCode {
    let dev = opts.target.display();
    let mut engine = match open("gc", &opts) {
        Ok(e) => e,
        Err(code) => return code,
    };
    let now = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => {
            // Every age would be wrong.
            eprintln!("sfs gc: the system clock is before 1970");
            return ExitCode::from(1);
        }
    };
    match engine.gc(now, &GcOptions { keep_removed: opts.removed_after, forget_removed: opts.forget_removed, strategy: None }) {
        Ok(r) => {
            println!(
                "sfs gc: {dev}: {} → {} bytes ({} free inside); {} old versions, {} records and the content of {} removed files dropped, {} removed files forgotten",
                r.len_before, r.len_after, r.reusable_bytes, r.evicted.dropped, r.records_dropped, r.units_released, r.units_forgotten
            );
            if r.units_in_conflict > 0 {
                println!("sfs gc: {dev}: {} files with an open conflict keep their history", r.units_in_conflict);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("sfs gc: {dev}: {e}");
            ExitCode::from(1)
        }
    }
}

fn upgrade(opts: Opts) -> ExitCode {
    let dev = opts.target.display();
    let mut engine = match open("upgrade", &opts) {
        Ok(e) => e,
        Err(code) => return code,
    };
    let before = engine.header().format_version;
    if engine.is_format_v14() {
        println!("sfs upgrade: {dev}: format v{before}, nothing to do");
        return ExitCode::SUCCESS;
    }
    match engine.upgrade() {
        Ok(()) => {
            println!("sfs upgrade: {dev}: format v{before} → v{}", engine.header().format_version);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("sfs upgrade: {dev}: {e}");
            ExitCode::from(1)
        }
    }
}

fn salvage(opts: Opts) -> ExitCode {
    let (old, new) = (&opts.target, opts.copy.as_deref().expect("parse demands it"));
    let dev = old.display();
    let failed = |what: String| {
        eprintln!("sfs salvage: {dev}: {what}");
        ExitCode::from(1)
    };
    if new.symlink_metadata().is_ok() {
        return failed(format!("{} exists already", new.display()));
    }
    let root_key = match keysrc::resolve(&opts.key_source, old, false) {
        Ok(k) => k.key,
        Err(e) => return failed(e),
    };
    // The password of the old container opens the new one as well.
    let salt = match sfs_core::peek_container_salt(old) {
        Ok(salt) => salt.unwrap_or_default(),
        Err(e) => {
            eprintln!("sfs salvage: {dev}: no salt ({e}): the new container opens with the key only, not with a password");
            [0; 16]
        }
    };
    let copied = sfs_core::recovery::salvage(old, root_key, |suite| {
        Engine::create_with_cipher_key_and_salt(new, suite, root_key, salt)
    });
    let r = match copied {
        Ok(r) => r,
        Err(e) => {
            let left = if new.exists() { format!("; {} is not complete", new.display()) } else { String::new() };
            return failed(format!("{e}{left}"));
        }
    };
    println!(
        "sfs salvage: {dev} → {}: {} files, {} directories, {} further names, {} bytes; {} commits not copied",
        new.display(),
        r.files,
        r.dirs,
        r.links,
        r.bytes,
        r.commits
    );
    for path in &r.beside {
        println!("  without a place of its own: {path}");
    }
    for l in &r.lost {
        match &l.range {
            Some(range) => println!("  lost: {} bytes {}..{}: {}", l.path, range.start, range.end, l.reason),
            None => println!("  lost: {}: {}", l.path, l.reason),
        }
    }
    if r.unchecked > 0 {
        println!(
            "  not checked: the signatures of {} files and directories; the header, the Writer-Set or the key ring \
             of the old container is lost, so anyone who had its key may have written them",
            r.unchecked
        );
    }
    if r.lost.is_empty() && r.unchecked == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match argv.first().map(String::as_str) {
        Some(command @ ("upgrade" | "gc" | "salvage")) => match parse(command, &argv[1..]) {
            Ok(opts) if command == "gc" => gc(opts),
            Ok(opts) if command == "salvage" => salvage(opts),
            Ok(opts) => upgrade(opts),
            Err(e) if e == "help" => {
                println!("{USAGE}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("sfs {command}: {e}\n\n{USAGE}");
                ExitCode::from(2)
            }
        },
        Some("-h" | "--help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("-V" | "--version") => {
            println!("sfs {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("sfs: unknown command {other:?}\n\n{USAGE}");
            ExitCode::from(2)
        }
        None => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
