//! `sfsd` — the local multi-client sfs daemon (D-8, item 12.6).
//!
//! `sfsd` opens **one** container and serves many clients over a Unix socket,
//! so several agents/processes on a host share a container without each opening
//! it directly (which the engine's exclusive file lock forbids anyway).  Because
//! every client funnels through the daemon's single `Engine`, `sfsd` is the one
//! writer for that replica — this realises the D-4 rule "one `host_id` per
//! replica, intra-host writers serialized": all writes take a single
//! `Mutex<Engine>`, so two concurrent clients can never produce divergent
//! same-host strains.
//!
//! ```text
//! sfsd --socket /run/sfs/vault.sock --container /dev/sdb1 --key-file /etc/sfs/vault.key
//!      [--alias N] [--account NAME]
//!      [--mirror /path/to/peer.sfs --mirror-key-file F]   # a local container
//!      [--relay https://host:port [--state-dir DIR]]      # the other replicas
//! ```
//!
//! With systemd socket activation the listener fd is passed in `$LISTEN_FDS`
//! (fd 3); `--socket` is then unnecessary.  See `sfsd.socket` / `sfsd.service`.
//!
//! # Sync
//!
//! With `--relay` the daemon keeps its container in step with the other
//! replicas, by the rounds of `sfs-sync run --follow` (`sfs_saas::rounds`): what
//! a client writes goes out shortly after, what another replica sends is there
//! without a request.  A round holds the container for one step at a time;
//! clients do not wait for the relay.  `SYNC` runs a round at once and answers
//! with its result.  The container is opened with the daemon's own key, which
//! must be the one the account holds (`sfs-sync init`).
//!
//! With `--mirror` a round is run by `SYNC` alone, with a local container.
//! Without either, `SYNC` does nothing.
//!
//! # End
//!
//! SIGTERM and SIGINT end the daemon between two requests.
//!
//! # Wire protocol (text, one request per line, reply lines end with `\n`)
//!
//! ```text
//! PING                         -> OK pong
//! INFO                         -> OK container=<path> len=<bytes> alias=<n> account=<name> sync=<none|mirror|relay>
//! LIST [prefix]                -> OK <count> ; then <count> path lines ; then a "." line
//! STAT <path>                  -> OK <summary> | ERR <msg>
//! READ <path>                  -> OK <byte_len> <hex> | ERR <msg>
//! WRITE <path> <offset> <hex>  -> OK written <n> | ERR <msg>   (writes + commits)
//! SYNC [account]               -> OK <summary> | ERR <msg>   (the account for --mirror alone)
//! CLOSE | QUIT                  -> closes the connection
//! ```

use std::io::{BufRead, BufReader, Write};
use std::ops::ControlFlow;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};

use sfs_cli::keysrc::{self, KeySource};
use sfs_core::version::store::Engine;
use sfs_saas::rounds::{self, Account, ReplicaFiles, RoundOptions, Waker, Wakes};
use sfs_sync::{EngineTransport, RingClient, SyncEngine};

/// Seconds the relay holds the question for new entries.
const RING_WAIT_SECS: u32 = 30;

// ── Sync ──────────────────────────────────────────────────────────────────────

/// What the container is synced with.
enum Peer {
    None,
    Mirror(Mirror),
    /// The rounds run on a thread of their own ([`relay_rounds`]).
    Relay(Waker),
}

impl Peer {
    fn name(&self) -> &str {
        match self {
            Peer::None => "none",
            Peer::Mirror(_) => "mirror",
            Peer::Relay(_) => "relay",
        }
    }
}

/// A second container on this host.
struct Mirror {
    path: PathBuf,
    key: [u8; 32],
}

impl Mirror {
    /// One round between `engine` and the mirror; what it did as one line.
    fn sync(&self, engine: &mut Engine, account: &str) -> Result<String, String> {
        let mut mirror = Engine::open_with_key(&self.path, self.key)
            .map_err(|e| format!("open mirror {}: {e}", self.path.display()))?;
        let mut transport = EngineTransport::new(&mut mirror, account).map_err(|e| format!("mirror transport: {e}"))?;
        let report = SyncEngine::sync(engine, &mut transport, account).map_err(|e| format!("sync: {e}"))?;
        let mut msg = format!("synced with local mirror {}", self.path.display());
        for ev in &report.name_events {
            msg.push_str(&format!("; {ev}"));
        }
        for s in &report.skipped {
            msg.push_str(&format!("; left out {}", s.describe("this container", "the mirror")));
        }
        Ok(msg)
    }
}

/// What the rounds over the relay need.
struct Relay {
    account: Account,
    ring: RingClient,
    wakes: Wakes,
}

/// Rounds over the relay until the daemon ends.  Clients go on without them:
/// an error is logged, and the next round follows after a pause.
fn relay_rounds(shared: &Shared, mut relay: Relay) {
    let mut engine = &shared.engine;
    let container = shared.container.display().to_string();
    let opts = RoundOptions { wait_secs: RING_WAIT_SECS, ..RoundOptions::default() };
    let end = rounds::follow(&mut engine, &mut relay.ring, &relay.account, None, &relay.wakes, &opts, &mut |round| {
        match round {
            Ok(result) if result.is_quiet() => {}
            Ok(result) => result.lines(&container).iter().for_each(|l| eprintln!("sfsd: {l}")),
            Err(e) => eprintln!("sfsd: sync round failed: {e}"),
        }
        ControlFlow::Continue(())
    });
    if let Err(e) = end {
        eprintln!("sfsd: no further sync: {e}");
    }
}

/// `SYNC` over the relay: a round now, and its result as one line.
fn relay_round(waker: &Waker, container: &Path) -> Result<String, String> {
    let (tx, rx) = mpsc::channel();
    let container = container.display().to_string();
    waker.round(move |round| {
        // The client may be gone.
        let _ = tx.send(match round {
            Ok(result) => Ok(result.lines(&container).iter().map(|l| l.trim()).collect::<Vec<_>>().join("; ")),
            Err(e) => Err(e.to_string()),
        });
    });
    rx.recv().unwrap_or_else(|_| Err("the sync over the relay has ended, see the log of sfsd".into()))
}

// ── Shared daemon state ───────────────────────────────────────────────────────

struct Shared {
    container: PathBuf,
    account: String,
    engine: Mutex<Engine>,
    peer: Peer,
}

// ── Config ────────────────────────────────────────────────────────────────────

struct Config {
    socket: Option<PathBuf>,
    container: PathBuf,
    key_source: KeySource,
    alias: Option<u16>,
    account: String,
    mirror: Option<PathBuf>,
    mirror_key_source: Option<KeySource>,
    relay: Option<String>,
    state_dir: Option<PathBuf>,
    relay_password_env: String,
    cert_env: String,
}

const USAGE: &str = "\
Usage: sfsd --container PATH [--socket PATH] [KEY SOURCE] [--alias N] [--account NAME]
            [--mirror PATH --mirror-key-file PATH | --relay URL [--state-dir DIR]]

  --container PATH        Container / device to serve.
  --socket PATH           Unix socket to listen on (omit under systemd socket
                          activation; the listener fd arrives via $LISTEN_FDS).
  --alias N               Host alias for this replica (default 0).  With --relay
                          it is needed in the first run and stored.
  --account NAME          Account of the sync (default \"local\").
  --mirror PATH           SYNC runs a round with the local container PATH.
  --mirror-key-file PATH  Key for the mirror container.
  --relay URL             Sync with the other replicas through the relay at URL
                          (sfs-saas), as the account of --account: all the time,
                          and at once on SYNC.
  --state-dir DIR         Where the sync over the relay keeps its two files
                          (default: beside the container; needed for a device).
  --relay-password-env V  Environment variable with the account's password
                          (default SFS_RELAY_PASSWORD).
  --cert-env V            Environment variable with the relay's certificate, DER
                          as base64 (default SFS_CERT_DER_B64).

Key source (for the served container): --key-file / --password / --insecure-test-key.";

fn parse_config(argv: &[String]) -> Result<Config, String> {
    let mut socket: Option<PathBuf> = None;
    let mut container: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut password = false;
    let mut insecure = false;
    let mut alias: Option<u16> = None;
    let mut account: Option<String> = None;
    let mut mirror: Option<PathBuf> = None;
    let mut mirror_key_file: Option<PathBuf> = None;
    let mut relay: Option<String> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut relay_password_env = "SFS_RELAY_PASSWORD".to_string();
    let mut cert_env = "SFS_CERT_DER_B64".to_string();

    let mut it = argv.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--socket" => socket = Some(PathBuf::from(it.next().ok_or("--socket needs a path")?)),
            "--container" => container = Some(PathBuf::from(it.next().ok_or("--container needs a path")?)),
            "--key-file" => key_file = Some(PathBuf::from(it.next().ok_or("--key-file needs a path")?)),
            "--password" => password = true,
            "--insecure-test-key" => insecure = true,
            "--alias" => {
                alias = Some(it.next().ok_or("--alias needs a value")?.parse().map_err(|_| "bad --alias")?);
            }
            "--account" => account = Some(it.next().ok_or("--account needs a value")?.clone()),
            "--relay" => relay = Some(it.next().ok_or("--relay needs a URL")?.clone()),
            "--state-dir" => state_dir = Some(PathBuf::from(it.next().ok_or("--state-dir needs a path")?)),
            "--relay-password-env" => {
                relay_password_env = it.next().ok_or("--relay-password-env needs a name")?.clone();
            }
            "--cert-env" => cert_env = it.next().ok_or("--cert-env needs a name")?.clone(),
            "--mirror" => mirror = Some(PathBuf::from(it.next().ok_or("--mirror needs a path")?)),
            "--mirror-key-file" => mirror_key_file = Some(PathBuf::from(it.next().ok_or("--mirror-key-file needs a path")?)),
            "-h" | "--help" => return Err("help".into()),
            other => return Err(format!("unexpected argument {other:?}")),
        }
    }

    let container = container.ok_or("--container is required")?;
    let n = usize::from(key_file.is_some()) + usize::from(password) + usize::from(insecure);
    let key_source = match (n, key_file) {
        (0, _) => return Err("no key source (--key-file / --password / --insecure-test-key)".into()),
        (1, Some(p)) => KeySource::File(p),
        (1, None) if password => KeySource::Password,
        (1, None) => KeySource::InsecureTest,
        _ => return Err("give exactly ONE key source".into()),
    };
    let mirror_key_source = mirror_key_file.map(KeySource::File);
    if relay.is_some() && mirror.is_some() {
        return Err("--relay and --mirror exclude each other".into());
    }
    if relay.is_some() && account.is_none() {
        return Err("--relay needs --account".into());
    }

    Ok(Config {
        socket,
        container,
        key_source,
        alias,
        account: account.unwrap_or_else(|| "local".into()),
        mirror,
        mirror_key_source,
        relay,
        state_dir,
        relay_password_env,
        cert_env,
    })
}

/// Acquire the listener: prefer systemd socket activation (fd 3), else bind
/// `--socket`.
fn acquire_listener(cfg: &Config) -> Result<UnixListener, String> {
    if let Ok(fds) = std::env::var("LISTEN_FDS") {
        if fds.trim() != "0" {
            // systemd passes the first socket as fd SD_LISTEN_FDS_START = 3.
            use std::os::unix::io::FromRawFd;
            let listener = unsafe { UnixListener::from_raw_fd(3) };
            eprintln!("sfsd: using systemd-activated socket (fd 3)");
            return Ok(listener);
        }
    }
    let path = cfg.socket.as_ref().ok_or("no --socket and no systemd activation")?;
    remove_socket(path)?;
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    UnixListener::bind(path).map_err(|e| format!("bind {}: {e}", path.display()))
}

/// Remove the socket an earlier run left at `path`.  Anything else there stays,
/// and the start fails: before, `--socket` with the path of a file deleted it.
fn remove_socket(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
        Ok(m) if m.file_type().is_socket() => {
            std::fs::remove_file(path).map_err(|e| format!("remove {}: {e}", path.display()))
        }
        Ok(_) => Err(format!("{} exists and is not a socket", path.display())),
    }
}

fn handle_client(stream: UnixStream, shared: Arc<Shared>) {
    let reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut out = stream;

    for line in reader.lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let mut parts = line.trim_end().splitn(4, ' ');
        let cmd = parts.next().unwrap_or("").to_ascii_uppercase();
        let reply: Vec<String> = match cmd.as_str() {
            "" => continue,
            "PING" => vec!["OK pong".into()],
            "CLOSE" | "QUIT" => {
                let _ = writeln!(out, "OK bye");
                break;
            }
            "INFO" => {
                let eng = shared.engine.lock().unwrap();
                vec![format!(
                    "OK container={} len={} alias={} account={} sync={}",
                    shared.container.display(),
                    eng.container_len(),
                    eng.local_alias(),
                    shared.account,
                    shared.peer.name(),
                )]
            }
            "LIST" => {
                let prefix = parts.next().unwrap_or("");
                let eng = shared.engine.lock().unwrap();
                match eng.list(prefix) {
                    Ok(paths) => {
                        let mut v = vec![format!("OK {}", paths.len())];
                        v.extend(paths);
                        v.push(".".into());
                        v
                    }
                    Err(e) => vec![format!("ERR {e}")],
                }
            }
            "STAT" => match parts.next() {
                Some(path) => {
                    let eng = shared.engine.lock().unwrap();
                    match eng.unit_summary(path) {
                        Ok(s) => vec![format!("OK {s:?}")],
                        Err(e) => vec![format!("ERR {e}")],
                    }
                }
                None => vec!["ERR STAT needs <path>".into()],
            },
            "READ" => match parts.next() {
                Some(path) => {
                    let eng = shared.engine.lock().unwrap();
                    match eng.read(path) {
                        Ok(data) => vec![format!("OK {} {}", data.len(), hex::encode(&data))],
                        Err(e) => vec![format!("ERR {e}")],
                    }
                }
                None => vec!["ERR READ needs <path>".into()],
            },
            "WRITE" => {
                let path = parts.next();
                let off = parts.next();
                let hexdata = parts.next();
                match (path, off, hexdata) {
                    (Some(path), Some(off), Some(hexdata)) => {
                        match (off.parse::<u64>(), hex::decode(hexdata)) {
                            (Ok(off), Ok(data)) => {
                                // Single Mutex<Engine> => intra-host writes are
                                // serialized (D-4): concurrent clients cannot fork
                                // the same-host strain.
                                let mut eng = shared.engine.lock().unwrap();
                                // Engine::write is RMW-into-existing; create the
                                // unit first if the path is new (create-on-write).
                                let r = if eng.uuid_for_path(path).is_err() {
                                    eng.create_unit(path)
                                        .and_then(|_| eng.write(path, off, &data))
                                        .and_then(|_| eng.commit_batch())
                                } else {
                                    eng.write(path, off, &data).and_then(|_| eng.commit_batch())
                                };
                                drop(eng);
                                if let Peer::Relay(waker) = &shared.peer {
                                    waker.changed();
                                }
                                match r {
                                    Ok(()) => vec![format!("OK written {}", data.len())],
                                    Err(e) => vec![format!("ERR {e}")],
                                }
                            }
                            _ => vec!["ERR WRITE needs <path> <offset:int> <hex>".into()],
                        }
                    }
                    _ => vec!["ERR WRITE needs <path> <offset> <hex>".into()],
                }
            }
            "SYNC" => {
                let done = match &shared.peer {
                    Peer::None => Ok("no sync backend configured (single local replica)".into()),
                    Peer::Mirror(mirror) => {
                        mirror.sync(&mut shared.engine.lock().unwrap(), parts.next().unwrap_or(&shared.account))
                    }
                    Peer::Relay(waker) => relay_round(waker, &shared.container),
                };
                match done {
                    Ok(summary) => vec![format!("OK {summary}")],
                    Err(e) => vec![format!("ERR {e}")],
                }
            }
            other => vec![format!("ERR unknown command {other:?}")],
        };
        for l in reply {
            if writeln!(out, "{l}").is_err() {
                return;
            }
        }
    }
}

fn run(cfg: Config) -> Result<(), String> {
    let root_key = keysrc::resolve(&cfg.key_source, &cfg.container, false)?.key;
    let mut engine = Engine::open_with_key(&cfg.container, root_key)
        .map_err(|e| format!("open container {}: {e}", cfg.container.display()))?;

    let mut alias = cfg.alias.unwrap_or(0);
    let mut relay = None;
    let peer = match (&cfg.relay, &cfg.mirror, &cfg.mirror_key_source) {
        (Some(url), _, _) => {
            let account = Account::from_env(url, &cfg.account, &cfg.relay_password_env, &cfg.cert_env)?;
            let files = ReplicaFiles::new(&cfg.container, cfg.state_dir.as_deref())?;
            let (stored, new) = files.alias(cfg.alias)?;
            if new {
                files.store_alias(stored)?;
            }
            alias = stored;
            let wakes = Wakes::new();
            let waker = wakes.waker();
            relay = Some(Relay { account, ring: files.ring_client()?, wakes });
            Peer::Relay(waker)
        }
        (None, Some(path), Some(src)) => {
            Peer::Mirror(Mirror { path: path.clone(), key: keysrc::resolve(src, path, false)?.key })
        }
        (None, Some(_), None) => return Err("--mirror needs --mirror-key-file".into()),
        (None, None, _) => Peer::None,
    };
    if alias != 0 {
        engine.set_local_alias(alias);
    }

    let shared = Arc::new(Shared {
        container: cfg.container.clone(),
        account: cfg.account.clone(),
        engine: Mutex::new(engine),
        peer,
    });
    let listener = acquire_listener(&cfg)?;
    end_on_signal(&shared)?;
    eprintln!("sfsd: serving {} (alias {alias}, sync {})", cfg.container.display(), shared.peer.name());
    if let Some(relay) = relay {
        let shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("sfsd-relay".into())
            .spawn(move || relay_rounds(&shared, relay))
            .map_err(|e| format!("a thread for the relay: {e}"))?;
    }

    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || handle_client(stream, shared));
            }
            Err(e) => eprintln!("sfsd: accept error: {e}"),
        }
    }
    Ok(())
}

/// On SIGINT or SIGTERM: let the running step finish, close the container and
/// end.  Without this the next session would not know the free blocks.
fn end_on_signal(shared: &Arc<Shared>) -> Result<(), String> {
    let shared = Arc::clone(shared);
    ctrlc::set_handler(move || {
        match shared.engine.lock() {
            Ok(mut engine) => {
                engine.close();
                // Still locked: nobody changes the container any more.
                std::process::exit(0)
            }
            // A thread panicked with the engine: nothing to leave behind.
            Err(_) => std::process::exit(1),
        }
    })
    .map_err(|e| format!("signal handler: {e}"))
}

fn main() -> std::process::ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match parse_config(&argv) {
        Ok(cfg) => match run(cfg) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("sfsd: {e}");
                std::process::ExitCode::FAILURE
            }
        },
        Err(e) if e == "help" => {
            println!("{USAGE}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("sfsd: {e}\n\n{USAGE}");
            std::process::ExitCode::from(16)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_requires_container_and_key() {
        assert!(parse_config(&["--socket".into(), "/run/x.sock".into()]).is_err());
        let cfg = parse_config(&[
            "--container".into(), "/dev/loop0".into(),
            "--socket".into(), "/run/x.sock".into(),
            "--insecure-test-key".into(),
        ]).unwrap();
        assert_eq!(cfg.container, PathBuf::from("/dev/loop0"));
        assert_eq!(cfg.account, "local");
    }

    #[test]
    fn only_a_socket_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        remove_socket(&path).unwrap();
        drop(UnixListener::bind(&path).unwrap());
        remove_socket(&path).unwrap();
        assert!(!path.exists());
        std::fs::write(&path, b"data").unwrap();
        assert!(remove_socket(&path).unwrap_err().contains("not a socket"));
        assert_eq!(std::fs::read(&path).unwrap(), b"data");
    }

    #[test]
    fn mirror_requires_key() {
        let cfg = parse_config(&[
            "--container".into(), "/dev/loop0".into(),
            "--insecure-test-key".into(),
            "--mirror".into(), "/tmp/peer.sfs".into(),
        ]).unwrap();
        assert!(cfg.mirror.is_some());
        assert!(cfg.mirror_key_source.is_none());
    }
}
